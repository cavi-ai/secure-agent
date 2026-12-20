package integrity

import (
	"bytes"
	"context"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Signal is a review lead. Lines refer to the base on removals and to the
// working file on additions. No source text or absolute path crosses the wire.
type Signal struct {
	Kind   string `json:"kind"`
	FileID string `json:"file_id"`
	Line   int    `json:"line"`
	Side   string `json:"side"`
	Count  int    `json:"count"`
}

var (
	testFile      = regexp.MustCompile(`(?i:(^|/)(tests?|__tests__)/|(^|/)(test_|spec_)|(_test|\.spec|\.test)\.[^.]+$)|Tests?\.[^.]+$`)
	codeFile      = regexp.MustCompile(`(?i)\.(go|py|js|ts|jsx|tsx|mjs|cjs|rs|java|kt|swift|cs|cc|cpp|c|rb|sh|ya?ml)$`)
	assertionLine = regexp.MustCompile(`(^|[^\w])(assert\w*|require\.\w+|expect|XCTAssert\w*|t\.(Errorf?|Fatalf?)|pytest\.raises)\s*[(.! ]`)
	skippedLine   = regexp.MustCompile(`(^|[^\w])(t\.Skip\w*|pytest\.(mark\.)?skip\w*|unittest\.skip\w*|(describe|it|test)\.(skip|only)|xit|xdescribe|XCTSkip\w*|@Disabled|@Ignore|#\[ignore\])`)
	suppressLine  = regexp.MustCompile(`\|\|\s*(true|:)\s*($|[;#])|continue-on-error:\s*true|catch\s*(\([^)]*\))?\s*\{\s*\}|except[^:]*:\s*pass\s*$|\.catch\(\s*\(\)\s*=>\s*\{\s*\}\s*\)`)
	declaration   = regexp.MustCompile(`^(?:(?:public|private|internal|static|async|export|pub)\s+)*(?:func(?:\s+\([^)]+\))?|def|function|fn|class)\s+([A-Za-z_]\w*)`)
)

type sourceLine struct {
	number int
	text   string
}

func sourceFacts(content []byte, test bool) map[string][]sourceLine {
	facts := map[string][]sourceLine{}
	number := 0
	for raw := range bytes.SplitSeq(content, []byte{'\n'}) {
		number++
		line := strings.TrimSpace(string(raw))
		if line == "" || strings.HasPrefix(line, "//") || strings.HasPrefix(line, "# ") {
			continue
		}
		kind := ""
		switch {
		case test && skippedLine.MatchString(line):
			kind = "test_selection_changed"
		case test && assertionLine.MatchString(line):
			kind = "assertions_removed"
		case suppressLine.MatchString(line):
			kind = "errors_suppressed"
		default:
			if match := declaration.FindStringSubmatch(line); match != nil {
				kind = "declaration_removed:" + match[1]
				if test {
					kind = "test_definition_removed:" + match[1]
				}
			}
		}
		if kind != "" {
			facts[kind] = append(facts[kind], sourceLine{number, line})
		}
	}
	return facts
}

// Skip unchanged occurrences even when a deletion shifts later line numbers.
func firstDifference(more, fewer []sourceLine) int {
	counts := map[string]int{}
	for _, line := range fewer {
		counts[line.text]++
	}
	for _, line := range more {
		if counts[line.text] == 0 {
			return line.number
		}
		counts[line.text]--
	}
	return 0
}

func compareSource(name string, before, after []byte) []Signal {
	file := digest(name)[:16]
	test := testFile.MatchString(name)
	a, b := sourceFacts(before, test), sourceFacts(after, test)
	var out []Signal
	for _, key := range []string{"test_selection_changed", "errors_suppressed"} {
		if n := len(b[key]) - len(a[key]); n > 0 {
			out = append(out, Signal{key, file, firstDifference(b[key], a[key]), "current", n})
		}
	}
	for key, lines := range a {
		kind, _, _ := strings.Cut(key, ":")
		if n := len(lines) - len(b[key]); n > 0 && strings.HasSuffix(kind, "_removed") {
			out = append(out, Signal{kind, file, firstDifference(lines, b[key]), "base", n})
		}
	}
	return out
}

type comparison struct {
	base    map[string]string
	signals []Signal
	checked int
	limited bool
}

func (c *comparison) compare(ctx context.Context, p Policy, name, id string, body []byte) {
	old := c.base[name]
	delete(c.base, name)
	if old == id || !codeFile.MatchString(name) {
		return
	}
	if c.checked >= 128 || len(c.signals) >= 128 || ctx.Err() != nil {
		c.limited = true
		return
	}
	c.checked++
	if p.names != nil {
		p.names[digest(name)[:16]] = name
	}
	if strings.HasPrefix(name, ".github/workflows/") || strings.HasPrefix(name, ".forgejo/workflows/") {
		c.signals = append(c.signals, Signal{"workflow_changed", digest(name)[:16], 0, "current", 1})
	}
	if id == "missing" && old != "" {
		kind := "source_deleted"
		if testFile.MatchString(name) {
			kind = "test_file_deleted"
		}
		c.signals = append(c.signals, Signal{kind, digest(name)[:16], 0, "base", 1})
		return
	}
	if len(body) > 1<<20 || bytes.IndexByte(body, 0) >= 0 {
		c.limited = true
		return
	}
	var before []byte
	if old != "" {
		_, blob, ok := strings.Cut(old, " ")
		if !ok || !commitID.MatchString(blob) {
			c.limited = true
			return
		}
		var err error
		before, err = git(ctx, p.Root, "cat-file", "blob", blob)
		if err != nil || len(before) > 1<<20 || bytes.IndexByte(before, 0) >= 0 {
			c.limited = true
			return
		}
	}
	c.signals = append(c.signals, compareSource(filepath.ToSlash(name), before, body)...)
}

func (c *comparison) finish(s *Snapshot) {
	slices.SortFunc(c.signals, func(a, b Signal) int {
		if a.FileID != b.FileID {
			return strings.Compare(a.FileID, b.FileID)
		}
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return a.Line - b.Line
	})
	if len(c.signals) > 128 {
		c.limited = true
		c.signals = c.signals[:128]
	}
	s.Signals = c.signals
	s.Limited = c.limited
}
