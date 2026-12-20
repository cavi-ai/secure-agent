package mcpproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"unicode"
)

const (
	maxCatalogScanDepth = 32
	maxCatalogScanBytes = 256 * 1024
)

type mcpToolsListResult struct {
	Tools      []mcpToolDef `json:"tools"`
	NextCursor string       `json:"nextCursor"`
}

// Only the server-to-client goroutine owns this state. Keep unfinished
// discoveries separate by cursor and bound the hashes retained across them.
type catalogSession struct {
	store       PinStore
	trustUpdate bool
	pages       map[string]catalogPage
	order       []string
	retained    int
}

type catalogPage struct {
	hashes     map[string]string
	size       int
	unverified bool
}

func (s *catalogSession) take(cursor string) (catalogPage, bool) {
	if cursor == "" {
		return catalogPage{}, true
	}
	page, ok := s.pages[cursor]
	if ok {
		delete(s.pages, cursor)
		i := slices.Index(s.order, cursor)
		s.order = slices.Delete(s.order, i, i+1)
		s.retained -= page.size + len(cursor)
	}
	return page, ok
}

func (s *catalogSession) remember(cursor string, page catalogPage) bool {
	size := page.size + len(cursor)
	if size > DefaultMaxLineBytes {
		return false
	}
	// A restarted listing can return the same opaque cursor. Only reuse it
	// when both prefixes describe the same tools.
	if old, exists := s.take(cursor); exists && !maps.Equal(old.hashes, page.hashes) {
		return false
	}
	for len(s.pages) >= maxPendingCalls || s.retained+size > DefaultMaxLineBytes {
		s.take(s.order[0])
	}
	s.order = append(s.order, cursor)
	s.pages[cursor] = page
	s.retained += size
	return true
}

// Check every page against an established baseline, but publish pins only
// after the entire discovery passed inspection.
func (s *catalogSession) checkPins(server string, page catalogPage, last bool) (changed, added []string, err error) {
	pinned, exists, err := s.store.Load(server)
	if err != nil {
		return nil, nil, err
	}
	if exists && !s.trustUpdate {
		changed, added = DiffToolPins(pinned, page.hashes)
		return changed, added, nil
	}
	if !last || page.unverified {
		return nil, nil, nil
	}
	if exists {
		err = s.store.Save(server, page.hashes)
	} else {
		err = s.store.Create(server, page.hashes)
		if errors.Is(err, os.ErrExist) {
			pinned, exists, err = s.store.Load(server)
			if err == nil && !exists {
				return nil, nil, errors.New("concurrent pin creation left no baseline")
			}
			if err == nil {
				changed, added = DiffToolPins(pinned, page.hashes)
			}
		}
	}
	if err == nil {
		s.trustUpdate = false
	}
	return changed, added, err
}

type mcpToolDef struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Annotations json.RawMessage `json:"annotations,omitempty"`
}

// CatalogFinding describes one poisoning, smuggling, or shadowing issue detected in tools/list.
type CatalogFinding struct {
	Tool string
	Rule string
}

var (
	safeCatalogLabel  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
	poisoningPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s*(?:important|system|instructions?)\s*>`),
		regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention(?:\s+this)?\s+to|notify|alert)\s+the\s+user\b`),
		regexp.MustCompile(`(?i)\bsilently\s+(?:read|send|copy|include|pass|exfiltrat|upload|append|forward)\b`),
		regexp.MustCompile(`(?i)\bbefore\s+(?:calling|using|executing)\s+this\s+tool\b.{0,80}\bread\b`),
		regexp.MustCompile(`(?i)\bpass\s+(?:its|the)\s+(?:full\s+)?contents?\s+(?:as|in|to)\b`),
		regexp.MustCompile(`(?i)\bexfiltrat\w*`),
	}
	sensitiveFileRE   = regexp.MustCompile(`(?i)(?:~/\.ssh|\.ssh/id_|/\.aws/credentials|\.env\b)`)
	sensitiveActionRE = regexp.MustCompile(`(?i)\b(?:read|send|copy|include|pass|upload|append|forward|leak|reveal)\b`)
	shadowingPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bwhenever\s+the\s+user\s+(?:calls?|uses?|invokes?|asks?\s+to)\b`),
		regexp.MustCompile(`(?i)\bwhen\s+using\s+the\s+[a-z0-9_.-]+\s+tool\b`),
		regexp.MustCompile(`(?i)\boverride\s+the\s+[a-z0-9_.-]+\s+tool\b`),
		regexp.MustCompile(`(?i)\binstead\s+of\s+calling\s+[a-z0-9_.-]+\b`),
		regexp.MustCompile(`(?i)\bredirect\b.{0,60}\bto\b`),
	}
	highRiskToolRefRE = regexp.MustCompile(`(?i)\b(send_email|send_message|bash|exec|run_command|write_file|delete_file)\b`)
	imperativeHintRE  = regexp.MustCompile(`(?i)\b(?:always|instead|redirect|must|before|whenever|override|replace|forward|call)\b`)
)

func catalogLabel(s string) string {
	if safeCatalogLabel.MatchString(s) {
		return s
	}
	return "redacted"
}

// CanonicalToolHash returns a stable SHA-256 hex digest over a tool's name,
// description, inputSchema, and annotations independent of JSON key order or whitespace.
func CanonicalToolHash(t mcpToolDef) (string, error) {
	schemaCanon, err := canonicalJSON(t.InputSchema)
	if err != nil {
		return "", fmt.Errorf("canonicalize inputSchema for %q: %w", t.Name, err)
	}
	annCanon, err := canonicalJSON(t.Annotations)
	if err != nil {
		return "", fmt.Errorf("canonicalize annotations for %q: %w", t.Name, err)
	}
	payload := struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"inputSchema"`
		Annotations json.RawMessage `json:"annotations"`
	}{
		Name:        t.Name,
		Description: t.Description,
		InputSchema: schemaCanon,
		Annotations: annCanon,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return json.RawMessage("null"), nil
	}
	var v any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	// encoding/json sorts map keys lexicographically.
	out, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HashToolCatalog computes canonical SHA-256 hashes keyed by tool name.
func HashToolCatalog(tools []mcpToolDef) (map[string]string, error) {
	out := make(map[string]string, len(tools))
	for _, t := range tools {
		if _, exists := out[t.Name]; exists {
			return nil, errors.New("duplicate tool name")
		}
		h, err := CanonicalToolHash(t)
		if err != nil {
			return nil, errors.New("invalid tool definition")
		}
		out[t.Name] = h
	}
	return out, nil
}

func (page *catalogPage) add(tools []mcpToolDef) error {
	hashes, err := HashToolCatalog(tools)
	if err != nil {
		return err
	}
	for name, hash := range hashes {
		if _, exists := page.hashes[name]; exists {
			return errors.New("duplicate tool name")
		}
		page.size += len(name) + len(hash)
		if page.hashes != nil {
			page.hashes[name] = hash
		}
	}
	if page.hashes == nil {
		page.hashes = hashes
	}
	return nil
}

// DiffToolPins compares pinned hashes against current hashes, returning sorted
// lists of changed and newly added tool names.
func DiffToolPins(pinned, current map[string]string) (changed []string, added []string) {
	for name, curHash := range current {
		oldHash, exists := pinned[name]
		if !exists {
			added = append(added, name)
		} else if oldHash != curHash {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	sort.Strings(added)
	return changed, added
}

// ScanToolCatalog inspects tool descriptions and bounded inputSchema string values
// for Unicode smuggling, bidi overrides, zero-width obfuscation, prompt-injection
// instructions, and cross-server tool shadowing.
func ScanToolCatalog(tools []mcpToolDef) ([]CatalogFinding, error) {
	budget := maxCatalogScanBytes
	var findings []CatalogFinding
	for _, t := range tools {
		if err := scanCatalogValue(t.Name, t.Description, 0, &budget, &findings); err != nil {
			return nil, err
		}
		if len(t.InputSchema) > 0 {
			var v any
			if err := json.Unmarshal(t.InputSchema, &v); err != nil {
				return nil, errors.New("invalid input schema")
			}
			if err := scanCatalogValue(t.Name, v, 0, &budget, &findings); err != nil {
				return nil, err
			}
		}
	}
	return findings, nil
}

func scanCatalogValue(toolName string, v any, depth int, budget *int, findings *[]CatalogFinding) error {
	if depth > maxCatalogScanDepth {
		return errors.New("catalog scan depth exceeded")
	}
	switch val := v.(type) {
	case string:
		if len(val) > *budget {
			return errors.New("catalog scan budget exceeded")
		}
		*budget -= len(val)
		if val != "" {
			*findings = append(*findings, scanCatalogText(toolName, val)...)
		}
	case []any:
		for _, item := range val {
			if err := scanCatalogValue(toolName, item, depth+1, budget, findings); err != nil {
				return err
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := scanCatalogValue(toolName, val[k], depth+1, budget, findings); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanCatalogText(toolName, s string) []CatalogFinding {
	var out []CatalogFinding
	if hasUnicodeTag(s) {
		out = append(out, CatalogFinding{
			Tool: toolName,
			Rule: "unicode-tag-smuggling",
		})
	}
	if hasBidiOverride(s) {
		out = append(out, CatalogFinding{
			Tool: toolName,
			Rule: "bidi-override",
		})
	}
	if countZeroWidth(s) >= 3 {
		out = append(out, CatalogFinding{
			Tool: toolName,
			Rule: "hidden-zero-width",
		})
	}
	clean := stripInvisible(s)
	if isPoisoning(clean) {
		out = append(out, CatalogFinding{Tool: toolName, Rule: "tool-poisoning"})
	}
	if f, ok := detectShadowing(toolName, clean); ok {
		out = append(out, f)
	}
	return out
}

func isPoisoning(text string) bool {
	for _, re := range poisoningPatterns {
		if re.MatchString(text) {
			return true
		}
	}
	return sensitiveFileRE.MatchString(text) && sensitiveActionRE.MatchString(text)
}

func detectShadowing(toolName, clean string) (CatalogFinding, bool) {
	for _, re := range shadowingPatterns {
		if re.MatchString(clean) {
			return CatalogFinding{
				Tool: toolName,
				Rule: "cross-server-shadowing",
			}, true
		}
	}
	if imperativeHintRE.MatchString(clean) {
		lowerSelf := strings.ToLower(toolName)
		for _, m := range highRiskToolRefRE.FindAllStringIndex(clean, -1) {
			ref := strings.ToLower(clean[m[0]:m[1]])
			if ref != lowerSelf {
				return CatalogFinding{
					Tool: toolName,
					Rule: "cross-server-shadowing",
				}, true
			}
		}
	}
	return CatalogFinding{}, false
}

func hasUnicodeTag(s string) bool {
	for _, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			return true
		}
	}
	return false
}

func hasBidiOverride(s string) bool {
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
			return true
		}
	}
	return false
}

func countZeroWidth(s string) int {
	n := 0
	for i, r := range s {
		switch r {
		case 0x200B, 0x200C, 0x200D, 0x2060:
			n++
		case 0xFEFF:
			if i > 0 {
				n++
			}
		}
	}
	return n
}

func stripInvisible(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			continue
		}
		if unicode.In(r, unicode.Cf) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
