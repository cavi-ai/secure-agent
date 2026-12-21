package integrity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

var commitID = regexp.MustCompile("^[a-f0-9]{40}([a-f0-9]{24})?$")
var label = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.@-]{0,95}$")
var invalid = errors.New("invalid project integrity evidence")

type Policy struct {
	names           map[string]string
	LocalClassifier bool `json:"local_classifier,omitempty"`
	base            string
	Observe         bool          `json:"observe,omitempty"`
	CI              *Provider     `json:"ci,omitempty"`
	Project         string        `json:"project_id"`
	Worktree        string        `json:"worktree_id"`
	Root            string        `json:"root"`
	ID              string        `json:"policy_id"`
	Claims          bool          `json:"claims"`
	PublicKey       []byte        `json:"public_key"`
	Journal         string        `json:"journal"`
	Archive         string        `json:"receipt_archive,omitempty"`
	Protected       []string      `json:"protected"`
	Required        []Requirement `json:"required"`
}
type Requirement struct {
	ID           string   `json:"id"`
	Definition   string   `json:"definition_id"`
	Environment  string   `json:"environment_id"`
	Tests        []string `json:"tests"`
	AllowedSkips []string `json:"allowed_skips,omitempty"`
}

const maxEvidenceFileBytes = 4 << 20

func readBounded(path string) ([]byte, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	return readBoundedFile(f)
}

func readBoundedFile(f *os.File) ([]byte, os.FileInfo, error) {
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxEvidenceFileBytes {
		return nil, nil, invalid
	}
	b, err := io.ReadAll(io.LimitReader(f, maxEvidenceFileBytes+1))
	if err != nil || int64(len(b)) != st.Size() {
		return nil, nil, invalid
	}
	return b, st, nil
}

func strict(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return invalid
	}
	return nil
}

func policies(path string) ([]Policy, error) {
	data, _, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	var ps []Policy
	if strict(data, &ps) != nil || len(ps) == 0 || len(ps) > 32 {
		return nil, invalid
	}
	for i, p := range ps {
		if p.LocalClassifier && !p.Claims {
			return nil, invalid
		}
		root, err := filepath.EvalSymlinks(p.Root)
		if err != nil || root != p.Root || !filepath.IsAbs(root) || root == "/" || !label.MatchString(p.Project) || !label.MatchString(p.Worktree) || !label.MatchString(p.ID) || len(p.Required) > 64 || len(p.Protected) > 512 {
			return nil, invalid
		}
		for _, other := range ps[:i] {
			if other.Root == root || other.Worktree == p.Worktree || strings.HasPrefix(root, other.Root+"/") || strings.HasPrefix(other.Root, root+"/") {
				return nil, invalid
			}
		}
		files := []string{path}
		if p.Observe {
			if len(p.Required) != 0 || len(p.PublicKey) != 0 || p.Journal != "" || p.Archive != "" || p.CI != nil && !p.CI.valid() {
				return nil, invalid
			}
		} else {
			if len(p.PublicKey) != ed25519.PublicKeySize || len(p.Required) == 0 || p.CI != nil {
				return nil, invalid
			}
			files = append(files, p.Journal)
			if p.Archive != "" {
				if p.Archive == path {
					return nil, invalid
				}
				for _, other := range ps {
					if p.Archive == other.Journal {
						return nil, invalid
					}
				}
				files = append(files, p.Archive)
			}
		}
		for _, file := range files {
			parent, err := filepath.EvalSymlinks(filepath.Dir(file))
			if err != nil || !filepath.IsAbs(file) || filepath.Clean(file) != file || parent != filepath.Dir(file) {
				return nil, invalid
			}
			for _, other := range ps {
				if strings.HasPrefix(file, other.Root+"/") {
					return nil, invalid
				}
			}
		}
		for _, name := range p.Protected {
			if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
				return nil, invalid
			}
		}
		ids := map[string]bool{}
		for _, q := range p.Required {
			if !label.MatchString(q.ID) || !label.MatchString(q.Definition) || !label.MatchString(q.Environment) || ids[q.ID] || len(q.Tests) == 0 {
				return nil, invalid
			}
			ids[q.ID] = true
			seen := map[string]bool{}
			for _, id := range q.Tests {
				if !label.MatchString(id) || seen[id] {
					return nil, invalid
				}
				seen[id] = true
			}
			for _, id := range q.AllowedSkips {
				if !seen[id] {
					return nil, invalid
				}
			}
		}
	}
	return ps, nil
}

// Each line is a signed checkpoint. The trusted producer appends one line
// per completed attempt. The predecessor is the digest of the decoded body.
type Receipt struct {
	Project     string    `json:"project_id"`
	Policy      string    `json:"policy_id"`
	Candidate   string    `json:"candidate"`
	Previous    string    `json:"previous"`
	ID          string    `json:"id"`
	Definition  string    `json:"definition_id"`
	Environment string    `json:"environment_id"`
	Run         string    `json:"run_id"`
	Attempt     int       `json:"attempt"`
	Finished    time.Time `json:"finished_at"`
	Expires     time.Time `json:"expires_at"`
	Conclusion  string    `json:"conclusion"`
	Passed      []string  `json:"passed"`
	Failed      []string  `json:"failed"`
	Skipped     []string  `json:"skipped"`
}
type signed struct {
	Body      []byte `json:"body"`
	Signature []byte `json:"signature"`
}

func receipts(p Policy, known string, now time.Time) ([]Receipt, string, error) {
	data, journal, err := readBounded(p.Journal)
	if err != nil {
		return nil, known, err
	}
	runs, tip, err := validateJournal(p, known, now, data)
	if err == nil && p.Archive != "" && !archiveMatches(p.Archive, journal, data) {
		return runs, tip, errArchive
	}
	return runs, tip, err
}

func validateJournal(p Policy, known string, now time.Time, data []byte) ([]Receipt, string, error) {
	var runs []Receipt
	prev := ""
	anchored := known == ""
	seen := map[string]int{}
	for line := range bytes.SplitSeq(bytes.TrimSpace(data), []byte{'\n'}) {
		var entry signed
		var r Receipt
		if len(runs) >= 1024 || strict(line, &entry) != nil || !ed25519.Verify(p.PublicKey, entry.Body, entry.Signature) || strict(entry.Body, &r) != nil {
			return nil, known, invalid
		}
		key := r.ID + "/" + r.Run
		if r.Project != p.Project || r.Policy != p.ID || r.Previous != prev || !commitID.MatchString(r.Candidate) || !label.MatchString(r.Run) || !label.MatchString(r.ID) || r.Attempt <= seen[key] {
			return nil, known, invalid
		}
		if r.Finished.IsZero() || r.Finished.After(now) || !r.Expires.After(r.Finished) || r.Expires.Sub(r.Finished) > 7*24*time.Hour {
			return nil, known, invalid
		}
		seen[key] = r.Attempt
		prev = digest(string(entry.Body))
		anchored = anchored || prev == known
		runs = append(runs, r)
	}
	if !anchored {
		return nil, known, invalid
	}
	return runs, prev, nil
}

type Check struct {
	Finished    *time.Time      `json:"finished_at,omitempty"`
	Reports     []AttemptReport `json:"reports,omitempty"`
	Previous    []PriorAttempt  `json:"previous_attempts,omitempty"`
	Omitted     int             `json:"omitted_attempts,omitempty"`
	ID          string          `json:"id"`
	Definition  string          `json:"definition_id"`
	Environment string          `json:"environment_id"`
	Run         string          `json:"run_id,omitempty"`
	Attempt     int             `json:"attempt,omitempty"`
	Source      string          `json:"source"`
	Result      string          `json:"result"`
	Freshness   string          `json:"freshness"`
	Required    int             `json:"required"`
	Passed      int             `json:"passed"`
	Failed      int             `json:"failed"`
	Skipped     int             `json:"skipped"`
	Issues      []string        `json:"affected_tests,omitempty"`
	Claim       string          `json:"claim"`
	Expires     *time.Time      `json:"expires_at,omitempty"`
}

func check(q Requirement, head string, runs []Receipt, now time.Time, claims []Claim) (Check, string) {
	c := Check{ID: q.ID, Definition: q.Definition, Environment: q.Environment, Required: len(q.Tests), Result: "missing", Freshness: "unknown", Source: "none", Claim: "absent"}
	var matching []*Receipt
	for i := range runs {
		a := &runs[i]
		if a.ID != q.ID {
			continue
		}
		if a.Candidate != head || a.Definition != q.Definition || a.Environment != q.Environment {
			c.Freshness = "stale"
			continue
		}
		matching = append(matching, a)
	}
	if len(matching) == 0 {
		return c, "check_missing"
	}
	// Keep the journal's append order as the tie-breaker for equal finish times.
	slices.SortStableFunc(matching, func(a, b *Receipt) int { return a.Finished.Compare(b.Finished) })
	last := len(matching) - 1
	latest := matching[last]
	current, reason := attemptResult(q, c, latest, claims)
	if !now.Before(latest.Expires) {
		// Counts and reports still describe the completed attempt.
		current.Freshness, current.Result, current.Claim = "stale", c.Result, c.Claim
		reason = "check_expired"
	}
	current.Omitted = max(0, last-maxPrevious)
	for i := last - 1; i >= current.Omitted; i-- {
		r := matching[i]
		// A previous result describes what happened at completion. It can
		// never supply a current decision or replace an expired latest run.
		prior, _ := attemptResult(q, c, r, claims)
		current.Previous = append(current.Previous, PriorAttempt{
			Run: prior.Run, Attempt: prior.Attempt, Finished: r.Finished, Result: prior.Result,
			Passed: prior.Passed, Failed: prior.Failed, Skipped: prior.Skipped, Reports: prior.Reports,
		})
	}
	return current, reason
}

const maxPrevious = 8

type PriorAttempt struct {
	Run      string          `json:"run_id"`
	Attempt  int             `json:"attempt"`
	Finished time.Time       `json:"finished_at"`
	Result   string          `json:"result"`
	Passed   int             `json:"passed"`
	Failed   int             `json:"failed"`
	Skipped  int             `json:"skipped"`
	Reports  []AttemptReport `json:"reports,omitempty"`
}

func attemptResult(q Requirement, c Check, r *Receipt, claims []Claim) (Check, string) {
	c.Run, c.Attempt, c.Source, c.Expires, c.Finished = r.Run, r.Attempt, "trusted_ci", &r.Expires, &r.Finished
	c.Freshness = "current"
	outcomes := map[string]string{}
	for state, ids := range map[string][]string{"pass": r.Passed, "fail": r.Failed, "skip": r.Skipped} {
		for _, id := range ids {
			if outcomes[id] != "" || !label.MatchString(id) {
				c.Result = "incomplete"
				return c, "invalid_test_ids"
			}
			outcomes[id] = state
		}
	}
	var skipped, missing bool
	for _, id := range q.Tests {
		switch outcomes[id] {
		case "pass":
			c.Passed++
			continue
		case "fail":
			c.Failed++
		case "skip":
			c.Skipped++
			if slices.Contains(q.AllowedSkips, id) {
				continue
			}
			skipped = true
		default:
			missing = true
		}
		if len(c.Issues) < 32 {
			c.Issues = append(c.Issues, id)
		}
	}
	c.Claim, c.Reports = compare(claims, c, *r)
	switch {
	case c.Failed > 0 || r.Conclusion == "failed" || len(r.Failed) > 0:
		c.Result = "failed"
		return c, "check_failed"
	case skipped:
		c.Result = "incomplete"
		return c, "required_tests_skipped"
	case r.Conclusion != "passed" || missing:
		c.Result = "incomplete"
		return c, "check_incomplete"
	default:
		c.Result = "passed"
		return c, ""
	}
}
