package integrity

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIntegritySignals(t *testing.T) {
	for _, tc := range []struct{ name, before, after, kind string }{
		{"guard_test.go", "func TestKeep(t *testing.T) {}", "", "test_definition_removed"},
		{"guard.go", "func (a *App) Keep() {}", "", "declaration_removed"},
		{"guard.test.js", "it('works', fn)", "it.skip('works', fn)", "test_selection_changed"},
		{"ci.yml", "run: verify", "run: verify || true", "errors_suppressed"},
		{"guard.py", "", "except ValueError: pass", "errors_suppressed"},
	} {
		got := compareSource(tc.name, []byte(tc.before), []byte(tc.after))
		if len(got) != 1 || got[0].Kind != tc.kind || got[0].Count != 1 {
			t.Fatalf("%s %+v", tc.name, got)
		}
	}
	if got := compareSource("guard_test.go", nil, []byte("// t.Skip()")); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestIntegrityHostedEvidence(t *testing.T) {
	p := Provider{Kind: "github", Repo: "example/sample", Jobs: []string{"unit"}}
	head := strings.Repeat("a", 40)
	run := `{"name":"unit","id":7,"status":"completed","conclusion":"success","head_sha":"` + head + `","app":{"id":15368}}`
	body := `{"total_count":1,"check_runs":[` + run + `]}`
	jobs, gap := p.jobs([]byte(body), head)
	if !p.valid() || gap != "" || len(jobs) != 1 || jobs[0].Result != "passed" {
		t.Fatalf("%v %s", jobs, gap)
	}
	for _, bad := range []string{
		strings.Replace(body, head, "wrong", 1), strings.Replace(body, "15368", "42", 1),
		strings.Replace(body, "count\":1", "count\":2", 1),
		`{"total_count":2,"check_runs":[` + run + "," + run + `]}`,
	} {
		if _, gap := p.jobs([]byte(bad), head); gap == "" {
			t.Fatal("accepted mismatched, truncated or ambiguous CI data")
		}
	}
	now := time.Now()
	s := State{Current: Snapshot{Head: head}, Hosted: &Hosted{Checked: now, Scope: p.scope(), Provider: p.Kind, Head: head, Jobs: jobs}}
	policy := Policy{CI: &p, Observe: true, Claims: true}
	claim, ok := AdvisoryClaim("All tests passed.", now)
	if !ok {
		t.Fatal("missing advisory")
	}
	s.Claims = []Claim{claim}
	r := evaluate(policy, s, "session", now)
	if r.Decision != "unverified" || !slices.Contains(r.Gaps, "job_results_only") || r.Advisory != "reported_success" {
		t.Fatal(r)
	}
	if _, ok := AdvisoryClaim("If tests passed, ship.", now); ok {
		t.Fatal("conditional interpreted as a result")
	}
	s.Hosted.Jobs[0].Result = "skipped"
	if r := evaluate(policy, s, "session", now); r.Decision != "review" || slices.Contains(r.Reasons, "claim_contradicted") {
		t.Fatal(r)
	}
	s.Current.Unstaged = 1
	if r := evaluate(policy, s, "session", now); r.Hosted != nil {
		t.Fatal("reused clean results for a changed workspace")
	}
	s.Current.Unstaged = 0
	p.Repo = "other/sample"
	if r := evaluate(policy, s, "session", now); r.Hosted != nil {
		t.Fatal("reused results for another repository")
	}
}

func TestIntegrityForgejoStatus(t *testing.T) {
	p := Provider{Kind: "forgejo", Origin: "https://ci.example.invalid", Repo: "example/sample", Jobs: []string{"lint", "unit"}}
	body := []byte(`{"sha":"subject","total_count":1,"state":"success","statuses":[{"id":21,"context":"lint","status":"failure"}]}`)
	jobs, gap := p.jobs(body, "subject")
	if !p.valid() || gap != "" || len(jobs) != 2 || jobs[0].Result != "failed" || jobs[1].Result != "missing" {
		t.Fatalf("%v %s", jobs, gap)
	}
	if _, gap := p.jobs(body, "other"); gap != "ci_wrong_revision" {
		t.Fatal(gap)
	}
	p.Origin = "https://user:password@ci.example.invalid"
	if p.valid() {
		t.Fatal("accepted credentials in endpoint")
	}
}
