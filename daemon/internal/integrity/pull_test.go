package integrity

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestIntegrityMultiplePendingJobs(t *testing.T) {
	now := time.Now()
	p := Provider{Kind: "github", Repo: "example/sample", Jobs: []string{"unit", "lint"}}
	s := Snapshot{Head: strings.Repeat("a", 40)}
	h := &Hosted{Scope: p.scope(), Provider: p.Kind, Checked: now, Head: s.Head, Jobs: []Job{{Name: "unit"}, {Name: "lint"}}}
	for _, result := range []string{"incomplete", "failed"} {
		h.Jobs[0].Result, h.Jobs[1].Result = result, result
		r := evaluate(Policy{Observe: true, CI: &p}, State{Current: s, Hosted: h}, "session", now)
		codes := r.Gaps
		if result == "failed" {
			codes = r.Reasons
		}
		if len(codes) != 1 || codes[0] != "ci_"+result || len(r.Hosted.Jobs) != 2 {
			t.Fatalf("unexpected summary: %+v", r)
		}
	}
}

func TestIntegrityPullIdentity(t *testing.T) {
	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	body := `{"number":17,"draft":false,"merged":false,"state":"open","base":{"sha":"` + base + `","repo":{"full_name":"Example/sample"}},"head":{"sha":"` + head + `","repo":{"full_name":"fork/sample"}}}`
	pr, err := parsePull([]byte(body), "example/sample", 17)
	if err != nil || pr.Base != base || pr.eligible(head) != nil || pr.eligible(base) == nil {
		t.Fatalf("incorrect PR identity %+v %v", pr, err)
	}
	for _, bad := range []string{
		strings.Replace(body, "Example/sample", "different/sample", 1),
		strings.Replace(body, "17", "23", 1),
		strings.Replace(body, head, "short", 1),
		strings.Replace(body, `"draft":false,`, "", 1),
		strings.Replace(body, `"merged":false`, `"merged":true`, 1),
	} {
		if _, err := parsePull([]byte(bad), "example/sample", 17); err == nil {
			t.Fatal("unbound pull request accepted")
		}
	}
	for _, closed := range []string{
		strings.Replace(body, "open", "closed", 1),
		strings.Replace(body, `"draft":false`, `"draft":true`, 1),
	} {
		pr, err := parsePull([]byte(closed), "example/sample", 17)
		if err != nil || pr.eligible(head) == nil {
			t.Fatal("expected a reviewable pull request ineligible for handoff")
		}
	}
}

func TestIntegrityPullChanges(t *testing.T) {
	for _, tc := range []struct{ base, head, want string }{
		{"failed", "passed", "now_passing"}, {"failed", "failed", "failed_on_both"},
		{"passed", "failed", "new_failure"}, {"passed", "passed", "passed_on_both"},
		{"skipped", "failed", "inconclusive"}, {"missing", "passed", "inconclusive"},
		{"passed", "incomplete", "inconclusive"}, {"passed", "skipped", "inconclusive"},
	} {
		if got := jobChange(tc.base, tc.head); got != tc.want {
			t.Fatalf("%+v got %s", tc, got)
		}
	}
	const matrixJob = "unit (linux, amd64)"
	p := Provider{Kind: "github", Repo: "example/sample", Jobs: []string{matrixJob}}
	if !p.valid() {
		t.Fatalf("rejected matrix check name %q", matrixJob)
	}
	pr := PullRequest{Base: strings.Repeat("a", 40), Head: strings.Repeat("b", 40)}
	url := "https://github.com/example/sample/actions/runs/43/job/17"
	run := `{"id":17,"name":"` + matrixJob + `","app":{"id":15368},"status":"completed","conclusion":"success","head_sha":"` + pr.Head + `","html_url":"` + url + `"}`
	nearMatch := strings.Replace(run, matrixJob, "unit (linux amd64)", 1)
	data := `{"total_count":2,"check_runs":[` + nearMatch + `,` + run + `]}`
	jobs, gap := p.jobs([]byte(data), pr.Head)
	head := &Hosted{Scope: p.scope(), Head: pr.Head, Provider: p.Kind, Jobs: jobs, Gap: gap}
	base := &Hosted{Scope: p.scope(), Head: pr.Base, Provider: p.Kind, Jobs: []Job{{Name: matrixJob, Result: "failed"}}}
	review := PullReview{PullRequest: pr}
	review.compare(p, base, head)
	if got := review.Changes[0]; got.Change != "now_passing" || got.HeadURL != url {
		t.Fatal(got)
	}
	if b, err := json.Marshal(head); err != nil || strings.Contains(string(b), p.Repo) {
		t.Fatal("repository link leaked outside explicit PR review")
	}
	base.Gap = "ci_ambiguous"
	review = PullReview{PullRequest: pr}
	review.compare(p, base, head)
	if review.BaseGap == "" || review.Changes[0].Change != "inconclusive" {
		t.Fatal("used partial baseline")
	}
	base.Gap = ""
	base.Head = pr.Head
	review = PullReview{PullRequest: pr}
	review.compare(p, base, head)
	if review.Changes[0].Change != "inconclusive" {
		t.Fatal("compared a different baseline")
	}
	for _, bad := range []string{url + "?secret", url + "1", strings.Replace(url, "43", "../run", 1), strings.Replace(url, p.Repo, "other/repo", 1), strings.Replace(url, "github.com", "github.com.example.invalid", 1)} {
		if githubJobLink(p.Repo, bad, 17) != "" {
			t.Fatal("unsafe job link accepted")
		}
	}
}
