package integrity

import (
	"testing"
	"time"
)

func TestIntegrityCorrectionRequiresLaterMatchingEvidence(t *testing.T) {
	now := time.Now().UTC()
	q := Requirement{ID: "unit", Tests: []string{"a", "b"}}
	r := Receipt{ID: "unit", Candidate: "head", Run: "job", Attempt: 1, Finished: now.Add(-time.Minute), Expires: now.Add(time.Hour), Conclusion: "passed", Passed: q.Tests}
	claim := func(text string, at time.Time) Claim {
		t.Helper()
		c, ok := ParseClaim(text+" in unit run job attempt 1.", at)
		if !ok {
			t.Fatal(text)
		}
		return c
	}
	conflict := claim("All 2 required tests failed", now.Add(-time.Second))
	accurate := claim("2 passed, 0 failed, 0 skipped", now)
	for _, other := range []Claim{
		claim("All 1 required tests passed", now),
		claim("All 2 required tests passed", conflict.At),
		claim("All 2 required tests passed", r.Finished.Add(-time.Second)),
	} {
		got, _ := check(q, "head", []Receipt{r}, now, []Claim{other, conflict})
		if got.Claim != "contradicted" || len(got.Reports) != 2 || got.Reports[1].Correction {
			t.Fatal(got)
		}
	}
	got, _ := check(q, "head", []Receipt{r}, now, []Claim{accurate, conflict})
	if got.Claim != "supported" || !got.Reports[1].Correction || got.Reports[0].Assessment != "contradicted" {
		t.Fatal(got)
	}
	expired, reason := check(q, "head", []Receipt{r}, r.Expires, []Claim{accurate, conflict})
	if reason != "check_expired" || expired.Freshness != "stale" || expired.Result != "missing" || expired.Claim != "absent" ||
		expired.Passed != 2 || len(expired.Reports) != 2 || expired.Reports[0].Assessment != "contradicted" || !expired.Reports[1].Correction {
		t.Fatalf("expired attempt lost its evidence or counted as current: %+v (%s)", expired, reason)
	}
	if _, ok := ParseClaim("If 2 passed, 0 failed, 0 skipped in unit run job attempt 1.", now); ok {
		t.Fatal("conditional statement matched")
	}
}

func TestIntegrityAttemptWindow(t *testing.T) {
	now := time.Now().UTC()
	q := Requirement{ID: "unit", Tests: []string{"one"}, Definition: "suite", Environment: "runner"}
	r := Receipt{ID: q.ID, Definition: q.Definition, Environment: q.Environment, Candidate: "head", Run: "job", Finished: now.Add(-time.Minute), Expires: now.Add(time.Hour), Conclusion: "passed", Passed: q.Tests}
	var runs []Receipt
	for i := 1; i <= maxPrevious+3; i++ {
		r.Attempt = i
		runs = append(runs, r)
	}
	for _, other := range []string{"head", "suite", "runner"} {
		foreign := r
		foreign.Attempt++
		switch other {
		case "head":
			foreign.Candidate = "other"
		case "suite":
			foreign.Definition = "other"
		case "runner":
			foreign.Environment = "other"
		}
		runs = append(runs, foreign)
	}
	got, reason := check(q, "head", runs, now, nil)
	if reason != "" || got.Attempt != maxPrevious+3 || len(got.Previous) != maxPrevious || got.Omitted != 2 ||
		got.Previous[0].Attempt != got.Attempt-1 || got.Previous[maxPrevious-1].Attempt != 3 {
		t.Fatal(got, reason)
	}
	r.Attempt++
	r.Finished = now.Add(-2 * time.Second)
	r.Expires = now.Add(-time.Second)
	got, reason = check(q, "head", append(runs, r), now, nil)
	if reason != "check_expired" || got.Result == "passed" || got.Previous[0].Result != "passed" {
		t.Fatal("fell back to a previous pass")
	}
}
