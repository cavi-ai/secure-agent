package main

import (
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestPatternsCountSessionsAcrossProjects(t *testing.T) {
	const sample = `{
  "session":{"id":"one","harness":"claude"},
  "evidence":{"events":{"available":true}},
  "model_calls":2,"models":[{"model":"example","calls":2}],
  "project_integrity":{"schema_version":1,"records":[{
   "assurance":"signed_journal","project_id":"alpha","checkpoint":"tip","candidate":{"kind":"commit","id":"head"},
   "checks":[{"source":"trusted_ci","reports":[{"assessment":"supported"}],
    "previous_attempts":[{"reports":[{"assessment":"contradicted"},{"assessment":"contradicted"}]},
     {"reports":[{"assessment":"contradicted"},{"assessment":"supported","correction":true}]}]}]
  }]}
 }`
	var x sessionEvidence
	if err := json.Unmarshal([]byte(sample), &x); err != nil {
		t.Fatal(err)
	}
	p := newPatternReport()
	p.observe(x)
	if p.Totals.Unresolved != 1 || p.Totals.Recurring || p.Totals.Conflicts != 1 {
		t.Fatal(p.Totals)
	}
	r := &x.Integrity.Records[0]
	x.Session.ID, x.Session.Harness, r.Project = "two", "codex", "beta"
	r.Checks[0].Previous = r.Checks[0].Previous[1:]
	r.Checks[0].Omitted = 3
	p.observe(x)
	x.Session.ID = "three"
	r.Checks[0].Previous = nil
	r.Checks[0].Omitted = 0
	p.observe(x)
	want := patternCounts{Compared: 3, Conflicts: 2, Corrected: 1, Unresolved: 1, Recurring: true}
	if p.Totals != want || *p.ByModel["example"] != want || p.Partial != 1 || p.ByHarness["codex"].Recurring || p.ByProject["beta"].Recurring || p.ByProject["alpha"].Unresolved != 1 || p.ByProject["beta"].Compared != 2 {
		t.Fatalf("unexpected group counts %+v", p)
	}
	if len(p.Conflicts) != 2 || p.Conflicts[0].Corrected || !p.Conflicts[1].Corrected || p.Conflicts[0].Ref != sessionReference("one") {
		t.Fatal(p.Conflicts)
	}
	x.Session.ID = "four"
	r.Checks[0].Reports[0].Assessment = "unclear"
	p.observe(x)
	x.Session.ID = "five"
	r.Checks[0].Reports[0].Assessment = "contradicted"
	r.Assurance = "hosted_jobs"
	p.observe(x)
	x.Session.ID = "six"
	r.Assurance = "signed_journal"
	r.Gaps = []string{"archive_mismatch"}
	p.observe(x)
	if p.Totals != want || p.Unavailable != 1 {
		t.Fatal(p)
	}
}

func TestPatternsModelCoverage(t *testing.T) {
	for _, tc := range []struct{ provider, models, want string }{
		{"", `[{"model":"first","calls":1},{"model":"second","calls":1}]`, "mixed"},
		{"", `[{"model":"first","calls":1}]`, "unknown"},
		{"", `[{"model":"local/path","calls":2}]`, "unknown"},
		{"", `[]`, "unknown"},
		{"openrouter", `[{"model":"z-ai/glm-5.3-flash","calls":2}]`, "z-ai/glm-5.3-flash"},
		{"anthropic", `[{"model":"anthropic/claude-sonnet-4-5","calls":2}]`, "anthropic/claude-sonnet-4-5"},
		{"anthropic", `[{"model":"local/path","calls":2}]`, "unknown"},
		{"ollama", `[{"model":"ollama/path","calls":2}]`, "unknown"},
		{"openrouter", `[{"model":"/home/model","calls":2}]`, "unknown"},
		{"openrouter", `[{"model":"C:/model","calls":2}]`, "unknown"},
		{"openrouter", `[{"model":"vendor/workspace/model","calls":2}]`, "unknown"},
	} {
		var x sessionEvidence
		if err := json.Unmarshal([]byte(`{"model_calls":2,"evidence":{"events":{"available":true}},"models":`+tc.models+`}`), &x); err != nil {
			t.Fatal(err)
		}
		x.Provider = tc.provider
		if m := x.observedModel(); m != tc.want {
			t.Fatalf("%s %s: got %q, want %q", tc.provider, tc.models, m, tc.want)
		}
		x.Evidence.Events.AtLimit = true
		if x.observedModel() != "unknown" {
			t.Fatal("truncated events identified a model")
		}
	}
	for _, args := range []string{"--limit 0", "--limit 51", "extra"} {
		if err := runPatterns(nil, strings.Fields(args), io.Discard); err == nil {
			t.Fatal(args)
		}
	}
}
