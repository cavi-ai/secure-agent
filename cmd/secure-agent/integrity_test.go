package main

import (
	"strings"
	"testing"
	"time"
)

func TestIntegrityHistory(t *testing.T) {
	row := sessionRow{ID: "session", Harness: "claude", Workspace: "/sample"}
	body := `{"session":{"id":"session","harness":"claude","workspace":"/sample"},"tool_calls":4,"tools":[{"count":4,"errors":1}],"evidence":{"events":{"available":true}}}`
	s := sessionSummary{Harness: row.Harness, Started: time.Date(2026, 7, 31, 23, 0, 0, 0, time.UTC), Decision: "unverified"}
	if !summarizeSession([]byte(body), row, &s) || !s.Partial || s.Errors != 1 || s.Calls != 4 || s.Decision != "unverified" {
		t.Fatalf("legacy coverage %+v", s)
	}
	h := historyReport{ByHarness: map[string]harnessCounts{}, ByProvider: map[string]harnessCounts{}, ByMonth: map[string]map[string]harnessCounts{}}
	h.add(s)
	h.add(sessionSummary{Harness: "codex", Provider: "openai", Started: s.Started.Add(time.Hour), Decision: "review"})
	if !h.Partial || h.ByHarness["claude"].Unverified != 1 || h.ByMonth["2026-08"]["openai"].Review != 1 || h.ByMonth["2026-07"]["unknown"].Errors != 1 {
		t.Fatal(h)
	}
	for _, bad := range []string{strings.Replace(body, "/sample", "/other", 1), strings.Replace(body, "claude", "codex", 1), strings.Replace(body, `"errors":1`, `"errors":5`, 1)} {
		if summarizeSession([]byte(bad), row, &sessionSummary{}) {
			t.Fatal("accepted inconsistent historical data")
		}
	}
	empty := strings.TrimSuffix(body, "}") + `,"project_integrity":{"schema_version":1,"partial":false,"records":[{"decision":"verified","candidate":{"kind":"commit","id":"candidate"}}]}}`
	if !summarizeSession([]byte(empty), row, &s) || s.Decision == "verified" || !s.Partial {
		t.Fatal("trusted an empty check set")
	}
}
