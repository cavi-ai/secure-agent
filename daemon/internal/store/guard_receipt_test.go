package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGuardResultsRetainExactPermissionAndReadFailures(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Unknown optional metadata remains unknown for old records.
	for _, raw := range []string{
		`{"id":"new","session_id":"owned","rule_id":"r","verdict":"allow","scope":"exact","resolution_id":"prompt","scope_ids":["permission"],"reason":""}`,
		`{"id":"old","session_id":"owned","rule_id":"r","verdict":"deny","scope":"once"}`,
		`{"id":"foreign","session_id":"other","rule_id":"r","verdict":"allow","scope":"once"}`,
	} {
		var d GuardDecision
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatal(err)
		}
		d.At = time.Now().UTC().Format(time.RFC3339Nano)
		s.PutGuardDecisionForTest(d)
	}
	out := s.SessionOutcomes("owned")
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"guards":[`) || !strings.Contains(string(b), `"scope_ids":["permission"]`) || strings.Contains(string(b), `foreign`) {
		t.Fatalf("missing or crossed receipt: %s", b)
	}
	if _, err := s.db.Exec(`ALTER TABLE guard_decisions RENAME TO unavailable_guards`); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(s.SessionOutcomes("owned"))
	var history struct {
		Evidence map[string]ReportSourceEvidence
	}
	if err := json.Unmarshal(b, &history); err != nil {
		t.Fatal(err)
	}
	if e, ok := history.Evidence["guards"]; !ok || e.Available {
		t.Fatalf("failed guard read reported available: %s", b)
	}
}

func TestGuardReceiptUnreadableSourceIsUnavailable(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "e.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(`INSERT INTO guard_decisions(id,session_id,rule_id,verdict,scope,at) VALUES ('d','session','env','allow','always',?)`, time.Now().UTC().Format(guardDecisionTimeLayout)); err != nil {
		t.Fatal(err)
	}
	rows, err := s.GuardDecisionHistory("session", 200)
	if err != nil || len(rows) != 1 || rows[0].ID != "d" || rows[0].ResolutionID != "" || len(rows[0].ScopeIDs) != 0 {
		t.Fatalf("empty receipt gained metadata: %+v %v", rows, err)
	}
	for _, raw := range []string{`{broken`, `{"scope_ids":"wrong-type"}`} {
		if _, err := s.db.Exec(`UPDATE guard_decisions SET receipt_json=?`, raw); err != nil {
			t.Fatal(err)
		}
		out := s.SessionOutcomes("session")
		if out.Evidence.Guards.Available || len(out.Guards) != 0 || !out.Evidence.Reviews.Available {
			t.Fatalf("bad source erased siblings or escaped: %+v", out)
		}
	}
}
