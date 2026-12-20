package store

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

func TestDomainStoreInterfacesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "events.db"), filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	var cleanup WorkspaceCleanupStore = st
	now := time.Now().UTC().Truncate(time.Second)
	cleanup.PutCleanup(model.CleanupEntry{
		TS:     now,
		Action: "worktree-remove",
		Path:   "/work/demo",
		Bytes:  4096,
	})
	totals, err := cleanup.CleanupTotals(now)
	if err != nil {
		t.Fatalf("CleanupTotals: %v", err)
	}
	if totals.Bytes != 4096 || totals.Count != 1 {
		t.Fatalf("CleanupTotals = %+v, want bytes=4096 count=1", totals)
	}

	var policy PolicyStore = st
	if err := policy.PutGuardRule(GuardRule{Agent: "claude", RuleID: "env-files", Decision: "deny", Source: "test"}); err != nil {
		t.Fatalf("PutGuardRule: %v", err)
	}
	rules, err := policy.ListGuardRules(10)
	if err != nil {
		t.Fatalf("ListGuardRules: %v", err)
	}
	if len(rules) != 1 || rules[0].RuleID != "env-files" || rules[0].Decision != "deny" {
		t.Fatalf("ListGuardRules = %+v, want env-files deny", rules)
	}
	removed, err := policy.DeleteGuardRule("claude", "env-files")
	if err != nil || !removed {
		t.Fatalf("DeleteGuardRule = (%v, %v), want (true, nil)", removed, err)
	}

	var telemetry TelemetryStore = st
	genBefore := telemetry.WriteGeneration()
	if _, err := telemetry.PutEvent(event.Event{
		TS:         now,
		Kind:       event.KindConnOpen,
		PID:        4242,
		RemoteHost: "example.com",
	}); err != nil {
		t.Fatalf("PutEvent: %v", err)
	}
	if telemetry.WriteGeneration() <= genBefore {
		t.Fatalf("WriteGeneration did not advance after PutEvent")
	}
	evs, err := telemetry.QueryEvents(EventFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryEvents: %v", err)
	}
	if len(evs) != 1 || evs[0].RemoteHost != "example.com" {
		t.Fatalf("QueryEvents = %+v, want example.com", evs)
	}
	if _, err := telemetry.PutFlag(model.Flag{
		ID:       "flag-1",
		Rule:     "test-rule",
		Severity: 3,
		Agent:    "claude",
		TS:       now,
	}); err != nil {
		t.Fatalf("PutFlag: %v", err)
	}
	fl, ok, err := telemetry.GetFlag("flag-1")
	if err != nil || !ok || fl.Rule != "test-rule" {
		t.Fatalf("GetFlag = (%+v, %v, %v), want found test-rule", fl, ok, err)
	}
}
