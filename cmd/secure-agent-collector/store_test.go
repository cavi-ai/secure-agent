package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func mustJSONRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSQLiteEnvelopeLogParityWithJSONL(t *testing.T) {
	t.Parallel()
	jsonlDir := filepath.Join(t.TempDir(), "jsonl")
	sqliteDir := filepath.Join(t.TempDir(), "sqlite")
	if err := os.MkdirAll(jsonlDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sqliteDir, 0o700); err != nil {
		t.Fatal(err)
	}

	js, err := NewStoreWithStorage(jsonlDir, "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer js.Close()

	sq, err := NewStoreWithStorage(sqliteDir, "sqlite")
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()

	now := time.Now().UTC()
	ts := func(d time.Duration) string {
		return now.Add(d).Format(time.RFC3339Nano)
	}

	envelopes := []Envelope{
		{
			NodeID:  "n1",
			Kind:    "status",
			TS:      ts(-10 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     1,
			Payload: mustJSONRaw(t, statusPayload{
				Hostname:       "host-1",
				Agents:         2,
				PostureState:   "attention",
				PostureSummary: "1 finding needs review",
				NeedsYou:       1,
				Labels:         map[string]string{"env": "prod"},
				Budget:         &BudgetState{Mode: "enforce", Enforced: true, OverBudget: 1},
			}),
		},
		{
			NodeID:  "n1",
			Kind:    "flag",
			TS:      ts(-9 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     2,
			Payload: mustJSONRaw(t, map[string]any{
				"id":       "flag-1",
				"rule":     "sensitive-read-then-connect",
				"severity": 3,
			}),
		},
		// Intentional sequenced redelivery duplicate (must be ignored by both stores).
		{
			NodeID:  "n1",
			Kind:    "flag",
			TS:      ts(-9 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     2,
			Payload: mustJSONRaw(t, map[string]any{
				"id":       "flag-1",
				"rule":     "sensitive-read-then-connect",
				"severity": 3,
			}),
		},
		// Sequence gap (seq 3 missing before seq 4).
		{
			NodeID:  "n1",
			Kind:    "incident",
			TS:      ts(-8 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     4,
			Payload: mustJSONRaw(t, map[string]any{
				"id":   "inc-1",
				"rule": "sensitive-read-then-connect",
				"risk": "HIGH",
			}),
		},
		{
			NodeID:  "n1",
			Kind:    "guard",
			TS:      ts(-7 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     5,
			Payload: mustJSONRaw(t, map[string]any{"decision": "allow", "rule_id": "ssh"}),
		},
		{
			NodeID:  "n1",
			Kind:    "guard",
			TS:      ts(-6 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     6,
			Payload: mustJSONRaw(t, map[string]any{"decision": "deny", "rule_id": "aws"}),
		},
		{
			NodeID:  "n1",
			Kind:    "session",
			TS:      ts(-5 * time.Minute),
			Version: "1.2.3",
			Payload: mustJSONRaw(t, sessionPayload{
				ID:         "sess-1",
				Harness:    "claude",
				Workspace:  "/repo",
				Repo:       "cavi-ai/secure-agent",
				Branch:     "main",
				Status:     "running",
				StartedAt:  ts(-5 * time.Minute),
				LastSeenAt: ts(-4 * time.Minute),
			}),
		},
		{
			NodeID:  "n1",
			Kind:    "trace",
			TS:      ts(-3 * time.Minute),
			Version: "1.2.3",
			Payload: mustJSONRaw(t, tracePayload{
				Kind:      1,
				TS:        ts(-3 * time.Minute),
				SessionID: "sess-1",
				Tool:      "Bash",
				Model:     "claude-sonnet",
			}),
		},
		{
			NodeID:  "n1",
			Kind:    "flag",
			TS:      ts(-2 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-a",
			Seq:     7,
			Payload: mustJSONRaw(t, map[string]any{
				"id":       "flag-2",
				"rule":     "proxy-secret-leak",
				"severity": 2,
			}),
		},
		{
			NodeID:  "n2",
			Kind:    "flag",
			TS:      ts(-1 * time.Minute),
			Version: "1.2.3",
			Boot:    "boot-b",
			Seq:     1,
			Payload: mustJSONRaw(t, map[string]any{
				"id":       "flag-n2",
				"rule":     "proxy-secret-leak",
				"severity": 3,
			}),
		},
	}

	for i, env := range envelopes {
		if err := js.Append(env); err != nil {
			t.Fatalf("jsonl Append(%d): %v", i, err)
		}
		if err := sq.Append(env); err != nil {
			t.Fatalf("sqlite Append(%d): %v", i, err)
		}
	}

	normalizeRollup := func(nodes []*NodeState) []NodeState {
		out := make([]NodeState, len(nodes))
		for i, n := range nodes {
			cp := *n
			cp.LastSeen = time.Time{}
			cp.LastEvent = time.Time{}
			out[i] = cp
		}
		return out
	}

	if gotJ, gotS := normalizeRollup(js.Rollup()), normalizeRollup(sq.Rollup()); !reflect.DeepEqual(gotJ, gotS) {
		t.Fatalf("Rollup mismatch:\njsonl=%+v\nsqlite=%+v", gotJ, gotS)
	}
	if gotJ, gotS := js.RuleAggregates(), sq.RuleAggregates(); !reflect.DeepEqual(gotJ, gotS) {
		t.Fatalf("RuleAggregates mismatch:\njsonl=%+v\nsqlite=%+v", gotJ, gotS)
	}
	if gotJ, gotS := js.Sessions(), sq.Sessions(); !reflect.DeepEqual(gotJ, gotS) {
		t.Fatalf("Sessions mismatch:\njsonl=%+v\nsqlite=%+v", gotJ, gotS)
	}

	compareQueries := func(label string, kinds map[string]bool, limit int) {
		t.Helper()
		jEv := js.Query("n1", kinds, limit)
		sEv := sq.Query("n1", kinds, limit)
		if len(jEv) != len(sEv) {
			t.Fatalf("%s len mismatch: jsonl=%d sqlite=%d", label, len(jEv), len(sEv))
		}
		for i := range jEv {
			if jEv[i].Envelope.NodeID != sEv[i].Envelope.NodeID ||
				jEv[i].Envelope.Kind != sEv[i].Envelope.Kind ||
				jEv[i].Envelope.Seq != sEv[i].Envelope.Seq ||
				string(jEv[i].Envelope.Payload) != string(sEv[i].Envelope.Payload) {
				t.Fatalf("%s[%d] mismatch: jsonl=%+v sqlite=%+v", label, i, jEv[i].Envelope, sEv[i].Envelope)
			}
		}
	}
	compareQueries("all", nil, 0)
	compareQueries("flags limit 2", map[string]bool{"flag": true}, 2)
	compareQueries("excluded kinds", map[string]bool{"flag": true, "status": false}, 0)
	compareQueries("all kinds excluded", map[string]bool{"flag": false}, 0)
}

func TestSQLiteEnvelopeLogRetentionAndRestartContinuity(t *testing.T) {
	t.Parallel()
	dbPath := filepath.Join(t.TempDir(), "audit ?#%", "collector.db")

	st, err := newStoreWithSQLiteLog(dbPath, 5)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 12; i++ {
		env := Envelope{
			NodeID:  "n1",
			Kind:    "flag",
			TS:      now.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano),
			Version: "1.2.3",
			Boot:    "boot-r",
			Seq:     uint64(i + 1),
			Payload: mustJSONRaw(t, map[string]any{
				"id":       fmt.Sprintf("f-%02d", i),
				"rule":     "proxy-secret-leak",
				"severity": 3,
			}),
		}
		if err := st.Append(env); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}

	got := st.Query("n1", nil, 0)
	if len(got) != 5 {
		t.Fatalf("Query len = %d, want 5 (bounded retention)", len(got))
	}
	for i, wantSeq := range []uint64{12, 11, 10, 9, 8} {
		if got[i].Envelope.Seq != wantSeq {
			t.Fatalf("Query[%d].Seq = %d, want %d", i, got[i].Envelope.Seq, wantSeq)
		}
	}
	var throughID int64
	log := st.log.(*sqliteLog)
	if err := log.db.QueryRow("SELECT through_id FROM rollup_checkpoints WHERE node_id = ?", "n1").Scan(&throughID); err != nil {
		t.Fatal(err)
	}
	if throughID != 10 {
		t.Fatalf("checkpoint through %d, want 10", throughID)
	}

	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("collector.db permissions = %o, want 600", perm)
	}

	beforeRollup := st.Rollup()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(sequenced(st, Envelope{NodeID: "n1", Kind: "status", Payload: json.RawMessage("{}")})); err == nil {
		t.Fatal("append after closing the store succeeded")
	}
	if rows := st.Query("n1", nil, 0); len(rows) != 0 {
		t.Fatal("query returned results after closing the store")
	}

	st2, err := newStoreWithSQLiteLog(dbPath, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	afterRollup := st2.Rollup()
	if len(beforeRollup) != 1 || len(afterRollup) != 1 || afterRollup[0].Flags != beforeRollup[0].Flags || afterRollup[0].Flags != 12 {
		t.Fatalf("rollup lost checkpointed counts across restart: before=%+v after=%+v", beforeRollup, afterRollup)
	}
	if q2 := st2.Query("n1", nil, 0); len(q2) != 5 || q2[0].Envelope.Seq != 12 {
		t.Fatalf("Query after restart unexpected: len=%d", len(q2))
	}

	err = st2.Append(Envelope{
		NodeID:  "n1",
		Kind:    "flag",
		TS:      now.Add(20 * time.Second).Format(time.RFC3339Nano),
		Version: "1.2.3",
		Boot:    "boot-r",
		Seq:     13,
		Payload: mustJSONRaw(t, map[string]any{"id": "f-12", "rule": "proxy-secret-leak", "severity": 3}),
	})
	if err != nil {
		t.Fatalf("post-restart Append: %v", err)
	}
	if r3 := st2.Rollup(); r3[0].Flags != 13 {
		t.Fatalf("post-restart Flags = %d, want 13", r3[0].Flags)
	}
	if q3 := st2.Query("n1", nil, 0); len(q3) != 5 || q3[0].Envelope.Seq != 13 {
		t.Fatalf("post-restart Query unexpected: len=%d", len(q3))
	}
}

func TestNewStoreWithStorageValidation(t *testing.T) {
	t.Parallel()
	if _, err := NewStoreWithStorage(t.TempDir(), "unknown"); err == nil {
		t.Fatal("expected error for unknown storage backend")
	}
	for _, backend := range []string{"", "jsonl", "sqlite"} {
		st, err := NewStoreWithStorage(t.TempDir(), backend)
		if err != nil {
			t.Fatalf("NewStoreWithStorage(%q): %v", backend, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close(%q): %v", backend, err)
		}
	}
}
