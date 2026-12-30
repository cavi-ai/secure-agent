package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestDelayedRetiredBootPreservesActiveGap(t *testing.T) {
	rt := &nodeRuntime{state: &NodeState{}}
	old := time.Now().Add(-10 * time.Minute)
	rt.trackSeq("A", 10, old)
	rt.trackSeq("B", 1, old)
	rt.trackSeq("B", 3, old)
	rt.trackSeq("A", 11, old)
	if rt.state.BootID != "B" || rt.gapCount(time.Now()) != 1 {
		t.Fatalf("retired boot replaced current stream: boot=%s gaps=%d", rt.state.BootID, rt.gapCount(time.Now()))
	}
}

func TestRetiredBootKeepsEvidenceWithoutRollingBackVersion(t *testing.T) {
	s := &Store{nodes: make(map[string]*nodeRuntime)}
	at := time.Now().Add(-10 * time.Minute).UTC().Format(time.RFC3339Nano)
	for _, env := range []Envelope{
		{NodeID: "n", Boot: "old", Seq: 1, Version: "old", Kind: "flag"},
		{NodeID: "n", Boot: "new", Seq: 1, Version: "new", Kind: "flag"},
		{NodeID: "n", Boot: "new", Seq: 3, Version: "new", Kind: "flag"},
		{NodeID: "n", Boot: "old", Seq: 2, Version: "old", Kind: "flag", Payload: json.RawMessage(`{"rule":"late-critical"}`)},
	} {
		s.apply(env, at)
	}
	rt := s.nodes["n"]
	if rt.state.Version != "new" || rt.state.BootID != "new" || rt.gapCount(time.Now()) != 1 || rt.state.Flags != 4 || rt.state.LatestFlag != "late-critical" {
		t.Fatalf("late delivery damaged state: %+v", rt.state)
	}
}

func TestReplaySkipsEnvelopesWithoutSequence(t *testing.T) {
	for _, storage := range []string{"jsonl", "sqlite"} {
		t.Run(storage, func(t *testing.T) {
			dir := t.TempDir()
			original, err := NewStoreWithStorage(dir, storage)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { original.Close() })
			at := time.Now().UTC().Add(-2 * gapGrace).Format(time.RFC3339Nano)
			for _, env := range []Envelope{
				seqEnv("n1", "active", 1), seqEnv("n1", "active", 3),
				seqEnv("n1", "", 4), seqEnv("n1", "invalid", 0),
			} {
				if err := original.log.Append(env, at); err != nil {
					t.Fatal(err)
				}
			}
			if err := original.Close(); err != nil {
				t.Fatal(err)
			}

			replayed, err := NewStoreWithStorage(dir, storage)
			if err != nil {
				t.Fatal(err)
			}
			defer replayed.Close()
			states := replayed.Rollup()
			if len(states) != 1 {
				t.Fatalf("replayed nodes = %d, want 1", len(states))
			}
			if node := states[0]; node.BootID != "active" || node.Gaps != 1 || node.Flags != 2 {
				t.Fatalf("replayed node = %+v, want active boot with one gap and two flags", node)
			}
			mustAppend(t, replayed, seqEnv("n1", "active", 2))
			if node := replayed.Rollup()[0]; node.Gaps != 0 || node.Flags != 3 {
				t.Fatalf("node after late delivery = %+v, want no gaps and three flags", node)
			}
		})
	}
}

func TestLargeSequenceJumpCountsLossWithoutExpandingEveryHole(t *testing.T) {
	rt := &nodeRuntime{state: &NodeState{}}
	old := time.Now().Add(-10 * time.Minute)
	rt.trackSeq("A", 1, old)
	rt.trackSeq("A", 10001, old)
	if got := rt.gapCount(time.Now()); got != 9999 {
		t.Fatalf("gaps = %d", got)
	}
	rt.trackSeq("A", 2, old)
	if got := rt.gapCount(time.Now()); got != 9998 {
		t.Fatalf("late delivery did not close gap: %d", got)
	}
}
