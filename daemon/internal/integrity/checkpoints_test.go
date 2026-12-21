package integrity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIntegrityArchiveRollback(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	req := Requirement{ID: "unit", Definition: "suite", Environment: "runner", Tests: []string{"first"}}
	p := Policy{Root: filepath.Join(dir, "repo"), Project: "sample", Worktree: "primary", ID: "policy", PublicKey: pub,
		Journal: filepath.Join(dir, "journal"), Archive: filepath.Join(dir, "archive"), Required: []Requirement{req}}
	if err := os.Mkdir(p.Root, 0700); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, "policy.json")
	encode := func(value any) []byte {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write(policy, encode([]Policy{p}))
	now := time.Now().UTC()
	head := strings.Repeat("a", 40)
	r := Receipt{Project: p.Project, Policy: p.ID, Candidate: head, ID: req.ID, Definition: req.Definition, Environment: req.Environment,
		Run: "job", Attempt: 1, Finished: now.Add(-2 * time.Hour), Expires: now.Add(-time.Hour), Conclusion: "passed", Passed: req.Tests}
	issue := func() {
		t.Helper()
		if err := AppendReceipt(p.Journal, encode(r), key); err != nil {
			t.Fatal(err)
		}
		if err := Retain(policy, p.Worktree); err != nil {
			t.Fatal(err)
		}
	}
	issue()
	prefix := read(p.Archive)
	state := State{Base: Snapshot{Head: head}, Current: Snapshot{Head: head}}
	if got := evaluate(p, state, "session", now); got.Decision != "unverified" || got.Checks[0].Freshness != "stale" {
		t.Fatal(got)
	}
	r.Attempt++
	r.Finished, r.Expires = now.Add(-time.Minute), now.Add(time.Hour)
	issue()
	full := read(p.Archive)
	if !bytes.HasPrefix(full, prefix) || !bytes.Equal(full, read(p.Journal)) {
		t.Fatal("archive lost its original prefix")
	}
	got := evaluate(p, state, "session", now)
	local := p
	local.Archive = ""
	if signed := evaluate(local, state, "session", now); signed.Decision != "verified" || signed.Assurance != "signed_journal" {
		t.Fatalf("standalone signed policy changed: %+v", signed)
	}
	got.Observed, got.Revision = now, 2
	reply := func() []byte {
		return encode(map[string]any{"session_id": "session", "observed_at": now, "project_integrity": Projection{Version: 1, Records: []IntegrityRecord{got}}})
	}
	verify := func(body []byte, want bool) {
		t.Helper()
		_, err := VerifyCurrent(body, policy, p.Worktree, "session", head, 2)
		if (err == nil) != want {
			t.Fatalf("verification expected %t: %v", want, err)
		}
	}
	current := reply()
	verify(current, true)
	got.Checks[0].Previous[0].Skipped = 1
	verify(reply(), false)
	got.Checks[0].Previous[0].Skipped = 0
	got.Checks[0].Reports = []AttemptReport{{At: now, Failed: 1, Assessment: "supported"}}
	got.Checks[0].Claim = "supported"
	verify(reply(), false)
	got.Checks[0].Claim = "absent"
	got.Checks[0].Reports = nil
	write(p.Journal, append(bytes.Clone(full), '\n'))
	verify(current, false)
	write(p.Journal, full)
	verify(bytes.Replace(current, []byte(`"partial":false,`), nil, 1), false)
	verify(bytes.Replace(current, []byte(`"passed":1`), []byte(`"passed":2`), 1), false)
	verify(bytes.Replace(current, []byte(`"revision":2`), []byte(`"revision":1`), 1), false)
	write(p.Journal, prefix)
	if err := Retain(policy, p.Worktree); err == nil || !bytes.Equal(read(p.Archive), full) {
		t.Fatal("rollback replaced the archive")
	}
	verify(current, false)
	write(p.Journal, full)
	write(p.Archive, bytes.Replace(full, []byte("body"), []byte("void"), 1))
	if err := Retain(policy, p.Worktree); err == nil {
		t.Fatal("repaired divergent history")
	}
	verify(current, false)
	if err := os.Remove(p.Archive); err != nil {
		t.Fatal(err)
	}
	verify(current, false)
	if err := os.Link(p.Journal, p.Archive); err != nil {
		t.Fatal(err)
	}
	verify(current, false)
}
