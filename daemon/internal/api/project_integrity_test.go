package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
)

func TestProjectIntegrityRoutes(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "workspace")
	if err = os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = root
		cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v", out, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm", "Test baseline")
	head := git("rev-parse", "HEAD")
	st, err := store.Open(filepath.Join(dir, "history.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	q := integrity.Requirement{ID: "unit", Definition: "unit-v2", Environment: "runner", Tests: []string{"first", "second"}}
	p := integrity.Policy{Root: root, Project: "sample", Worktree: "primary", ID: "policy", Journal: filepath.Join(dir, "history"), PublicKey: pub, Claims: true, Required: []integrity.Requirement{q}}
	p.Archive = filepath.Join(dir, "archive.jsonl")
	encode := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	policy := filepath.Join(dir, "policy.json")
	write(policy, encode([]integrity.Policy{p}))
	t.Setenv("SECURE_AGENT_INTEGRITY_POLICY", policy)
	now := time.Now().UTC()
	run := integrity.Receipt{Project: p.Project, Policy: p.ID, Candidate: head, ID: q.ID, Definition: q.Definition, Environment: q.Environment, Run: "build", Attempt: 1, Finished: now, Expires: now.Add(time.Hour), Conclusion: "passed", Passed: q.Tests}
	if err := integrity.AppendReceipt(p.Journal, encode(run), key); err != nil {
		t.Fatal(err)
	}
	cli, producer := filepath.Join(dir, "secure-agent"), filepath.Join(dir, "secure-agent-receipt")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", dir, "./cmd/secure-agent", "./daemon/cmd/secure-agent-receipt")
	build.Dir = "../../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build integrity tools: %v %s", err, output)
	}
	retain := func() {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), producer, "retain", policy, p.Worktree)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("retain: %v %s", err, output)
		}
	}
	retain()
	retain()
	now = time.Now().UTC()
	sess := model.Session{ID: "sample", Workspace: root, Status: model.SessionActive, Harness: "codex", StartedAt: now, LastSeenAt: now}
	if err = st.UpsertSession(sess); err != nil {
		t.Fatal(err)
	}
	notices := make(chan integrity.Notice, 4)
	ctx, cancel := context.WithCancel(t.Context())
	a := newTestAPI(Deps{Store: st, Peers: PeerDeps{Checker: NewPeerChecker()}})
	a.Integrity = integrity.Start(ctx, st, func(n integrity.Notice) { notices <- n })
	defer a.Integrity.Wait()
	defer cancel()
	a.Integrity.Observe(sess)
	select {
	case n := <-notices:
		if n.Revision != 1 || n.Session != sess.ID {
			t.Fatalf("unexpected notification %+v", n)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no recorded baseline")
	}
	mux := a.buildMux()
	get := func(path string) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/sessions/sample/"+path, nil))
		if w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	result := func(path string) json.RawMessage {
		t.Helper()
		var envelope struct {
			Evidence json.RawMessage `json:"project_integrity"`
		}
		if err := json.Unmarshal(get(path), &envelope); err != nil {
			t.Fatal(err)
		}
		return envelope.Evidence
	}
	outcomes := result("outcomes")
	if !bytes.Contains(outcomes, []byte(`"decision":"verified"`)) || !bytes.Equal(outcomes, result("report")) || !bytes.Contains(get("report?format=md"), []byte("2/2 passed")) {
		t.Fatalf("inconsistent evidence %s", outcomes)
	}
	socketDir, err := os.MkdirTemp("", "handoff-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDir)
	socket := filepath.Join(socketDir, "api.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.ServeListener(ctx, listener) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	verify := func(head, revision string, want bool) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), cli, "integrity", "verify", "--session", sess.ID, "--worktree", p.Worktree, "--policy", policy, "--head", head, "--min-revision", revision)
		cmd.Env = append(os.Environ(), "SECURE_AGENT_SOCK="+socket)
		output, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatalf("verify want %t: %v %s", want, err, output)
		}
		if want {
			var summary integrity.Handoff
			if json.Unmarshal(output, &summary) != nil || summary.Assurance != "archived_receipts" || summary.Candidate != head || summary.Checkpoint == "" || bytes.Contains(output, []byte("first")) || bytes.Contains(output, []byte(dir)) {
				t.Fatalf("invalid handoff %s", output)
			}
		}
	}
	verify(head, "1", true)
	verify(head, "2", false)
	verify(strings.Repeat("b", 40), "1", false)
	run.Attempt = 2
	run.Passed = q.Tests[:1]
	run.Skipped = q.Tests[1:]
	run.Finished = time.Now().UTC()
	if err := integrity.AppendReceipt(p.Journal, encode(run), key); err != nil {
		t.Fatal(err)
	}
	if b := result("outcomes"); !bytes.Contains(b, []byte("archive_mismatch")) {
		t.Fatalf("missing archive gap %s", b)
	}
	verify(head, "1", false)
	retain()
	claim, ok := integrity.ParseClaim("All 2 required tests passed in unit run build attempt 2.", time.Now().UTC())
	if !ok {
		t.Fatal("claim not parsed")
	}
	a.Integrity.Claim(sess.ID, claim)
	select {
	case n := <-notices:
		if n.Revision != 2 {
			t.Fatalf("wrong revision %d", n.Revision)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("missing claim notification")
	}
	if b := result("outcomes"); !bytes.Contains(b, []byte("claim_contradicted")) || !bytes.Contains(b, []byte("required_tests_skipped")) || bytes.Contains(b, []byte("All 2 required")) {
		t.Fatalf("wrong assessment %s", b)
	}
	// An older notice arriving after revision two cannot restore the pass.
	verify(head, "1", false)
	run.Attempt = 3
	run.Passed, run.Skipped = q.Tests, nil
	run.Finished = time.Now().UTC()
	if err := integrity.AppendReceipt(p.Journal, encode(run), key); err != nil {
		t.Fatal(err)
	}
	retain()
	retry, ok := integrity.ParseClaim("All 2 required tests passed in unit run build attempt 3.", time.Now().UTC())
	if !ok {
		t.Fatal("retry not parsed")
	}
	a.Integrity.Claim(sess.ID, retry)
	select {
	case n := <-notices:
		if n.Revision != 3 {
			t.Fatal(n)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no recovery notification")
	}
	// A receiver can miss the newest notice and recover on a poll or retry.
	verify(head, "2", true)
	verify(head, "1", true)
	verify(head, "3", true)
	afterRetry := result("outcomes")
	if !bytes.Contains(afterRetry, []byte(`"assessment":"contradicted"`)) || bytes.Contains(afterRetry, []byte(`"correction":true`)) {
		t.Fatalf("a retry obscured the original conflict: %s", afterRetry)
	}
	correction, ok := integrity.ParseClaim("Correction: 1 passed, 0 failed, 1 skipped in unit run build attempt 2.", time.Now().UTC())
	if !ok {
		t.Fatal("correction not parsed")
	}
	a.Integrity.Claim(sess.ID, correction)
	select {
	case n := <-notices:
		if n.Revision != 4 {
			t.Fatal(n)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("missing correction")
	}
	fixed := result("outcomes")
	var projection integrity.Projection
	if err := json.Unmarshal(fixed, &projection); err != nil || len(projection.Records) != 1 || len(projection.Records[0].Checks) != 1 || !bytes.Equal(fixed, result("report")) {
		t.Fatal("inconsistent history")
	}
	check := projection.Records[0].Checks[0]
	if check.Attempt != 3 || check.Claim != "supported" || len(check.Previous) != 2 || check.Previous[0].Attempt != 2 || check.Previous[0].Skipped != 1 ||
		len(check.Previous[0].Reports) != 2 || check.Previous[0].Reports[0].Assessment != "contradicted" || !check.Previous[0].Reports[1].Correction {
		t.Fatal(check)
	}
	md := get("report?format=md")
	if !bytes.Contains(md, []byte("Correction · 1 passed, 0 failed, 1 skipped")) || !bytes.Contains(md, []byte("contradicted")) ||
		bytes.Contains(md, []byte("Correction: 1 passed")) || bytes.Contains(fixed, []byte("All 2 required")) {
		t.Fatal("incomplete or unredacted history")
	}
	verify(head, "4", true)
	write(filepath.Join(root, "local.txt"), []byte("pending"))
	if b := result("outcomes"); !bytes.Contains(b, []byte("refresh_pending")) || bytes.Contains(b, []byte(`"decision":"verified"`)) {
		t.Fatalf("dirty snapshot accepted %s", b)
	}
	verify(head, "3", false)
	if err := os.Remove(filepath.Join(root, "local.txt")); err != nil {
		t.Fatal(err)
	}
	stored, err := st.LoadIntegrity(ctx, sess.ID, p.Worktree)
	if err != nil {
		t.Fatal(err)
	}
	var legacy integrity.State
	if err := json.Unmarshal(stored, &legacy); err != nil {
		t.Fatal(err)
	}
	legacy.Closed = true
	legacy.Record.Revision++
	legacyCheck := &legacy.Record.Checks[0]
	legacyCheck.Finished, legacyCheck.Reports, legacyCheck.Previous, legacyCheck.Omitted = nil, nil, nil, 0
	if err := st.EndSession(sess.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveIntegrity(ctx, sess.ID, p.Worktree, legacy.Record.Revision, encode(legacy)); err != nil {
		t.Fatal(err)
	}
	if b := result("outcomes"); !bytes.Contains(b, []byte(`"decision":"verified"`)) || !bytes.Contains(b, []byte(`"previous_attempts"`)) || bytes.Contains(b, []byte("refresh_pending")) {
		t.Fatalf("legacy record lost verification or retry details: %s", b)
	}
	verify(head, "5", true)
	second := sess
	second.ID = "another-session"
	second.StartedAt = time.Now().UTC()
	second.LastSeenAt = second.StartedAt
	if err := st.UpsertSession(second); err != nil {
		t.Fatal(err)
	}
	const modelID = "z-ai/glm-5.3-flash"
	for _, s := range []model.Session{sess, second} {
		st.PutEvent(event.Event{Kind: event.KindModelCall, SessionID: s.ID, TS: s.StartedAt, Model: modelID, Provider: "openrouter"})
	}
	disagreement, ok := integrity.ParseClaim("All 2 required tests failed in unit run build attempt 3.", time.Now().UTC())
	if !ok {
		t.Fatal("missing comparison")
	}
	a.Integrity.Claim(second.ID, disagreement)
	select {
	case n := <-notices:
		if n.Session != second.ID {
			t.Fatal(n)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("missing second session")
	}
	if err := st.EndSession(second.ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	patterns := func(args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), cli, append([]string{"integrity", "patterns"}, args...)...)
		cmd.Env = append(os.Environ(), "SECURE_AGENT_SOCK="+socket)
		output, err := cmd.CombinedOutput()
		if err != nil || bytes.Contains(output, []byte(dir)) || bytes.Contains(output, []byte(second.ID)) || bytes.Contains(output, []byte("required tests")) {
			t.Fatalf("patterns: %v %s", err, output)
		}
		return output
	}
	if b := patterns(); !bytes.Contains(b, []byte("Model "+modelID+" · 2/2 sessions with conflicts · 1 corrected · 1 unresolved · recurring")) {
		t.Fatalf("missing recurring conflict: %s", b)
	}
	if b := patterns("--json", "--limit", "1"); !bytes.Contains(b, []byte(`"more_sessions":true`)) || !bytes.Contains(b, []byte(`"`+modelID+`":`)) || bytes.Contains(b, []byte(`"recurring":true`)) {
		t.Fatalf("one session cannot recur: %s", b)
	}
	write(p.Journal, []byte("{}"))
	if b := result("report"); !bytes.Contains(b, []byte("journal_unavailable")) {
		t.Fatalf("tampering accepted %s", b)
	}
	verify(head, "5", false)
	if b := patterns("--json"); !bytes.Contains(b, []byte(`"unavailable":2`)) || bytes.Contains(b, []byte(modelID)) {
		t.Fatalf("tampered evidence counted: %s", b)
	}
}
