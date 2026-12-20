package integrity

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSubjectChanges(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run("init", "-q")
	write("test.txt", "original")
	run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm", "Test baseline")
	p := Policy{Root: dir, Protected: []string{"test.txt"}}
	s, err := capture(t.Context(), p)
	if err != nil || s.Untracked != 1 || s.clean() {
		t.Fatalf("%+v %v", s, err)
	}
	run("add", "test.txt")
	write("test.txt", "changed")
	after, err := capture(t.Context(), p)
	if err != nil || after.Digest == s.Digest || after.Staged != 1 || after.Unstaged != 1 || after.Protected[digest("test.txt")] == s.Protected[digest("test.txt")] {
		t.Fatalf("%+v %v", after, err)
	}
	write("test_guard.py", "def test_guard():\n    assert private_value\n    assert second\n")
	run("add", "test_guard.py")
	run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "Add guard")
	write("test_guard.py", "def test_guard():\n    assert second\n")
	p, err = Discover(t.Context(), dir, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	record, err := Inspect(t.Context(), p, "HEAD")
	if err != nil || record.Decision != "review" || len(record.Signals) != 1 || record.Signals[0].Line != 2 || record.Signals[0].Kind != "assertions_removed" || record.LocalPaths[record.Signals[0].FileID] != "test_guard.py" {
		t.Fatalf("%+v %v", record, err)
	}
	body, err := json.Marshal(record)
	if err != nil || strings.Contains(string(body), "test_guard.py") || strings.Contains(string(body), "private_value") || strings.Contains(string(body), dir) {
		t.Fatal("local evidence escaped")
	}
	t.Setenv("SECURE_AGENT_INTEGRITY_POLICY", filepath.Join(dir, "policy.json"))
	if Enroll(p) == nil {
		t.Fatal("enrolled inside the checkout")
	}
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECURE_AGENT_INTEGRITY_POLICY", filepath.Join(parent, "policy.json"))
	if err := Enroll(p); err != nil {
		t.Fatal(err)
	}
	ps, err := policies(PolicyPath())
	if err != nil || len(ps) != 1 || !ps[0].Observe || !ps[0].Claims || Enroll(p) == nil {
		t.Fatalf("invalid enrollment or overwrite: %v", err)
	}
}

func TestCheckAndClaim(t *testing.T) {
	now := time.Now().UTC()
	q := Requirement{ID: "unit", Tests: []string{"one", "two"}}
	r := Receipt{ID: "unit", Candidate: "abc", Run: "build", Attempt: 2, Conclusion: "passed", Passed: []string{"one"}, Skipped: []string{"two"}, Finished: now, Expires: now.Add(time.Hour)}
	claim, ok := ParseClaim("All 2 required tests passed in unit run build attempt 2.", now)
	if !ok {
		t.Fatal("explicit claim missed")
	}
	c, reason := check(q, "abc", []Receipt{r}, now, []Claim{claim})
	if reason != "required_tests_skipped" || c.Claim != "contradicted" || c.Skipped != 1 {
		t.Fatalf("%+v %s", c, reason)
	}
	r.Attempt = 3
	r.Passed = []string{"one", "two"}
	r.Skipped = nil
	c, reason = check(q, "abc", []Receipt{r}, now, []Claim{claim})
	if reason != "" || c.Result != "passed" || c.Claim != "absent" {
		t.Fatalf("%+v %s", c, reason)
	}
	if _, reason = check(q, "xyz", []Receipt{r}, now, nil); reason != "check_missing" {
		t.Fatal(reason)
	}
	r.Failed = []string{"one"}
	if _, reason = check(q, "abc", []Receipt{r}, now, nil); reason != "invalid_test_ids" {
		t.Fatal(reason)
	}
}

func TestClaimAmbiguity(t *testing.T) {
	for _, text := range []string{"All tests passed", "I expect all tests to pass", "All 2 required tests passed in unit run build attempt 2. Actually, one failed."} {
		if _, ok := ParseClaim(text, time.Now()); ok {
			t.Fatal(text)
		}
	}
}

func TestIntegrityJournal(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p := Policy{PublicKey: pub, Journal: filepath.Join(t.TempDir(), "runs")}
	r := Receipt{ID: "unit", Candidate: strings.Repeat("a", 40), Run: "build", Attempt: 1, Finished: now, Expires: now.Add(time.Hour)}
	body, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(key, body)
	write := func() {
		line, err := json.Marshal(signed{body, sig})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(p.Journal, line, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if runs, _, err := receipts(p, "", now); err != nil || len(runs) != 1 {
		t.Fatal(err)
	}
	if _, _, err := receipts(p, "missing", now); err == nil {
		t.Fatal("accepted rollback")
	}
	sig[0] ^= 1
	write()
	if _, _, err := receipts(p, "", now); err == nil {
		t.Fatal("accepted modified evidence")
	}
}
