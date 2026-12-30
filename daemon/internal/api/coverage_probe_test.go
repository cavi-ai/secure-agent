package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/daemon/internal/hookconfig"
)

func coverageProbeFixture(t *testing.T) (*API, string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".claude", "hooks")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"secret_guard.py", "guard_rules.py", "daemon_client.py", "capability_policy.py", "instruction_scanner.py", "activity_log.py", "injection_scan.py", "guard-rules.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return newTestAPI(Deps{SocketPath: "", Store: testStore(t), Killer: nil, Status: func() Status { return Status{Running: true, Agents: []AgentSummary{{PID: 40, Name: "claude"}}} }}), dir
}

func TestCoverageProbeIncludesSplitGuardDependency(t *testing.T) {
	_, dir := coverageProbeFixture(t)
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rules := filepath.Join(dir, "guard_rules.py")
	if err := os.Remove(rules); err != nil {
		t.Fatal(err)
	}
	if _, _, err := coverageProbeFingerprint("claude"); err != nil {
		t.Fatalf("a guard with no rules module must fingerprint: %v", err)
	}
	write("secret_guard.py", hookconfig.SplitGuardHeader)
	if _, _, err := coverageProbeFingerprint("claude"); !os.IsNotExist(err) {
		t.Fatalf("split guard without rules was accepted: %v", err)
	}
	write("guard_rules.py", "initial rules")
	_, initial, err := coverageProbeFingerprint("claude")
	if err != nil {
		t.Fatal(err)
	}
	write("guard_rules.py", "updated rules")
	_, updated, err := coverageProbeFingerprint("claude")
	if err != nil || updated == initial {
		t.Fatalf("changed rules did not invalidate fingerprint: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "daemon_client.py")); err != nil {
		t.Fatal(err)
	}
	write("secret_guard.py", hookconfig.SplitGuardHeader+"# secure-agent-hook-dependency: daemon_client.py\n")
	if _, _, err := coverageProbeFingerprint("claude"); !os.IsNotExist(err) {
		t.Fatalf("multi-dependency guard without daemon_client.py was accepted: %v", err)
	}
	write("daemon_client.py", "initial client")
	_, clientInitial, err := coverageProbeFingerprint("claude")
	if err != nil {
		t.Fatal(err)
	}
	write("daemon_client.py", "updated client")
	_, clientUpdated, err := coverageProbeFingerprint("claude")
	if err != nil || clientUpdated == clientInitial {
		t.Fatalf("changed daemon_client.py did not invalidate fingerprint: %v", err)
	}
}

func probePost(a *API, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.buildMux().ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(body)))
	return w
}

func TestCoverageProbeRequiresHookRoundTripAndConfigurationContinuity(t *testing.T) {
	a, dir := coverageProbeFixture(t)
	w := probePost(a, "/coverage/probe", `{"harness":"claude"}`)
	if w.Code != 200 {
		t.Fatalf("start probe: %d %s", w.Code, w.Body.String())
	}
	var challenge struct{ ID, Path string }
	if err := json.Unmarshal(w.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	if challenge.ID == "" || challenge.Path == "" {
		t.Fatal("no inert challenge")
	}
	complete, _ := json.Marshal(map[string]any{"id": challenge.ID, "passed": true})
	if got := probePost(a, "/coverage/probe", string(complete)); got.Code != 409 {
		t.Fatalf("client invented a pass without daemon receipt: %d", got.Code)
	}
	query, _ := json.Marshal(map[string]any{"agent": "claude", "tool": "Read", "path": challenge.Path, "rule_id": "coverage-probe", "probe_id": challenge.ID})
	got := probePost(a, "/guard/decision", string(query))
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"verdict":"deny"`) {
		t.Fatalf("inert decision: %d %s", got.Code, got.Body.String())
	}
	if got := probePost(a, "/coverage/probe", string(complete)); got.Code != 200 || !strings.Contains(got.Body.String(), `"state":"passed"`) {
		t.Fatalf("complete: %d %s", got.Code, got.Body.String())
	}
	if got := probePost(a, "/coverage/probe", string(complete)); got.Code != 404 {
		t.Fatalf("replay extended proof: %d", got.Code)
	}
	if err := os.WriteFile(filepath.Join(dir, "secret_guard.py"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	status := httptest.NewRecorder()
	a.buildMux().ServeHTTP(status, httptest.NewRequest("GET", "/status", nil))
	if !strings.Contains(status.Body.String(), `"state":"changed"`) {
		t.Fatalf("changed install retained pass: %s", status.Body.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "secret_guard.py"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	status = httptest.NewRecorder()
	a.buildMux().ServeHTTP(status, httptest.NewRequest("GET", "/status", nil))
	if !strings.Contains(status.Body.String(), `"state":"changed"`) {
		t.Fatal("restoring files resurrected an invalidated receipt")
	}
}

func TestCoverageProbeCannotAnswerRealAccess(t *testing.T) {
	a, _ := coverageProbeFixture(t)
	w := probePost(a, "/coverage/probe", `{"harness":"claude"}`)
	if w.Code != 200 {
		t.Fatalf("start: %d", w.Code)
	}
	var challenge struct{ ID string }
	json.Unmarshal(w.Body.Bytes(), &challenge)
	query, _ := json.Marshal(map[string]any{"agent": "claude", "tool": "Read", "path": "/real/project/.env", "rule_id": "coverage-probe", "probe_id": challenge.ID})
	if got := probePost(a, "/guard/decision", string(query)); got.Code != 409 {
		t.Fatalf("probe admitted real path: %d %s", got.Code, got.Body.String())
	}
	if got := probePost(a, "/coverage/probe", `{"harness":"codex"}`); got.Code != 400 {
		t.Fatalf("unsupported guard path got a probe: %d", got.Code)
	}
}

func TestCoverageProbeSupportsGrokBuildCanonicalPaths(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	hookDir := filepath.Join(home, ".config", "secure-agent", "hooks", "grok-build")
	settingsDir := filepath.Join(home, ".grok", "hooks")
	if err := os.MkdirAll(hookDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(settingsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"secret_guard.py", "activity_log.py", "injection_scan.py", "guard-rules.json"} {
		if err := os.WriteFile(filepath.Join(hookDir, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	settingsPath := filepath.Join(settingsDir, "secure-agent.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	guardPath, fp1, err := coverageProbeFingerprint("grok-build")
	if err != nil {
		t.Fatal(err)
	}
	if guardPath != filepath.Join(hookDir, "secret_guard.py") {
		t.Fatalf("guardPath = %q, want %q", guardPath, filepath.Join(hookDir, "secret_guard.py"))
	}
	if err := os.WriteFile(settingsPath, []byte(`{"hooks":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, fp2, err := coverageProbeFingerprint("grok-build")
	if err != nil || fp2 == fp1 {
		t.Fatalf("changing ~/.grok/hooks/secure-agent.json did not invalidate fingerprint: %v", err)
	}
	a := newTestAPI(Deps{SocketPath: "", Store: testStore(t), Status: func() Status { return Status{Running: true} }})
	w := probePost(a, "/coverage/probe", `{"harness":"grok-build"}`)
	if w.Code != 200 {
		t.Fatalf("start grok-build probe: %d %s", w.Code, w.Body.String())
	}
}
