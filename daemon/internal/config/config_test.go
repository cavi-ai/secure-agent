package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadDefaultsWhenNoOverlay(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Agents) == 0 {
		t.Fatal("expected default agents")
	}
	if c.NetSampleInterval.Milliseconds() != 2000 {
		t.Fatalf("interval = %v, want 2s", c.NetSampleInterval)
	}
	if c.ProxyEnabled {
		t.Fatal("default proxy_enabled must be false (inspection is opt-in)")
	}
	names := map[string]bool{}
	for _, a := range c.Agents {
		names[a.Name] = true
	}
	if !names["antigravity"] || !names["pi"] || !names["buzz"] || names["gemini"] {
		t.Fatalf("unexpected default harnesses: %+v", names)
	}
}

func TestOverlayMergesOverDefaults(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	os.WriteFile(p, []byte("net_sample_interval_ms: 5000\n"), 0o644)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.NetSampleInterval.Milliseconds() != 5000 {
		t.Fatalf("interval = %v, want 5s (overlay)", c.NetSampleInterval)
	}
	if len(c.Agents) == 0 {
		t.Fatal("overlay must not wipe default agents")
	}
}

func TestAdvisorClassifierOverlayStaysLocal(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("advisor:\n  classifier_endpoint: http://127.0.0.1:8009\n  classifier_model: local-decision\n  timeout_ms: 120000\n  debug: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || c.Advisor.ClassifierEndpoint != "http://127.0.0.1:8009" || c.Advisor.ClassifierModel != "local-decision" || c.Advisor.Timeout.Milliseconds() != 120000 || !c.Advisor.Debug {
		t.Fatalf("classifier overlay not applied: %+v %v", c.Advisor, err)
	}
	if err := os.WriteFile(p, []byte("advisor:\n  classifier_endpoint: https://example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("remote classifier overlay accepted")
	}
}

func TestOverlayRejectsNonPositiveSampleInterval(t *testing.T) {
	// time.NewTicker panics on a non-positive duration; validate at load so the
	// supervisor doesn't recover a permanently crash-looping collector.
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	os.WriteFile(p, []byte("net_sample_interval_ms: 0\n"), 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("expected validation error for net_sample_interval_ms: 0")
	}
	os.WriteFile(p, []byte("net_sample_interval_ms: -5\n"), 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("expected validation error for negative interval")
	}
}

func TestOverlayRejectsInvalidProxyPort(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	os.WriteFile(p, []byte("proxy_enabled: true\nproxy_port: 99999\n"), 0o644)
	if _, err := Load(p); err == nil {
		t.Fatal("expected validation error for proxy_port 99999")
	}
	// Port 0 is valid: kernel-assigned (e2e/tests use it).
	os.WriteFile(p, []byte("proxy_enabled: true\nproxy_port: 0\n"), 0o644)
	if _, err := Load(p); err != nil {
		t.Fatalf("proxy_port 0 must be accepted (kernel-assigned): %v", err)
	}
}

func TestMalformedOverlayLogsWarningAndKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	os.WriteFile(p, []byte("net_sample_interval_ms: [broken\n"), 0o644)
	c, err := Load(p)
	if err != nil {
		t.Fatalf("malformed overlay should keep defaults, got error: %v", err)
	}
	if c.NetSampleInterval.Milliseconds() != 2000 {
		t.Fatalf("interval = %v, want default 2s", c.NetSampleInterval)
	}
}

func TestFirewallDefaultsLoad(t *testing.T) {
	// Use an absent overlay path so this asserts embedded defaults, not any
	// real ~/.config overlay on the developer's machine.
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Firewall.Mode != "monitor" {
		t.Fatalf("firewall.mode = %q, want monitor", cfg.Firewall.Mode)
	}
	if len(cfg.Firewall.Patterns) == 0 {
		t.Fatal("expected default firewall patterns")
	}
	if v, ok := cfg.Firewall.Vendors["claude"]; !ok || len(v.Hosts) == 0 {
		t.Fatal("expected claude vendor config with hosts")
	}
}

func TestDirectoryGuardDefaults(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.DirectoryGuard.PromptDeadlineMS != 45000 {
		t.Fatalf("prompt_deadline_ms = %d, want 45000", cfg.DirectoryGuard.PromptDeadlineMS)
	}
}

func TestGuardRulesJSONParsesAndHookCopyMatches(t *testing.T) {
	doc, err := ParseGuardRules(guardRulesBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) < 6 {
		t.Fatalf("rules = %d, want at least 6", len(doc.Rules))
	}
	hook, err := os.ReadFile(filepath.Join("..", "..", "..", "plugin", "hooks", "guard-rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(bytes.TrimSpace(guardRulesBytes)) != string(bytes.TrimSpace(hook)) {
		t.Fatal("plugin/hooks/guard-rules.json drifted from daemon/internal/config/guard-rules.json")
	}
}

func TestSensitiveGlobsCoveredByGuardRules(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := ParseGuardRules(guardRulesBytes)
	if err != nil {
		t.Fatal(err)
	}
	inDoc := map[string]bool{}
	for _, r := range doc.Rules {
		for _, p := range r.Paths {
			inDoc[p] = true
		}
	}
	for _, g := range cfg.SensitiveGlobs {
		// expandPaths may rewrite ~; compare against the raw YAML token via the doc.
		_ = g
	}
	for _, p := range []string{"**/.env", "~/.ssh/id_*", "~/.aws/credentials"} {
		if !inDoc[p] {
			t.Fatalf("guard-rules.json missing correlator glob %q", p)
		}
	}
	found := false
	for _, g := range cfg.SensitiveGlobs {
		if strings.Contains(g, "login.keychain") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("Load must merge guard-rules.json paths into SensitiveGlobs")
	}
}

// Only secret-bearing guard rules seed sensitive-read matching: shell rc
// files and harness settings are guarded against tampering, but every shell
// or harness start reads them.
func TestGuardRuleMergeOnlyReadSensitive(t *testing.T) {
	doc, err := ParseGuardRules(guardRulesBytes)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"ssh-keys": true, "cloud-creds": true, "keychain": true, "env-files": true, "shell-rc": false, "harness-config": false}
	for _, r := range doc.Rules {
		if w, ok := want[r.ID]; !ok || r.ReadSensitive != w {
			t.Fatalf("rule %s read_sensitive = %v, want %v", r.ID, r.ReadSensitive, w)
		}
	}
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	has := func(suffix string) bool {
		for _, g := range cfg.SensitiveGlobs {
			if strings.HasSuffix(g, suffix) {
				return true
			}
		}
		return false
	}
	for _, s := range []string{"/.zshrc", "/.zshenv", "/.bashrc", "/.profile", "/.claude/settings.json", "/.claude/settings.local.json", "/.cursor/hooks.json"} {
		if has(s) {
			t.Fatalf("SensitiveGlobs must not carry %s: %v", s, cfg.SensitiveGlobs)
		}
	}
	for _, s := range []string{"/.aws/credentials", "/.netrc", "/.kube/config", "/.docker/config.json", "login.keychain*", "*.keychain-db", "/.env", "/.ssh/id_*"} {
		if !has(s) {
			t.Fatalf("SensitiveGlobs must keep %s: %v", s, cfg.SensitiveGlobs)
		}
	}
}

func TestGuardRuleMergeSkipsStarStarBasenames(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range cfg.SensitiveGlobs {
		base := filepath.Base(g)
		if base == "*" || base == "**" {
			t.Fatalf("unsafe glob %q merged into SensitiveGlobs (basename Match would hit every file)", g)
		}
	}
	found := false
	for _, p := range cfg.SensitivePaths {
		if strings.Contains(p, string(filepath.Separator)+"azure") || strings.HasSuffix(p, "azure") {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("dir_scan ~/.azure must merge into SensitivePaths")
	}
}

func TestWriteCwdOverridesRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "guard-cwd-overrides.json")
	in := []CwdOverride{
		{CwdPrefix: "/work/api", Rules: map[string]string{"env-files": "deny"}},
	}
	if err := WriteCwdOverrides(p, in); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []CwdOverride
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].CwdPrefix != "/work/api" || out[0].Rules["env-files"] != "deny" {
		t.Fatalf("round trip mismatch: %+v", out)
	}
	if !strings.Contains(string(b), `"cwd_prefix"`) || !strings.Contains(string(b), `"rules"`) {
		t.Fatalf("expected lowercase JSON keys cwd_prefix and rules, got %s", string(b))
	}
	// File must be user-private.
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("overrides file perms = %v, want 0600", fi.Mode().Perm())
	}
}

func TestCwdOverrideCapabilityProfileValidationAndRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "guard-cwd-overrides.json")
	in := []CwdOverride{
		{
			CwdPrefix:          "/work/audit",
			Rules:              nil,
			CapabilityProfile:  CapabilityProfileReadOnly,
			AllowedEgressHosts: []string{"API.GitHub.COM "},
		},
	}
	if err := WriteCwdOverrides(p, in); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	for _, want := range []string{`"rules": {}`, `"capability_profile": "read-only"`, `"api.github.com"`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("serialized overrides missing %s: %s", want, raw)
		}
	}

	base, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", CapabilityProfileReadOnly, CapabilityProfileLocalDev, CapabilityProfileRelease} {
		cfg := base
		cfg.DirectoryGuard.CwdOverrides = []CwdOverride{{
			CwdPrefix:          "/work/repo",
			CapabilityProfile:  profile,
			AllowedEgressHosts: []string{"api.github.com"},
		}}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("profile %q should validate, got error: %v", profile, err)
		}
	}

	badProfile := base
	badProfile.DirectoryGuard.CwdOverrides = []CwdOverride{{
		CwdPrefix:         "/work/repo",
		CapabilityProfile: "admin",
	}}
	if err := badProfile.Validate(); err == nil {
		t.Fatal("expected invalid capability_profile to fail validation")
	}

	badHost := base
	badHost.DirectoryGuard.CwdOverrides = []CwdOverride{{
		CwdPrefix:          "/work/repo",
		CapabilityProfile:  CapabilityProfileReadOnly,
		AllowedEgressHosts: []string{"https://evil.example"},
	}}
	if err := badHost.Validate(); err == nil {
		t.Fatal("expected scheme-prefixed allowed_egress_hosts entry to fail validation")
	}
}

func TestCwdOverridesPathFollowsSocket(t *testing.T) {
	dir := t.TempDir()
	got := CwdOverridesPath(Config{SocketPath: filepath.Join(dir, "daemon.sock")})
	if want := filepath.Join(dir, "guard-cwd-overrides.json"); got != want {
		t.Fatalf("CwdOverridesPath = %q, want %q (beside the socket)", got, want)
	}
	if got := CwdOverridesPath(Config{}); got != DefaultCwdOverridesPath() {
		t.Fatalf("empty socket: CwdOverridesPath = %q, want default %q", got, DefaultCwdOverridesPath())
	}
}

func TestWriteCwdOverridesEmptyClears(t *testing.T) {
	p := filepath.Join(t.TempDir(), "guard-cwd-overrides.json")
	if err := WriteCwdOverrides(p, nil); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "[]\n" {
		t.Fatalf("empty override file = %q, want []", string(b))
	}
}

// LoadWithOverlay returns the boot-time overlay problem with the lenient
// config: a type error keeps the overlay's other settings, a syntax error
// keeps none.
func TestLoadWithOverlayReportsTheProblem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.WriteFile(path, []byte("proxy_port: 9555\nnet_sample_interval_ms: soon\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, overlayErr, err := LoadWithOverlay(path)
	if err != nil || overlayErr == nil {
		t.Fatalf("type error: overlayErr=%v err=%v; want an overlay problem only", overlayErr, err)
	}
	if cfg.ProxyPort != 9555 {
		t.Fatalf("type error: proxy_port = %d; want the overlay's 9555", cfg.ProxyPort)
	}

	if err := os.WriteFile(path, []byte("proxy_port: 9555\nfirewall: [broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, overlayErr, err = LoadWithOverlay(path)
	if err != nil || !errors.Is(overlayErr, ErrOverlayMalformed) {
		t.Fatalf("syntax error: overlayErr=%v err=%v; want ErrOverlayMalformed", overlayErr, err)
	}
	if cfg.ProxyPort == 9555 {
		t.Fatal("syntax error: the overlay's proxy_port was applied")
	}

	if err := os.WriteFile(path, []byte("proxy_port: 9555\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, overlayErr, err = LoadWithOverlay(path); overlayErr != nil || err != nil {
		t.Fatalf("valid overlay: overlayErr=%v err=%v", overlayErr, err)
	}
}

// SafeError never echoes a value the overlay holds: yaml.v3 backtick values
// (including ones that contain backticks), %q values, and credentials.
func TestSafeErrorMasksOverlayValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for name, overlay := range map[string]string{
		"type error":        "proxy_port: hunter2hunter2\n",
		"backtick in value": "proxy_port: \"ab`hunter2hunter2\"\n",
		"loopback endpoint": "advisor:\n  enabled: true\n  managed: false\n  endpoint: \"https://user:hunter2hunter2@api.example.com/v1\"\n  model: \"m\"\n",
		"worktree root":     "worktrees:\n  roots: [\"relative/hunter2hunter2\"]\n",
	} {
		if err := os.WriteFile(path, []byte(overlay), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadStrict(path)
		if err == nil {
			t.Fatalf("%s: LoadStrict accepted the overlay", name)
		}
		got := SafeError(err)
		if got == "" || strings.Contains(got, "hunter2") || strings.Contains(got, "\n") {
			t.Errorf("%s: SafeError = %q (from %q)", name, got, err.Error())
		}
	}
	if got := SafeError(errors.New("open /x/config.yaml: permission denied")); got != "open /x/config.yaml: permission denied" {
		t.Errorf("plain error = %q", got)
	}
	if SafeError(nil) != "" {
		t.Error("nil error must render empty")
	}
}

// LoadStrict surfaces overlay corruption instead of masking it with
// defaults — the hot-reload contract (a half-written config must never
// silently reconfigure the advisor).
func TestLoadStrictReportsMalformedOverlay(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	// Valid overlay: no error.
	os.WriteFile(path, []byte("advisor:\n  enabled: true\n  managed: false\n  endpoint: \"http://127.0.0.1:11434\"\n  model: \"m\"\n"), 0o600)
	cfg, err := LoadStrict(path)
	if err != nil {
		t.Fatalf("valid overlay: %v", err)
	}
	if !cfg.Advisor.Enabled {
		t.Fatal("advisor must be enabled")
	}

	// Malformed overlay: error carries the sentinel AND the config is
	// defaults (lenient behavior preserved for boot).
	os.WriteFile(path, []byte("advisor:\n  enabled: [broken\n  man"), 0o600)
	_, err = LoadStrict(path)
	if err == nil {
		t.Fatal("malformed overlay must be reported, not masked")
	}
	if !errors.Is(err, ErrOverlayMalformed) {
		t.Fatalf("error must wrap ErrOverlayMalformed; got %v", err)
	}

	// Missing overlay file: no error (no overlay is a valid state).
	os.Remove(path)
	if _, err := LoadStrict(path); err != nil {
		t.Fatalf("missing overlay must not error: %v", err)
	}
}

func TestResourceControlConfigAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	os.WriteFile(path, []byte("resource_control:\n  mode: prompt\n  max_rss_mb: 4096\n  max_cpu_percent: 175\n  sustain_seconds: 45\n  cooldown_seconds: 600\n  workspace_overrides:\n    - cwd_prefix: /work/critical\n      mode: terminate\n      max_rss_mb: 8192\n      max_cpu_percent: 250\n      sustain_seconds: 60\n      cooldown_seconds: 900\n"), 0o600)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ResourceControl.Mode != "prompt" || cfg.ResourceControl.MaxRSSMB != 4096 ||
		cfg.ResourceControl.MaxCPUPercent != 175 || cfg.ResourceControl.SustainSeconds != 45 ||
		len(cfg.ResourceControl.WorkspaceOverrides) != 1 || cfg.ResourceControl.WorkspaceOverrides[0].CwdPrefix != "/work/critical" {
		t.Fatalf("resource control=%+v", cfg.ResourceControl)
	}
	os.WriteFile(path, []byte("resource_control:\n  mode: destroy\n"), 0o600)
	if _, err := Load(path); err == nil {
		t.Fatal("invalid resource control mode accepted")
	}
}

func TestResourceControlInterventionValidation(t *testing.T) {
	valid := ResourceControlConfig{Mode: "prompt", Interventions: []ResourceInterventionConfig{
		{Action: "notify", AfterSeconds: 0},
		{Action: "lower_priority", AfterSeconds: 30, Nice: 10},
		{Action: "pause", AfterSeconds: 60},
		{Action: "terminate", AfterSeconds: 120},
	}}
	if err := ValidateResourceControl(valid); err != nil {
		t.Fatal(err)
	}
	invalid := valid
	invalid.Interventions = []ResourceInterventionConfig{{Action: "terminate", AfterSeconds: 60}, {Action: "pause", AfterSeconds: 30}}
	if err := ValidateResourceControl(invalid); err == nil {
		t.Fatal("out-of-order intervention ladder accepted")
	}
	invalid.Interventions = []ResourceInterventionConfig{{Action: "pause"}, {Action: "lower_priority", Nice: 10}}
	if err := ValidateResourceControl(invalid); err == nil {
		t.Fatal("non-canonical intervention order accepted")
	}
}

func TestWriteResourceControlPreservesUnrelatedYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := "# keep this comment\nproxy_enabled: true\nresource_control:\n  mode: observe\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	next := ResourceControlConfig{Mode: "prompt", MaxRSSMB: 2048, MaxCPUPercent: 150,
		SustainSeconds: 30, CooldownSeconds: 300, Interventions: []ResourceInterventionConfig{
			{Action: "notify"}, {Action: "lower_priority", AfterSeconds: 30, Nice: 10}, {Action: "pause", AfterSeconds: 60},
		}, WorkspaceOverrides: []ResourceControlOverride{{
			CwdPrefix: "/work/app", Mode: "terminate", MaxRSSMB: 4096, MaxCPUPercent: 200,
			SustainSeconds: 60, CooldownSeconds: 600,
		}}}
	if err := WriteResourceControl(path, next); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, "# keep this comment") || !strings.Contains(text, "proxy_enabled: true") {
		t.Fatalf("unrelated YAML was not preserved:\n%s", text)
	}
	loaded, err := LoadStrict(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ResourceControl.Mode != "prompt" || len(loaded.ResourceControl.Interventions) != 3 ||
		loaded.ResourceControl.Interventions[1].Nice != 10 || len(loaded.ResourceControl.WorkspaceOverrides) != 1 {
		t.Fatalf("resource control=%+v", loaded.ResourceControl)
	}
}

func TestResourceControlRejectsUnsafeWorkspaceOverrides(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResourceControl.WorkspaceOverrides = []ResourceControlOverride{
		{CwdPrefix: "relative/path", Mode: "observe"},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("relative workspace prefix accepted")
	}
}

func TestResourceControlRejectsValuesThatOverflowRuntimeUnits(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ResourceControl.MaxRSSMB = ^uint64(0)
	if err := cfg.Validate(); err == nil {
		t.Fatal("RSS value that overflows byte conversion was accepted")
	}
}

// Regression: a malformed overlay used to log a WARNING on EVERY load call —
// the hot-reload watcher polls LoadStrict every 2s, so one bad config.yaml
// produced ~1,600 log lines in under an hour (the "terminal full of errors"
// complaint). The contract now: LoadStrict is silent (the watcher logs its
// own guarded once-per-state line), and boot-time Load logs exactly one
// warning per call.
func TestMalformedOverlayLoggingContract(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("- this\n- is\n- a top-level sequence\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	// The watcher's path: strict loads must NOT log at all.
	if _, err := LoadStrict(p); !errors.Is(err, ErrOverlayMalformed) {
		t.Fatalf("LoadStrict err = %v, want ErrOverlayMalformed", err)
	}
	if _, err := LoadStrict(p); err == nil {
		t.Fatal("LoadStrict must keep failing while the file is malformed")
	}
	if buf.Len() != 0 {
		t.Fatalf("LoadStrict must be silent (the watcher polls it every 2s), logged: %q", buf.String())
	}

	// The boot path: exactly one warning per call, and it must say WHY.
	if _, err := Load(p); err != nil {
		t.Fatalf("lenient Load must fall back to defaults, got %v", err)
	}
	if got := strings.Count(buf.String(), "WARNING: overlay problem"); got != 1 {
		t.Fatalf("Load must log the malformed overlay exactly once, got %d warnings: %q", got, buf.String())
	}
	if !strings.Contains(buf.String(), "compiled-in defaults") {
		t.Fatalf("boot warning must name the fallback behavior: %q", buf.String())
	}
}

// `pricing` parses from an overlay; each malformed entry is dropped and named
// while the valid entries are kept and the overlay still loads.
func TestPricingParsesFromOverlayAndDropsMalformed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	src := "pricing:\n" +
		"  gpt-5.6-sol:  { input: 1.25, output: 10 }\n" +
		"  k3-256k:      { input: 0.60, output: 2.50 }\n" +
		"  negative:     { input: -1, output: 2 }\n" +
		"  zero:         { input: 0, output: 2 }\n" +
		"  no-output:    { input: 1 }\n" +
		"  not-a-number: { input: cheap, output: 1 }\n" +
		"  scalar:       3\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadStrict(path)
	if err != nil {
		t.Fatalf("a malformed pricing entry must not fail the overlay: %v", err)
	}
	want := map[string][2]float64{"gpt-5.6-sol": {1.25, 10}, "k3-256k": {0.60, 2.50}}
	if !reflect.DeepEqual(cfg.Pricing, want) {
		t.Fatalf("pricing = %v, want %v", cfg.Pricing, want)
	}
	if len(cfg.PricingSkipped) != 5 {
		t.Fatalf("skipped = %q, want 5 entries", cfg.PricingSkipped)
	}
	for _, id := range []string{"negative", "zero", "no-output", "not-a-number", "scalar"} {
		found := false
		for _, s := range cfg.PricingSkipped {
			if strings.HasPrefix(s, id+":") {
				found = true
			}
		}
		if !found {
			t.Errorf("skipped %q does not name %s", cfg.PricingSkipped, id)
		}
	}

	// No pricing key: empty table, nothing skipped.
	if err := os.WriteFile(path, []byte("net_sample_interval_ms: 5000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadStrict(path)
	if err != nil || len(cfg.Pricing) != 0 || len(cfg.PricingSkipped) != 0 {
		t.Fatalf("no pricing key: %v %v err=%v", cfg.Pricing, cfg.PricingSkipped, err)
	}
}

func TestOpenclawHomeKey(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.OpenclawHome != "" {
		t.Fatalf("default openclaw_home = %q, want empty (resolved at runtime)", c.OpenclawHome)
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("openclaw_home: \"~/oc-state\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if want := filepath.Join(home, "oc-state"); c.OpenclawHome != want {
		t.Fatalf("openclaw_home = %q, want %q", c.OpenclawHome, want)
	}
}

func TestHermesHomeKey(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.HermesHome != "" {
		t.Fatalf("default hermes_home = %q, want empty (resolved at runtime)", c.HermesHome)
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("hermes_home: \"~/hermes-state\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err = Load(p)
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if want := filepath.Join(home, "hermes-state"); c.HermesHome != want {
		t.Fatalf("hermes_home = %q, want %q", c.HermesHome, want)
	}
}

func TestWorktreesKey(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Worktrees.StaleDays != 14 || len(c.Worktrees.Roots) != 0 {
		t.Fatalf("default worktrees = %+v, want stale_days 14 and no roots", c.Worktrees)
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("worktrees:\n  roots: [\"~/code\"]\n  stale_days: 30\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(p); err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if c.Worktrees.StaleDays != 30 || len(c.Worktrees.Roots) != 1 || c.Worktrees.Roots[0] != filepath.Join(home, "code") {
		t.Fatalf("worktrees = %+v", c.Worktrees)
	}
	for _, bad := range []string{
		"worktrees:\n  stale_days: -1\n",
		"worktrees:\n  stale_days: 366\n",
		"worktrees:\n  roots: [\"relative/dir\"]\n",
	} {
		if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "worktrees.") {
			t.Fatalf("overlay %q: err = %v, want a worktrees validation error", bad, err)
		}
	}
}

func TestSystemAgentKey(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if c.SystemAgent.Enabled || c.SystemAgent.Endpoint != "http://127.0.0.1:11434" || c.SystemAgent.TimeoutMinutes != 30 {
		t.Fatalf("default system_agent = %+v, want off, Ollama's loopback port, 30 minutes", c.SystemAgent)
	}
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("system_agent:\n  enabled: true\n  endpoint: \"http://localhost:11500\"\n  model: qwen3\n  harness_model: qwen3-coder\n  auto_review: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(p); err != nil {
		t.Fatal(err)
	}
	want := SystemAgentConfig{Enabled: true, Endpoint: "http://localhost:11500", Model: "qwen3", HarnessModel: "qwen3-coder", TimeoutMinutes: 30, AutoReview: true, AutoReviewMinSeverity: 2}
	if !reflect.DeepEqual(c.SystemAgent, want) {
		t.Fatalf("system_agent = %+v, want %+v", c.SystemAgent, want)
	}
	for _, bad := range []string{
		"system_agent:\n  enabled: true\n  endpoint: \"http://10.0.0.5:11434\"\n",
		"system_agent:\n  enabled: true\n  endpoint: \"https://ollama.com\"\n",
		"system_agent:\n  enabled: true\n  endpoint: \"ftp://localhost\"\n",
		"system_agent:\n  enabled: true\n  endpoint: \"http://localhost#remote\"\n",
		"system_agent:\n  timeout_minutes: -1\n",
		"system_agent:\n  timeout_minutes: 241\n",
		"system_agent:\n  auto_review_min_severity: -1\n",
		"system_agent:\n  auto_review_min_severity: 4\n",
		"system_agent:\n  auto_review_excluded_rules: [\"\"]\n",
	} {
		if err := os.WriteFile(p, []byte(bad), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "system_agent.") {
			t.Fatalf("overlay %q: err = %v, want a system_agent validation error", bad, err)
		}
	}
	// Off, a remote endpoint is inert and not an error: nothing dials it.
	if err := os.WriteFile(p, []byte("system_agent:\n  endpoint: \"http://10.0.0.5:11434\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatalf("disabled system agent with a remote endpoint: %v", err)
	}
}
