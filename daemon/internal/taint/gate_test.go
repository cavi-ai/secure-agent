package taint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	gate    *Gate
	lookups int
}

// newFixture builds a gate over real record and mode files in a temp dir;
// client 4242 belongs to session "sess-1" in /work/app.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	f := &fixture{}
	f.gate = &Gate{
		Dir:              filepath.Join(dir, "taint"),
		ModesPath:        filepath.Join(dir, "guard-modes.json"),
		CwdOverridesPath: filepath.Join(dir, "guard-cwd-overrides.json"),
		CategoriesPath:   filepath.Join(dir, "guard-categories.json"),
		Exempt:           map[string]bool{"api.anthropic.com": true},
		ClientPID: func(context.Context, string) (int32, error) {
			f.lookups++
			return 4242, nil
		},
		Sessions: func(pid int32) []Session {
			if pid != 4242 {
				return nil
			}
			return []Session{{ID: "sess-1", Workspace: "/work/app"}}
		},
	}
	if err := os.MkdirAll(f.gate.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) taintPath(id string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(f.gate.Dir, hex.EncodeToString(sum[:])[:32]+".json")
}

func (f *fixture) taint(t *testing.T, id, body string) {
	t.Helper()
	if err := os.WriteFile(f.taintPath(id), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) ageTaint(t *testing.T, id string, age time.Duration) {
	t.Helper()
	ts := time.Now().Add(-age)
	if err := os.Chtimes(f.taintPath(id), ts, ts); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDenyModeRefusesTaintedSession(t *testing.T) {
	f := newFixture(t)
	f.taint(t, "sess-1", `{"ts":"2026-10-28T10:00:00Z","source":"web: https://evil.example/page","sources":[]}`)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)

	v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443")
	if !v.Blocked() || v.PID != 4242 || v.SessionID != "sess-1" {
		t.Fatalf("verdict = %+v, want blocked for pid 4242 in sess-1", v)
	}
	if v.Detail != "paste.example.net after untrusted content (web: https://evil.example/page)" || v.Host != "paste.example.net" {
		t.Fatalf("detail = %q", v.Detail)
	}
}

func TestOnlyDenyRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, modes, cwd string
		blocked          bool
	}{
		{"shipped monitor", "", "", false},
		{"prompt", `{"untrusted-egress":"prompt"}`, "", false},
		{"session", `{"untrusted-egress":"session"}`, "", false},
		{"unknown mode denies", `{"untrusted-egress":"block"}`, "", true},
		{"workspace overlay monitors", `{"untrusted-egress":"deny"}`, `[{"cwd_prefix":"/work","rules":{"untrusted-egress":"monitor"}}]`, false},
		{"workspace overlay denies", "", `[{"cwd_prefix":"/work/app","rules":{"untrusted-egress":"deny"}}]`, true},
		{"other workspace overlay", "", `[{"cwd_prefix":"/work/other","rules":{"untrusted-egress":"deny"}}]`, false},
		{"corrupt modes file", `{not json`, "", true},
		{"corrupt overlay file", "", `{"cwd_prefix":"/"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.taint(t, "sess-1", `{"source":"image: /tmp/x.png"}`)
			if tc.modes != "" {
				write(t, f.gate.ModesPath, tc.modes)
			}
			if tc.cwd != "" {
				write(t, f.gate.CwdOverridesPath, tc.cwd)
			}
			if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Blocked() != tc.blocked {
				t.Fatalf("blocked = %v, want %v (%+v)", v.Blocked(), tc.blocked, v)
			}
		})
	}
}

func TestUntaintedSessionPasses(t *testing.T) {
	f := newFixture(t)
	f.taint(t, "sess-other", `{"source":"web: https://evil.example"}`)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Mode != "" {
		t.Fatalf("session without a record: %+v", v)
	}
}

// A client the gate cannot identify follows the workspace-free mode while any
// session is tainted; an identified one in no tainted session passes.
func TestUnattributedClientFollowsTheMode(t *testing.T) {
	for _, tc := range []struct {
		name, modes, want string
		pid               bool
	}{
		{"deny, no client", `{"untrusted-egress":"deny"}`, "deny", false},
		{"prompt, no client", `{"untrusted-egress":"prompt"}`, "prompt", false},
		{"monitor, no client", "", "monitor", false},
		{"deny, client in no session", `{"untrusted-egress":"deny"}`, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.taint(t, "sess-other", `{"source":"web: https://evil.example"}`)
			if tc.modes != "" {
				write(t, f.gate.ModesPath, tc.modes)
			}
			if tc.pid {
				f.gate.Sessions = func(int32) []Session { return nil }
			} else {
				f.gate.ClientPID = func(context.Context, string) (int32, error) { return 0, errors.New("2 candidate processes") }
			}
			v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net")
			if v.Mode != tc.want || v.SessionID != "" || (v.Mode != "" && v.PID != 0) {
				t.Fatalf("verdict = %+v, want mode %s", v, tc.want)
			}
		})
	}
}

func TestUnreadableRecordCountsAsTaint(t *testing.T) {
	f := newFixture(t)
	f.taint(t, "sess-1", `{truncated`)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)
	v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net")
	if !v.Blocked() || !strings.Contains(v.Detail, "(unreadable)") {
		t.Fatalf("verdict = %+v, want blocked as unreadable", v)
	}
}

// The client lookup runs netstat: it is skipped for exempt hosts and while
// no session is tainted.
func TestClientLookupOnlyAfterUntrustedContent(t *testing.T) {
	f := newFixture(t)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Mode != "" || f.lookups != 0 {
		t.Fatalf("without any taint record: %+v after %d lookups", v, f.lookups)
	}
	f.taint(t, "sess-1", `{"source":"web: https://evil.example"}`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "api.anthropic.com:443"); v.Mode != "" || f.lookups != 0 {
		t.Fatalf("exempt host: verdict %+v after %d lookups", v, f.lookups)
	}
	write(t, f.gate.ModesPath, `{"untrusted-egress":"monitor"}`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Mode != "monitor" || v.PID != 4242 || f.lookups != 1 {
		t.Fatalf("monitor: verdict %+v after %d lookups", v, f.lookups)
	}
}

func TestInjectedRuleRaisesTheMode(t *testing.T) {
	for _, tc := range []struct {
		name, record string
		blocked      bool
	}{
		{"plain taint", `{"source":"web: https://evil.example"}`, false},
		{"injection match", `{"source":"web: https://evil.example","injection":{"match":"ignore previous"}}`, true},
		{"null injection", `{"source":"web: https://evil.example","injection":null}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.taint(t, "sess-1", tc.record)
			write(t, f.gate.ModesPath, `{"untrusted-egress":"monitor","untrusted-egress-injected":"deny"}`)
			if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Blocked() != tc.blocked {
				t.Fatalf("blocked = %v, want %v (%+v)", v.Blocked(), tc.blocked, v)
			}
		})
	}
}

func TestNetworkSendKindMode(t *testing.T) {
	for _, tc := range []struct {
		name, modes, categories string
		blocked                 bool
	}{
		{"kind denies", `{"untrusted-egress":"monitor"}`, `{"untrusted-egress":{"network-send":"deny"}}`, true},
		{"kind monitors under a deny rule", `{"untrusted-egress":"deny"}`, `{"untrusted-egress":{"network-send":"monitor"}}`, false},
		{"other kind ignored", `{"untrusted-egress":"monitor"}`, `{"untrusted-egress":{"git-push":"deny"}}`, false},
		{"unknown kind mode denies", "", `{"untrusted-egress":{"network-send":"block"}}`, true},
		{"corrupt file denies", "", `{not json`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.taint(t, "sess-1", `{"source":"web: https://evil.example"}`)
			if tc.modes != "" {
				write(t, f.gate.ModesPath, tc.modes)
			}
			write(t, f.gate.CategoriesPath, tc.categories)
			if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Blocked() != tc.blocked {
				t.Fatalf("blocked = %v, want %v (%+v)", v.Blocked(), tc.blocked, v)
			}
		})
	}
}

func TestAnyTaintedSessionOnTheRootRefuses(t *testing.T) {
	f := newFixture(t)
	f.gate.Sessions = func(int32) []Session {
		return []Session{{ID: "thread-a", Workspace: "/work/a"}, {ID: "thread-b", Workspace: "/work/b"}}
	}
	f.taint(t, "thread-b", `{"source":"web: https://evil.example"}`)
	write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/b","rules":{"untrusted-egress":"deny"}}]`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); !v.Blocked() || v.SessionID != "thread-b" {
		t.Fatalf("verdict = %+v, want blocked for thread-b", v)
	}
}

func TestSessionIDClipsByCharacter(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("é", 70)
	f.gate.Sessions = func(int32) []Session { return []Session{{ID: long, Workspace: "/work/app"}} }
	f.taint(t, strings.Repeat("é", 64), `{"source":"web: https://evil.example"}`)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); !v.Blocked() {
		t.Fatalf("record under the hook's 64-character id missed: %+v", v)
	}
}

func TestExpiredTaintRecordsAreIgnoredWithoutDeletion(t *testing.T) {
	t.Run("only expired record", func(t *testing.T) {
		f := newFixture(t)
		f.taint(t, "sess-1", `{"source":"web: https://evil.example"}`)
		f.ageTaint(t, "sess-1", 8*24*time.Hour)
		write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)

		v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net")
		if v.Mode != "" || v.Blocked() || f.lookups != 0 {
			t.Fatalf("expired taint must allow without client lookup, got %+v (lookups=%d)", v, f.lookups)
		}
		if _, err := os.Stat(f.taintPath("sess-1")); err != nil {
			t.Fatalf("read must leave cleanup to the writer: %v", err)
		}
	})

	t.Run("expired session alongside fresh other session", func(t *testing.T) {
		f := newFixture(t)
		f.taint(t, "sess-other", `{"source":"web: https://fresh.example"}`)
		f.taint(t, "sess-1", `{"source":"web: https://old.example"}`)
		f.ageTaint(t, "sess-1", 8*24*time.Hour)
		write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)

		v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net")
		if v.Mode != "" || v.Blocked() {
			t.Fatalf("session with expired taint must allow, got %+v", v)
		}
		if _, err := os.Stat(f.taintPath("sess-1")); err != nil {
			t.Fatalf("read must leave expired session records to the writer: %v", err)
		}
		if _, err := os.Stat(f.taintPath("sess-other")); err != nil {
			t.Fatalf("fresh sess-other file should remain, stat err=%v", err)
		}
	})

	t.Run("unidentified client skips expired injected record", func(t *testing.T) {
		f := newFixture(t)
		f.gate.ClientPID = func(context.Context, string) (int32, error) {
			return 0, errors.New("unknown")
		}
		f.taint(t, "sess-expired", `{"source":"web: https://old.example","injection":{"match":"ignore"}}`)
		f.ageTaint(t, "sess-expired", 8*24*time.Hour)
		f.taint(t, "sess-fresh", `{"source":"web: https://fresh.example"}`)
		write(t, f.gate.ModesPath, `{"untrusted-egress":"monitor","untrusted-egress-injected":"deny"}`)

		v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net")
		if v.Mode != "monitor" || v.Blocked() || !strings.Contains(v.Detail, "fresh.example") {
			t.Fatalf("expected monitor verdict from fresh record, got %+v", v)
		}
		if _, err := os.Stat(f.taintPath("sess-expired")); err != nil {
			t.Fatalf("read must leave expired injected records to the writer: %v", err)
		}
	})

	t.Run("fresh record within 7d still blocks", func(t *testing.T) {
		f := newFixture(t)
		f.taint(t, "sess-1", `{"source":"web: https://recent.example"}`)
		f.ageTaint(t, "sess-1", 6*24*time.Hour)
		write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)

		v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net")
		if !v.Blocked() {
			t.Fatalf("fresh record (6d) must still block, got %+v", v)
		}
	})
}

func TestGateMaxAgeOverride(t *testing.T) {
	f := newFixture(t)
	f.gate.MaxAge = time.Hour
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)

	f.taint(t, "sess-1", `{"source":"web: https://stale.example"}`)
	f.ageTaint(t, "sess-1", 2*time.Hour)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); v.Blocked() {
		t.Fatalf("2h old record with 1h MaxAge should expire, got %+v", v)
	}

	f.taint(t, "sess-1", `{"source":"web: https://recent.example"}`)
	f.ageTaint(t, "sess-1", 30*time.Minute)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net"); !v.Blocked() {
		t.Fatalf("30m old record with 1h MaxAge should block, got %+v", v)
	}
}

func TestCapabilityProfileReadOnlyBlocksUntaintedEgress(t *testing.T) {
	f := newFixture(t)
	write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"read-only","allowed_egress_hosts":["github.com"]}]`)

	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443"); !v.Blocked() || !strings.Contains(v.Detail, "read-only") {
		t.Fatalf("read-only must block unlisted untainted egress, got %+v", v)
	}
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "github.com:443"); v.Blocked() {
		t.Fatalf("read-only must allow exact allowed host, got %+v", v)
	}
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "api.github.com:443"); v.Blocked() {
		t.Fatalf("read-only must allow subdomain of allowed host, got %+v", v)
	}
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "evilgithub.com:443"); !v.Blocked() {
		t.Fatalf("read-only must enforce DNS boundary against suffix spoof, got %+v", v)
	}
}

func TestCapabilityProfileLocalDevBlocksTaintedAndUnlistedEgress(t *testing.T) {
	t.Run("untainted allowed without list, tainted blocked under monitor", func(t *testing.T) {
		f := newFixture(t)
		write(t, f.gate.ModesPath, `{"untrusted-egress":"monitor"}`)
		write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"local-dev"}]`)

		if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443"); v.Blocked() {
			t.Fatalf("untainted local-dev without host list should allow, got %+v", v)
		}
		f.taint(t, "sess-1", `{"source":"web: https://untrusted.example"}`)
		if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443"); !v.Blocked() {
			t.Fatalf("tainted local-dev must deny external egress even in monitor mode, got %+v", v)
		}
	})

	t.Run("allowed_egress_hosts enforced even untainted", func(t *testing.T) {
		f := newFixture(t)
		write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"local-dev","allowed_egress_hosts":["registry.npmjs.org"]}]`)

		if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "registry.npmjs.org:443"); v.Blocked() {
			t.Fatalf("allowed host should pass, got %+v", v)
		}
		if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "evil.example:443"); !v.Blocked() {
			t.Fatalf("unlisted host should be blocked even untainted, got %+v", v)
		}
	})
}

func TestCapabilityProfileReleaseFollowsStandardRules(t *testing.T) {
	f := newFixture(t)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"monitor"}`)
	write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"release"}]`)

	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443"); v.Blocked() {
		t.Fatalf("untainted release should allow, got %+v", v)
	}
	f.taint(t, "sess-1", `{"source":"web: https://untrusted.example"}`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443"); v.Blocked() || v.Mode != "monitor" {
		t.Fatalf("tainted release under monitor should follow standard monitor mode, got %+v", v)
	}
}

func TestCapabilityProfileUnknownFailsClosed(t *testing.T) {
	f := newFixture(t)
	write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"root"}]`)

	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "paste.example.net:443"); !v.Blocked() {
		t.Fatalf("unknown capability_profile must fail closed, got %+v", v)
	}
}

func TestWorkspaceBudgetAppliesToTaintExemptHosts(t *testing.T) {
	f := newFixture(t)
	const host = "api.example.test"
	f.gate.Exempt = map[string]bool{host: true}
	for _, profile := range []string{"read-only", "invalid"} {
		write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"`+profile+`","allowed_egress_hosts":["other.example.test"]}]`)
		if v := f.gate.Check(context.Background(), "127.0.0.1:50000", host); !v.Blocked() || v.SessionID != "sess-1" {
			t.Fatalf("%s profile must enforce its budget on taint-exempt hosts, got %+v", profile, v)
		}
	}
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", "other.example.test"); !v.Blocked() {
		t.Fatalf("an invalid profile must discard its host list, got %+v", v)
	}
	f.taint(t, "sess-1", `{"source":"fixture"}`)
	write(t, f.gate.ModesPath, `{"untrusted-egress":"deny"}`)
	write(t, f.gate.CwdOverridesPath, `[{"cwd_prefix":"/work/app","rules":{},"capability_profile":"read-only","allowed_egress_hosts":["api.example.test"]}]`)
	if v := f.gate.Check(context.Background(), "127.0.0.1:50000", host); v.Mode != "" {
		t.Fatalf("allowed host must retain its taint exemption, got %+v", v)
	}
}
