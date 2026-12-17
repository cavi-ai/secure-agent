package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSeatbeltProfileValidationAndEscaping(t *testing.T) {
	bad := []struct {
		name string
		cfg  Config
	}{
		{"missing workspace", Config{ProxyPort: 8443}},
		{"relative workspace", Config{Workspace: "relative/dir", ProxyPort: 8443}},
		{"newline in workspace", Config{Workspace: "/tmp/a\n(allow network-outbound)", ProxyPort: 8443}},
		{"nul in workspace", Config{Workspace: "/tmp/a\x00b", ProxyPort: 8443}},
		{"zero port", Config{Workspace: "/tmp/ws", ProxyPort: 0}},
		{"high port", Config{Workspace: "/tmp/ws", ProxyPort: 70000}},
		{"relative extra write", Config{Workspace: "/tmp/ws", ProxyPort: 8443, ExtraWriteDirs: []string{"sub"}}},
		{"newline deny path", Config{Workspace: "/tmp/ws", ProxyPort: 8443, DenyReadPaths: []string{"/Users/x\n(allow default)"}}},
	}
	for _, tc := range bad {
		if _, err := SeatbeltProfile(tc.cfg); err == nil {
			t.Fatalf("%s: expected validation error, got nil", tc.name)
		}
	}

	ws := `/tmp/work"quote\slash`
	prof, err := SeatbeltProfile(Config{
		Workspace:      ws,
		ProxyPort:      8443,
		HomeDir:        "/Users/example",
		ExtraWriteDirs: []string{"/var/tmp"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(prof, "(deny default)") {
		t.Fatalf("profile missing (deny default):\n%s", prof)
	}
	if !strings.Contains(prof, `(subpath "/tmp/work\"quote\\slash")`) {
		t.Fatalf("workspace quotes/backslashes not escaped:\n%s", prof)
	}
	if !strings.Contains(prof, `(allow network-outbound (remote tcp "localhost:8443"))`) {
		t.Fatalf("profile must allow network-outbound only to localhost:8443:\n%s", prof)
	}
	if strings.Contains(prof, "127.0.0.1:8443") {
		t.Fatalf("Seatbelt rejects numeric IPs in remote tcp filters:\n%s", prof)
	}
	if strings.Contains(prof, "/private/var/folders") {
		t.Fatalf("profile must not globally allow writes to /private/var/folders:\n%s", prof)
	}

	allowIdx := strings.Index(prof, "(allow file-read*")
	denyIdx := strings.Index(prof, "(deny file-read*")
	if allowIdx < 0 || denyIdx <= allowIdx {
		t.Fatalf("deny file-read* must appear after allow file-read* (allow=%d deny=%d):\n%s", allowIdx, denyIdx, prof)
	}
	if !strings.Contains(prof, "/Users/example/.ssh") || !strings.Contains(prof, "/Users/example/Library/Keychains") {
		t.Fatalf("profile missing default sensitive deny paths:\n%s", prof)
	}
}

func TestSeatbeltProfileResolvesMacOSSymlinkedWorkspace(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	prof, err := SeatbeltProfile(Config{Workspace: linkDir, ProxyPort: 9443, DenyReadPaths: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	realResolved, err := filepath.EvalSymlinks(realDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(prof, linkDir) || !strings.Contains(prof, realResolved) {
		t.Fatalf("expected both symlink %q and resolved %q in profile:\n%s", linkDir, realResolved, prof)
	}
}

func TestParseSnippetAndEnv(t *testing.T) {
	tok := "tok'quote$val"
	raw := []byte("# comment\nexport HTTP_PROXY='http://tunnel:tok'\\''quote$val@127.0.0.1:8443'\nexport HTTPS_PROXY='http://tunnel:tok'\\''quote$val@127.0.0.1:8443'\n")
	port, gotTok, ok := ParseSnippet(raw)
	if !ok || port != 8443 || gotTok != tok {
		t.Fatalf("ParseSnippet = (%d, %q, %v), want (8443, %q, true)", port, gotTok, ok, tok)
	}
	if _, _, ok := ParseSnippet([]byte("export HTTPS_PROXY='http://10.0.0.1:8443'\n")); ok {
		t.Fatal("non-loopback snippet must not parse")
	}

	env := Env([]string{"PATH=/usr/bin", "HTTPS_PROXY=http://old:1", "http_proxy=http://old:1"}, Config{
		ProxyPort:  9001,
		ProxyToken: "secret-tok",
		Inspect:    true,
		CACertPath: "/tmp/ca.crt",
	})
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "http://old:1") {
		t.Fatalf("old proxy vars not stripped:\n%s", joined)
	}
	if !strings.Contains(joined, "HTTPS_PROXY=http://inspect:secret-tok@127.0.0.1:9001") {
		t.Fatalf("missing inspect HTTPS_PROXY:\n%s", joined)
	}
	if !strings.Contains(joined, "NODE_EXTRA_CA_CERTS=/tmp/ca.crt") {
		t.Fatalf("missing NODE_EXTRA_CA_CERTS:\n%s", joined)
	}
}
