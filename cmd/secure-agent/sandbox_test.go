package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLIErrorsAndPrintProfile(t *testing.T) {
	ws := t.TempDir()
	missingSnippet := filepath.Join(t.TempDir(), "missing-agent-env.sh")

	var out, errBuf bytes.Buffer
	code := runCommand(&out, &errBuf, strings.NewReader(""), []string{"--sandbox", "--workspace", ws, "--snippet", missingSnippet, "--", "echo", "hi"})
	if code == 0 || !strings.Contains(errBuf.String(), "refusing to run unsandboxed") {
		t.Fatalf("missing proxy port must fail closed without running unsandboxed: code=%d stderr=%q", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code = runCommand(&out, &errBuf, strings.NewReader(""), []string{"--sandbox", "--workspace", ws, "--proxy-port", "8443"})
	if code == 0 || !strings.Contains(errBuf.String(), "Usage: secure-agent run") {
		t.Fatalf("missing command must print usage and exit non-zero: code=%d stderr=%q", code, errBuf.String())
	}

	// Auto-discovers proxy port from snippet file and prints Seatbelt profile.
	snippetFile := filepath.Join(t.TempDir(), "agent-env.sh")
	if err := os.WriteFile(snippetFile, []byte("export HTTPS_PROXY='http://tunnel:tok123@127.0.0.1:9443'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = runCommand(&out, &errBuf, strings.NewReader(""), []string{"--print-profile", "--workspace", ws, "--snippet", snippetFile})
	if code != 0 {
		t.Fatalf("--print-profile failed (code=%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `(allow network-outbound (remote tcp "localhost:9443"))`) {
		t.Fatalf("printed profile missing discovered port 9443:\n%s", out.String())
	}
}
