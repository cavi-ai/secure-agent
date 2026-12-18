//go:build darwin

package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunSandboxNeverFallsBackWhenBinaryMissing(t *testing.T) {
	prev := sandboxExecBinary
	sandboxExecBinary = filepath.Join(t.TempDir(), "nonexistent-sandbox-exec")
	t.Cleanup(func() { sandboxExecBinary = prev })

	ws := t.TempDir()
	marker := filepath.Join(ws, "should-not-exist")
	var out, errBuf bytes.Buffer
	code := runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", ws, "--proxy-port", "8443", "--",
		"/usr/bin/touch", marker,
	})
	if code == 0 {
		t.Fatal("missing sandbox-exec must fail closed")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("child command ran unsandboxed despite missing sandbox-exec")
	}
}

func TestRunSandboxEnforcesProxyOnlyEgressAndFilesystemBounds(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "PROXIED_OK")
	}))
	defer proxySrv.Close()

	var directHits atomic.Int32
	directSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "DIRECT_BYPASS")
	}))
	defer directSrv.Close()

	u, err := url.Parse(proxySrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	proxyPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	sshDir := filepath.Join(fakeHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(sshDir, "id_test_secret")
	if err := os.WriteFile(secretFile, []byte("PRIVATE_KEY_FIXTURE"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws := t.TempDir()
	outside := t.TempDir()

	// 1. Direct non-proxy curl attempt MUST be blocked by Seatbelt.
	var out, errBuf bytes.Buffer
	code := runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", ws, "--proxy-port", strconv.Itoa(proxyPort), "--",
		"/usr/bin/curl", "--noproxy", "*", "-sS", "--max-time", "3", directSrv.URL,
	})
	if code == 0 {
		t.Fatalf("sandboxed curl bypassed proxy to directSrv! stdout=%q stderr=%q", out.String(), errBuf.String())
	}
	if directHits.Load() != 0 {
		t.Fatalf("directSrv received %d request(s); Seatbelt failed to block direct egress", directHits.Load())
	}

	// 2. Proxied request through the permitted local proxy port succeeds.
	out.Reset()
	errBuf.Reset()
	code = runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", ws, "--proxy-port", strconv.Itoa(proxyPort), "--proxy-token", "tok1", "--",
		"/usr/bin/curl", "-sS", "--max-time", "3", "--proxy", proxySrv.URL, "http://upstream.example.test/check",
	})
	if code != 0 || !strings.Contains(out.String(), "PROXIED_OK") || proxyHits.Load() < 1 {
		t.Fatalf("proxied curl failed inside sandbox: code=%d hits=%d stdout=%q stderr=%q", code, proxyHits.Load(), out.String(), errBuf.String())
	}

	// 3. Writes inside workspace succeed.
	insideFile := filepath.Join(ws, "allowed.txt")
	out.Reset()
	errBuf.Reset()
	code = runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", ws, "--proxy-port", strconv.Itoa(proxyPort), "--",
		"/bin/sh", "-c", `printf ok > "$1"`, "sh", insideFile,
	})
	if code != 0 {
		t.Fatalf("write inside workspace failed: code=%d stderr=%q", code, errBuf.String())
	}

	// 4. Writes outside workspace fail.
	outsideFile := filepath.Join(outside, "blocked.txt")
	out.Reset()
	errBuf.Reset()
	code = runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", ws, "--proxy-port", strconv.Itoa(proxyPort), "--",
		"/usr/bin/touch", outsideFile,
	})
	if code == 0 {
		t.Fatalf("write outside workspace succeeded; Seatbelt failed to isolate filesystem")
	}

	// 5. Reads of sensitive home files fail.
	out.Reset()
	errBuf.Reset()
	code = runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", ws, "--proxy-port", strconv.Itoa(proxyPort), "--",
		"/bin/cat", secretFile,
	})
	if code == 0 || strings.Contains(out.String(), "PRIVATE_KEY_FIXTURE") {
		t.Fatalf("sensitive file read succeeded inside sandbox! code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
}
