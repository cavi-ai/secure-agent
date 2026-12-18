//go:build !darwin

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunSandboxRejectsUnsupportedPlatform(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runCommand(&out, &errBuf, strings.NewReader(""), []string{
		"--sandbox", "--workspace", t.TempDir(), "--proxy-port", "8443", "--", "echo", "hi",
	})
	if code == 0 || !strings.Contains(errBuf.String(), "refusing to run unsandboxed") {
		t.Fatalf("non-darwin --sandbox must fail closed: code=%d stderr=%q", code, errBuf.String())
	}
}
