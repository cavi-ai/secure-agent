package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestMCPProxyRequiresACommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runMCPProxy(&stdout, &stderr, io.NopCloser(strings.NewReader("")), nil)
	if code == 0 || !strings.Contains(stderr.String(), "Usage: secure-agent mcp-proxy") {
		t.Fatalf("expected usage and failure, got code=%d stderr=%q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("unexpected data on stdout: %q", stdout.String())
	}
}
