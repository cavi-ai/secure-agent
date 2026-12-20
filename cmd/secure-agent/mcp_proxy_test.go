package main

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/internal/mcpproxy"
)

func TestMCPLauncherPins(t *testing.T) {
	dir := t.TempDir()
	first := []string{"node", "a.js", "--token=private"}
	second := []string{"node", "b.js", "--token=private"}
	path := mcpPinDirectory(dir, "", first)
	if strings.Contains(path, "private") || mcpPinDirectory(dir, "named", first) != dir {
		t.Fatal("arguments exposed or named server moved")
	}
	if err := mcpproxy.NewFilePinStore(path).Save("node", map[string]string{"one": "hash"}); err != nil {
		t.Fatal(err)
	}
	for i, argv := range [][]string{first, second} {
		store := mcpproxy.NewFilePinStore(mcpPinDirectory(dir, "", argv))
		if _, exists, err := store.Load("node"); err != nil || exists != (i == 0) {
			t.Fatalf("launcher %d: exists=%v err=%v", i, exists, err)
		}
	}
}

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
