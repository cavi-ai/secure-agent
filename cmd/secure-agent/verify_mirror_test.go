package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/internal/mirrorchain"
)

func writeChainedMirrorFixture(t *testing.T, path string, payloads []string) {
	t.Helper()
	var buf bytes.Buffer
	prev := mirrorchain.Genesis
	for _, p := range payloads {
		line, h, err := mirrorchain.SealLine([]byte(p), prev)
		if err != nil {
			t.Fatalf("SealLine(%s): %v", p, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		prev = h
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyMirrorCLI(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	validPath := filepath.Join(dir, "events.jsonl")
	writeChainedMirrorFixture(t, validPath, []string{
		`{"id":"f1","rule":"proxy-secret-leak"}`,
		`{"id":"f2","rule":"sensitive-read-then-connect"}`,
		`{"id":"f3","rule":"proxy-prompt-injection"}`,
	})

	t.Run("valid plain text", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runVerifyMirror(&out, &errBuf, []string{"--path", validPath})
		if code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr=%s)", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "OK:") || !strings.Contains(out.String(), "3 entries") {
			t.Fatalf("unexpected stdout: %q", out.String())
		}
	})

	t.Run("valid json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runVerifyMirror(&out, &errBuf, []string{"--json", validPath})
		if code != 0 {
			t.Fatalf("exit = %d, want 0 (stderr=%s)", code, errBuf.String())
		}
		var res mirrorchain.Result
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if !res.Valid || res.Entries != 3 || res.HeadSHA256 == "" {
			t.Fatalf("unexpected json result: %+v", res)
		}
	})

	t.Run("recorded checkpoint", func(t *testing.T) {
		checkpoint, err := mirrorchain.VerifyFile(validPath)
		if err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		if code := runVerifyMirror(&out, &errBuf, []string{"--expected-head", checkpoint.HeadSHA256, validPath}); code != 0 {
			t.Fatalf("matching checkpoint: exit %d, stderr=%q", code, errBuf.String())
		}
		earlier := filepath.Join(dir, "earlier.jsonl")
		writeChainedMirrorFixture(t, earlier, []string{`{"id":"f1","rule":"proxy-secret-leak"}`})
		out.Reset()
		code := runVerifyMirror(&out, &errBuf, []string{"--json", "--expected-head", checkpoint.HeadSHA256, earlier})
		var res mirrorchain.Result
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if code != 1 || res.Valid || !strings.Contains(res.Error, "expected checkpoint") {
			t.Fatalf("different checkpoint: exit %d, result %+v", code, res)
		}
	})

	t.Run("tampered middle line plain and json", func(t *testing.T) {
		tamperedPath := filepath.Join(dir, "tampered.jsonl")
		raw, err := os.ReadFile(validPath)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
		lines[1] = strings.Replace(lines[1], `"f2"`, `"fx"`, 1)
		if err := os.WriteFile(tamperedPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		code := runVerifyMirror(&out, &errBuf, []string{"--path", tamperedPath})
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "FAIL:") || !strings.Contains(errBuf.String(), "line 2") {
			t.Fatalf("unexpected stderr: %q", errBuf.String())
		}

		var jsonOut, jsonErr bytes.Buffer
		codeJSON := runVerifyMirror(&jsonOut, &jsonErr, []string{"--path", tamperedPath, "--json"})
		if codeJSON != 1 {
			t.Fatalf("json exit = %d, want 1", codeJSON)
		}
		var res mirrorchain.Result
		if err := json.Unmarshal(jsonOut.Bytes(), &res); err != nil {
			t.Fatalf("decode json: %v", err)
		}
		if res.Valid || res.FailedLine != 2 {
			t.Fatalf("unexpected tampered json result: %+v", res)
		}
	})

	t.Run("missing file", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := runVerifyMirror(&out, &errBuf, []string{"--path", filepath.Join(dir, "missing.jsonl")})
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
		if !strings.Contains(errBuf.String(), "FAIL:") {
			t.Fatalf("expected FAIL output, got %q", errBuf.String())
		}
	})
}
