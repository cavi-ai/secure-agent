package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
)

func TestIssueReceipt(t *testing.T) {
	dir := t.TempDir()
	path, journal := filepath.Join(dir, "key.pem"), filepath.Join(dir, "checks.jsonl")
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	result := integrity.Receipt{Project: "example", Policy: "checks", Candidate: strings.Repeat("a", 40), ID: "unit", Definition: "v1", Environment: "runner", Run: "build", Attempt: 1, Finished: at, Expires: at.Add(time.Hour), Conclusion: "passed", Passed: []string{"first"}}
	b, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err = issue(path, journal, bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
	if err = issue(path, journal, bytes.NewReader(b)); err == nil {
		t.Fatal("accepted a replayed attempt")
	}
	output, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	var line struct{ Body, Signature []byte }
	if err = json.Unmarshal(output, &line); err != nil || !ed25519.Verify(pub, line.Body, line.Signature) || !bytes.Equal(line.Body, b) {
		t.Fatalf("invalid signed result: %v", err)
	}
}
