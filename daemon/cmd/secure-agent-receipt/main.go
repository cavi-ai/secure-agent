// Command secure-agent-receipt appends a trusted CI result to a signed journal.
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "retain" {
		if err := integrity.Retain(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, "could not retain signed receipts:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: secure-agent-receipt <signing-key.pem> <journal.jsonl> < result.json")
		fmt.Fprintln(os.Stderr, "       secure-agent-receipt retain <policy.json> <worktree-id>")
		os.Exit(2)
	}
	if err := issue(os.Args[1], os.Args[2], os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "could not append CI receipt:", err)
		os.Exit(1)
	}
}

func issue(keyPath, journal string, input io.Reader) error {
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return errors.New("signing key unavailable")
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return errors.New("expected a PKCS#8 private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return errors.New("expected an Ed25519 key")
	}
	result, err := io.ReadAll(io.LimitReader(input, 4<<20+1))
	if err != nil || len(result) > 4<<20 {
		return errors.New("invalid receipt size")
	}
	return integrity.AppendReceipt(journal, result, key)
}
