package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cavi-ai/secure-agent/internal/policypack"
)

func TestValidateFirewallPatternsDelegation(t *testing.T) {
	valid := []PatternConfig{{ID: "corp-tok", Type: "vendor-key", Re: `ctk_[0-9]{16}`, Mode: "block"}}
	if err := ValidateFirewallPatterns(valid); err != nil {
		t.Fatalf("unexpected error on valid pattern: %v", err)
	}
	badRegex := []PatternConfig{{ID: "bad-re", Type: "vendor-key", Re: `[unclosed`, Mode: "block"}}
	if err := ValidateFirewallPatterns(badRegex); err == nil {
		t.Fatal("expected error for invalid regex")
	}
	emptyMatch := []PatternConfig{{ID: "empty-re", Type: "vendor-key", Re: `a*`, Mode: "monitor"}}
	if err := ValidateFirewallPatterns(emptyMatch); err == nil {
		t.Fatal("expected error for regex matching empty string")
	}
}

func TestExportAndValidatePolicyPackYAML(t *testing.T) {
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "allowlist-overrides.json"), []byte(`{"claude":["api.anthropic.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "firewall-modes.json"), []byte(`{"aws-key":"block"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	pack, err := ExportPolicyPack(policypack.ExportOptions{Name: "core", StateDir: stateDir})
	if err != nil {
		t.Fatalf("ExportPolicyPack: %v", err)
	}
	raw, err := policypack.MarshalYAML(pack)
	if err != nil {
		t.Fatalf("MarshalYAML: %v", err)
	}
	parsed, err := ValidatePolicyPackYAML(raw)
	if err != nil {
		t.Fatalf("ValidatePolicyPackYAML: %v", err)
	}
	if parsed.SHA256 != pack.SHA256 || parsed.Name != "core" {
		t.Fatalf("unexpected parsed pack: %+v", parsed)
	}

	tamperedChecksum := "version: 1\nname: core\nsha256: ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\nallowlist:\n  claude:\n    - api.anthropic.com\n"
	if _, err := ValidatePolicyPackYAML([]byte(tamperedChecksum)); err == nil {
		t.Fatal("expected checksum mismatch error")
	}

	loopbackPack := "version: 1\nname: bad\nallowlist:\n  claude:\n    - 127.0.0.1\n"
	if _, err := ValidatePolicyPackYAML([]byte(loopbackPack)); err == nil {
		t.Fatal("expected loopback rejection error")
	}
}
