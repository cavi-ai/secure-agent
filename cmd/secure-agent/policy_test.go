package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/internal/policypack"
)

func TestPolicyImportDryRunRejectsInvalidRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}

	writePack := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid regex",
			yaml: "version: 1\nname: bad-regex\nfirewall_patterns:\n  - id: custom-tok\n    type: vendor-key\n    re: \"[unclosed\"\n    mode: monitor\n",
		},
		{
			name: "empty matching regex",
			yaml: "version: 1\nname: empty-match\nfirewall_patterns:\n  - id: custom-empty\n    type: vendor-key\n    re: \"a*\"\n    mode: monitor\n",
		},
		{
			name: "allowlist loopback ipv4",
			yaml: "version: 1\nname: lo4\nallowlist:\n  claude:\n    - 127.0.0.1\n",
		},
		{
			name: "allowlist loopback ipv6",
			yaml: "version: 1\nname: lo6\nallowlist:\n  claude:\n    - \"::1\"\n",
		},
		{
			name: "allowlist localhost",
			yaml: "version: 1\nname: lh\nallowlist:\n  claude:\n    - localhost\n",
		},
		{
			name: "allowlist subdomain localhost",
			yaml: "version: 1\nname: sublh\nallowlist:\n  claude:\n    - api.localhost\n",
		},
		{
			name: "allowlist unspecified",
			yaml: "version: 1\nname: unspec\nallowlist:\n  claude:\n    - 0.0.0.0\n",
		},
		{
			name: "allowlist link-local metadata",
			yaml: "version: 1\nname: meta\nallowlist:\n  claude:\n    - 169.254.169.254\n",
		},
		{
			name: "expected egress loopback",
			yaml: "version: 1\nname: exp-lo\nexpected_egress:\n  - agent: claude\n    reader: tool\n    path: ~/.env\n    dest: 127.0.0.1\n",
		},
		{
			name: "unknown yaml field",
			yaml: "version: 1\nname: extra\nunexpected_key: true\n",
		},
		{
			name: "checksum mismatch",
			yaml: "version: 1\nname: bad-sha\nsha256: 0000000000000000000000000000000000000000000000000000000000000000\nallowlist:\n  claude:\n    - api.anthropic.com\n",
		},
		{
			name: "missing checksum",
			yaml: "version: 1\nname: unsigned\nallowlist:\n  claude:\n    - service.example.com\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writePack(strings.ReplaceAll(tc.name, " ", "_")+".yaml", tc.yaml)
			var out, errBuf bytes.Buffer
			code := runPolicyImport(&out, &errBuf, []string{"--dry-run", "--state-dir", stateDir, "--file", path})
			if code == 0 {
				t.Fatalf("expected non-zero exit for %s, got 0 (stdout=%s)", tc.name, out.String())
			}
			if errBuf.Len() == 0 {
				t.Fatalf("expected stderr diagnostic for %s", tc.name)
			}
		})
	}

	t.Run("missing dry-run flag", func(t *testing.T) {
		validPath := writePack("valid.yaml", "version: 1\nname: valid\nallowlist:\n  claude:\n    - api.anthropic.com\n")
		var out, errBuf bytes.Buffer
		code := runPolicyImport(&out, &errBuf, []string{"--state-dir", stateDir, "--file", validPath})
		if code == 0 {
			t.Fatal("expected error when --dry-run is omitted")
		}
		entries, err := os.ReadDir(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("state dir modified without --dry-run: %+v", entries)
		}
	})
}

func TestPolicyExportReadsDaemonPolicyPaths(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "daemon-policy")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "overlay.yaml")
	data := fmt.Sprintf("firewall:\n  registry:\n    salt_ref: %q\n", filepath.Join(state, "fw-salt"))
	for path, contents := range map[string]string{
		cfg: data,
		filepath.Join(state, "allowlist-overrides.json"): `{"claude":["service.example.com"]}`,
		filepath.Join(state, "firewall-modes.json"):      `{"entropy":"block"}`,
	} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("SECURE_AGENT_CONFIG", cfg)

	var output, diagnostic bytes.Buffer
	if code := runPolicyExport(&output, &diagnostic, nil); code != 0 {
		t.Fatalf("export exited %d: %s", code, diagnostic.String())
	}
	pack, err := policypack.ParseYAML(output.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if hosts := pack.Allowlist["claude"]; len(hosts) != 1 || hosts[0] != "service.example.com" {
		t.Fatalf("daemon allowlist missing: %v", hosts)
	}
	if pack.FirewallModes["entropy"] != "block" {
		t.Fatalf("daemon entropy mode missing: %v", pack.FirewallModes)
	}
}

func TestPolicyExportAndDryRunImportRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	srcState := filepath.Join(dir, "src-state")
	if err := os.MkdirAll(srcState, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(srcState, "allowlist-overrides.json"), []byte(`{"claude":["api.anthropic.com","statsig.anthropic.com"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcState, "expected.json"), []byte(`[{"agent":"claude","reader":"tool","path":"~/.config/gh/hosts.yml","dest":"api.github.com","created_at":"2026-12-01T00:00:00Z"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcState, "firewall-modes.json"), []byte(`{"aws-key":"block","github-pat":"monitor"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	srcConfig := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(srcConfig, []byte("firewall:\n  patterns:\n    - id: custom-vendor\n      type: vendor-key\n      re: \"cvk_[A-Za-z0-9]{24}\"\n      mode: block\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	packPath := filepath.Join(dir, "team-pack.yaml")
	if err := os.WriteFile(packPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(packPath, 0o644); err != nil {
		t.Fatal(err)
	}
	var expOut, expErr bytes.Buffer
	expCode := runPolicyExport(&expOut, &expErr, []string{
		"--state-dir", srcState,
		"--config", srcConfig,
		"--name", "eng-team",
		"--output", packPath,
	})
	if expCode != 0 {
		t.Fatalf("export failed (%d): %s", expCode, expErr.String())
	}

	info, err := os.Stat(packPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("pack permissions = %o, want 600", perm)
	}

	emptyState := filepath.Join(dir, "empty-state")
	if err := os.MkdirAll(emptyState, 0o700); err != nil {
		t.Fatal(err)
	}

	var impOut, impErr bytes.Buffer
	impCode := runPolicyImport(&impOut, &impErr, []string{
		"--dry-run",
		"--json",
		"--state-dir", emptyState,
		"--config", filepath.Join(dir, "missing-config.yaml"),
		"--file", packPath,
	})
	if impCode != 0 {
		t.Fatalf("dry-run import failed (%d): %s", impCode, impErr.String())
	}

	var sum struct {
		Valid          bool   `json:"valid"`
		Name           string `json:"name"`
		SHA256         string `json:"sha256"`
		AllowlistAdded int    `json:"allowlist_added"`
		ExpectedAdded  int    `json:"expected_added"`
		ModesAdded     int    `json:"modes_added"`
		ModesUpdated   int    `json:"modes_updated"`
		PatternsAdded  int    `json:"patterns_added"`
		Unchanged      int    `json:"unchanged"`
	}
	if err := json.Unmarshal(impOut.Bytes(), &sum); err != nil {
		t.Fatalf("decode dry-run summary: %v", err)
	}
	if !sum.Valid || sum.Name != "eng-team" || len(sum.SHA256) != 64 {
		t.Fatalf("unexpected summary header: %+v", sum)
	}
	if sum.AllowlistAdded != 2 || sum.ExpectedAdded != 1 || sum.ModesAdded != 2 || sum.PatternsAdded != 1 || sum.Unchanged != 0 {
		t.Fatalf("unexpected diff counts: %+v", sum)
	}
	if entries, err := os.ReadDir(emptyState); err != nil || len(entries) != 0 {
		t.Fatalf("dry-run modified emptyState: entries=%+v err=%v", entries, err)
	}

	var sameOut, sameErr bytes.Buffer
	sameCode := runPolicyImport(&sameOut, &sameErr, []string{
		"--dry-run",
		"--json",
		"--state-dir", srcState,
		"--config", srcConfig,
		packPath,
	})
	if sameCode != 0 {
		t.Fatalf("repeat dry-run failed (%d): %s", sameCode, sameErr.String())
	}
	sum = struct {
		Valid          bool   `json:"valid"`
		Name           string `json:"name"`
		SHA256         string `json:"sha256"`
		AllowlistAdded int    `json:"allowlist_added"`
		ExpectedAdded  int    `json:"expected_added"`
		ModesAdded     int    `json:"modes_added"`
		ModesUpdated   int    `json:"modes_updated"`
		PatternsAdded  int    `json:"patterns_added"`
		Unchanged      int    `json:"unchanged"`
	}{}
	if err := json.Unmarshal(sameOut.Bytes(), &sum); err != nil {
		t.Fatalf("decode repeat summary: %v", err)
	}
	if sum.AllowlistAdded != 0 || sum.ExpectedAdded != 0 || sum.ModesAdded != 0 || sum.ModesUpdated != 0 || sum.PatternsAdded != 0 || sum.Unchanged != 6 {
		t.Fatalf("expected 6 unchanged and 0 changes, got %+v", sum)
	}
}
