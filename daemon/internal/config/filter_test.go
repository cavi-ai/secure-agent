package config

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The loaded config carries the disabled list it filtered agents by.
func TestLoadKeepsDisabledAgents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("disabled_agents:\n  - claude\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadStrict(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.DisabledAgents, []string{"claude"}) {
		t.Fatalf("DisabledAgents = %v, want [claude]", cfg.DisabledAgents)
	}
	for _, d := range cfg.Agents {
		if d.Name == "claude" {
			t.Fatal("claude still defined")
		}
	}
}

func TestFilterDisabledAgents(t *testing.T) {
	base := func() []AgentDef {
		return []AgentDef{
			{Name: "claude"}, {Name: "grok-build"}, {Name: "grok-build-ide", Kind: AgentKindInfra}, {Name: "opencode"},
		}
	}
	got := filterDisabledAgents(base(), []string{"CURSOR"})
	if len(got) != 3 || got[0].Name != "claude" || got[1].Name != "grok-build-ide" || got[2].Name != "opencode" {
		t.Fatalf("legacy cursor alias did not disable grok-build: %+v", got)
	}
	gotIDE := filterDisabledAgents(base(), []string{"cursor-ide"})
	if len(gotIDE) != 3 || gotIDE[1].Name != "grok-build" {
		t.Fatalf("legacy cursor-ide alias did not disable grok-build-ide: %+v", gotIDE)
	}
	got2 := filterDisabledAgents(base(), []string{"nothere"})
	if len(got2) != 4 {
		t.Fatalf("stale disabled entry must not drop anything: %+v", got2)
	}
	if len(filterDisabledAgents(base(), nil)) != 4 {
		t.Fatal("nil disabled must pass through")
	}
	if CanonicalAgentName("Cursor") != "grok-build" || CanonicalAgentName("cursor-ide") != "grok-build-ide" || CanonicalAgentName("claude") != "claude" {
		t.Fatal("CanonicalAgentName returned unexpected mapping")
	}
}
