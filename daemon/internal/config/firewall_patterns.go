package config

import (
	"fmt"

	"github.com/cavi-ai/secure-agent/internal/policypack"
	"go.yaml.in/yaml/v3"
)

// ValidateFirewallPatterns rejects ambiguous IDs and invalid detectors before
// any persisted or running policy is changed. Go's regex engine is bounded.
func ValidateFirewallPatterns(patterns []PatternConfig) error {
	rules := make([]policypack.PatternRule, len(patterns))
	for i, p := range patterns {
		rules[i] = policypack.PatternRule{
			ID:   p.ID,
			Type: p.Type,
			Re:   p.Re,
			Mode: p.Mode,
		}
	}
	return policypack.ValidateFirewallPatterns(rules)
}

// WriteFirewallPatterns replaces only the pattern list; unrelated overlay keys
// and comments are preserved. Refuse aliases rather than modifying shared nodes.
func WriteFirewallPatterns(path string, patterns []PatternConfig) error {
	if path == "" {
		return fmt.Errorf("config path is empty")
	}
	if err := ValidateFirewallPatterns(patterns); err != nil {
		return err
	}
	doc, root, err := readOverlayDocument(path)
	if err != nil {
		return err
	}
	var fw *yaml.Node
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == "firewall" {
			fw = root.Content[i+1]
		}
	}
	if fw == nil {
		fw = &yaml.Node{Kind: yaml.MappingNode}
		setResourceMappingValue(root, "firewall", fw)
	}
	if fw.Kind != yaml.MappingNode || fw.Anchor != "" {
		return fmt.Errorf("firewall config must be an unaliased mapping")
	}
	var fields map[string]yaml.Node
	if err := fw.Decode(&fields); err != nil {
		return fmt.Errorf("invalid firewall mapping: %w", err)
	}
	for i := 0; i+1 < len(fw.Content); i += 2 {
		if fw.Content[i].Value == "<<" {
			return fmt.Errorf("firewall merge keys must be expanded before editing")
		}
	}
	if patterns == nil {
		patterns = []PatternConfig{}
	}
	var value yaml.Node
	if err := value.Encode(patterns); err != nil {
		return err
	}
	setResourceMappingValue(fw, "patterns", &value)
	return writeOverlayDocument(path, doc)
}
