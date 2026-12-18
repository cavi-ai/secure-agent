// Package policypack exports, normalizes, checksums, and dry-run validates
// shareable YAML team policy rule packs across daemon/internal/config and the CLI.
package policypack

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// SchemaVersion is the current team policy pack format version.
const SchemaVersion = 1

var (
	patternIDRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	agentIDRE   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
)

// PatternRule defines one firewall secret pattern rule in a policy pack.
type PatternRule struct {
	ID   string `yaml:"id" json:"id"`
	Type string `yaml:"type" json:"type"`
	Re   string `yaml:"re" json:"re"`
	Mode string `yaml:"mode" json:"mode"`
}

// ExpectedRule defines one expected read-then-connect or non-secret file rule.
type ExpectedRule struct {
	Scope  string `yaml:"scope,omitempty" json:"scope,omitempty"`
	Agent  string `yaml:"agent" json:"agent"`
	Reader string `yaml:"reader" json:"reader"`
	Path   string `yaml:"path" json:"path"`
	Dest   string `yaml:"dest,omitempty" json:"dest,omitempty"`
}

// PolicyPack is a portable, checksummed YAML bundle of firewall pattern modes
// and expected egress rules shared across developer machines.
type PolicyPack struct {
	Version          int                 `yaml:"version" json:"version"`
	Name             string              `yaml:"name,omitempty" json:"name,omitempty"`
	SHA256           string              `yaml:"sha256,omitempty" json:"sha256,omitempty"`
	Allowlist        map[string][]string `yaml:"allowlist,omitempty" json:"allowlist,omitempty"`
	ExpectedEgress   []ExpectedRule      `yaml:"expected_egress,omitempty" json:"expected_egress,omitempty"`
	FirewallModes    map[string]string   `yaml:"firewall_modes,omitempty" json:"firewall_modes,omitempty"`
	FirewallPatterns []PatternRule       `yaml:"firewall_patterns,omitempty" json:"firewall_patterns,omitempty"`
}

// ExportOptions locates the state files and config overlay to export or diff.
type ExportOptions struct {
	Name       string
	StateDir   string
	ConfigPath string
}

// DryRunSummary describes the validated diff of a policy pack without mutating disk.
type DryRunSummary struct {
	Valid           bool   `json:"valid"`
	Name            string `json:"name,omitempty"`
	SHA256          string `json:"sha256"`
	AllowlistAdded  int    `json:"allowlist_added"`
	ExpectedAdded   int    `json:"expected_added"`
	ModesAdded      int    `json:"modes_added"`
	ModesUpdated    int    `json:"modes_updated"`
	PatternsAdded   int    `json:"patterns_added"`
	PatternsUpdated int    `json:"patterns_updated"`
	Unchanged       int    `json:"unchanged"`
}

// ValidateFirewallPatterns rejects ambiguous IDs, unsafe modes/types, and
// invalid or empty-matching regular expressions.
func ValidateFirewallPatterns(patterns []PatternRule) error {
	if len(patterns) > 256 {
		return fmt.Errorf("at most 256 patterns are allowed")
	}
	seen := map[string]bool{}
	for _, p := range patterns {
		if !patternIDRE.MatchString(p.ID) || p.ID == "entropy" || seen[p.ID] {
			return fmt.Errorf("invalid or duplicate pattern ID")
		}
		seen[p.ID] = true
		if p.Mode != "monitor" && p.Mode != "block" {
			return fmt.Errorf("pattern %s: mode must be monitor or block", p.ID)
		}
		switch p.Type {
		case "", "unknown", "vendor-key", "cloud-key", "private-key", "env-value":
		default:
			return fmt.Errorf("pattern %s: unsupported secret type", p.ID)
		}
		if len(p.Re) == 0 || len(p.Re) > 4096 {
			return fmt.Errorf("pattern %s: expression must contain 1..4096 characters", p.ID)
		}
		re, err := regexp.Compile(p.Re)
		if err != nil {
			return fmt.Errorf("pattern %s: invalid regular expression", p.ID)
		}
		if re.MatchString("") {
			return fmt.Errorf("pattern %s: expression must not match empty text", p.ID)
		}
	}
	return nil
}

// ValidateHost normalizes a destination host/IP and rejects loopback, unspecified,
// link-local, multicast, wildcard, port-suffixed, and invalid hostnames.
func ValidateHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" {
		return "", errors.New("host cannot be empty")
	}
	for i := 0; i < len(h); i++ {
		if h[i] <= 0x20 || h[i] == 0x7f {
			return "", fmt.Errorf("host %q contains whitespace or control characters", raw)
		}
	}
	if strings.Contains(h, "://") || strings.ContainsAny(h, "/*") {
		return "", fmt.Errorf("invalid host syntax %q", raw)
	}
	// Strip surrounding IPv6 brackets if present, while rejecting host:port.
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		inner := h[1 : len(h)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil {
			return "", fmt.Errorf("invalid host syntax %q", raw)
		}
		return validateAddr(addr, raw)
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return validateAddr(addr, raw)
	}
	if strings.Contains(h, ":") {
		return "", fmt.Errorf("host %q must not include a port", raw)
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return "", fmt.Errorf("refusing loopback hostname %q", raw)
	}
	if len(h) > 253 || !strings.Contains(h, ".") {
		return "", fmt.Errorf("invalid hostname %q", raw)
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid hostname %q", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("invalid hostname %q", raw)
			}
		}
	}
	return h, nil
}

func validateAddr(addr netip.Addr, raw string) (string, error) {
	addr = addr.Unmap()
	if addr.Zone() != "" {
		return "", fmt.Errorf("refusing zoned IP address %q", raw)
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return "", fmt.Errorf("refusing local or non-routable IP destination %q", raw)
	}
	return addr.String(), nil
}

func hasControlOrPipe(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f || s[i] == '|' {
			return true
		}
	}
	return false
}

// Validate checks schema version, pattern safety, modes, allowlist hosts, and expected rules.
func Validate(p PolicyPack) error {
	if p.Version != SchemaVersion {
		return fmt.Errorf("unsupported policy pack version %d (want %d)", p.Version, SchemaVersion)
	}
	if err := ValidateFirewallPatterns(p.FirewallPatterns); err != nil {
		return err
	}
	for id, mode := range p.FirewallModes {
		if !patternIDRE.MatchString(id) {
			return fmt.Errorf("invalid firewall rule ID %q", id)
		}
		if mode != "monitor" && mode != "block" {
			return fmt.Errorf("firewall rule %s: mode must be monitor or block", id)
		}
	}
	for agent, hosts := range p.Allowlist {
		if !agentIDRE.MatchString(agent) {
			return fmt.Errorf("invalid allowlist agent %q", agent)
		}
		for _, host := range hosts {
			if _, err := ValidateHost(host); err != nil {
				return fmt.Errorf("allowlist agent %s: %w", agent, err)
			}
		}
	}
	for i, rule := range p.ExpectedEgress {
		if !agentIDRE.MatchString(rule.Agent) {
			return fmt.Errorf("expected_egress[%d]: invalid agent %q", i, rule.Agent)
		}
		if strings.TrimSpace(rule.Reader) == "" || hasControlOrPipe(rule.Reader) {
			return fmt.Errorf("expected_egress[%d]: invalid reader %q", i, rule.Reader)
		}
		if strings.TrimSpace(rule.Path) == "" || hasControlOrPipe(rule.Path) {
			return fmt.Errorf("expected_egress[%d]: invalid path %q", i, rule.Path)
		}
		switch rule.Scope {
		case "":
			if _, err := ValidateHost(rule.Dest); err != nil {
				return fmt.Errorf("expected_egress[%d]: %w", i, err)
			}
		case "file":
			if strings.TrimSpace(rule.Dest) != "" {
				return fmt.Errorf("expected_egress[%d]: file scope must not set dest", i)
			}
		default:
			return fmt.Errorf("expected_egress[%d]: unsupported scope %q", i, rule.Scope)
		}
	}
	return nil
}

// Normalize returns a deterministic copy of p with sorted keys/slices and normalized hosts.
func Normalize(p PolicyPack) PolicyPack {
	out := PolicyPack{
		Version: p.Version,
		Name:    strings.TrimSpace(p.Name),
		SHA256:  strings.TrimSpace(p.SHA256),
	}
	if len(p.Allowlist) > 0 {
		out.Allowlist = make(map[string][]string, len(p.Allowlist))
		for agent, hosts := range p.Allowlist {
			seen := map[string]struct{}{}
			clean := make([]string, 0, len(hosts))
			for _, h := range hosts {
				nh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
				if _, ok := seen[nh]; ok {
					continue
				}
				seen[nh] = struct{}{}
				clean = append(clean, nh)
			}
			sort.Strings(clean)
			if len(clean) > 0 {
				out.Allowlist[agent] = clean
			}
		}
		if len(out.Allowlist) == 0 {
			out.Allowlist = nil
		}
	}
	if len(p.ExpectedEgress) > 0 {
		type expKey struct{ scope, agent, reader, path, dest string }
		seen := map[expKey]struct{}{}
		clean := make([]ExpectedRule, 0, len(p.ExpectedEgress))
		for _, r := range p.ExpectedEgress {
			nr := ExpectedRule{
				Scope:  strings.TrimSpace(r.Scope),
				Agent:  strings.TrimSpace(r.Agent),
				Reader: r.Reader,
				Path:   r.Path,
				Dest:   strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Dest), ".")),
			}
			k := expKey{nr.Scope, nr.Agent, nr.Reader, nr.Path, nr.Dest}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			clean = append(clean, nr)
		}
		sort.Slice(clean, func(i, j int) bool {
			a, b := clean[i], clean[j]
			if a.Agent != b.Agent {
				return a.Agent < b.Agent
			}
			if a.Scope != b.Scope {
				return a.Scope < b.Scope
			}
			if a.Reader != b.Reader {
				return a.Reader < b.Reader
			}
			if a.Path != b.Path {
				return a.Path < b.Path
			}
			return a.Dest < b.Dest
		})
		out.ExpectedEgress = clean
	}
	if len(p.FirewallModes) > 0 {
		out.FirewallModes = make(map[string]string, len(p.FirewallModes))
		for id, mode := range p.FirewallModes {
			out.FirewallModes[strings.TrimSpace(id)] = strings.TrimSpace(mode)
		}
	}
	if len(p.FirewallPatterns) > 0 {
		clean := make([]PatternRule, len(p.FirewallPatterns))
		for i, pat := range p.FirewallPatterns {
			clean[i] = PatternRule{
				ID:   strings.TrimSpace(pat.ID),
				Type: strings.TrimSpace(pat.Type),
				Re:   pat.Re,
				Mode: strings.TrimSpace(pat.Mode),
			}
		}
		sort.Slice(clean, func(i, j int) bool {
			return clean[i].ID < clean[j].ID
		})
		out.FirewallPatterns = clean
	}
	return out
}

// ComputeSHA256 computes the canonical lowercase hex SHA-256 checksum over the
// normalized pack payload (with SHA256 cleared).
func ComputeSHA256(p PolicyPack) (string, error) {
	norm := Normalize(p)
	norm.SHA256 = ""
	raw, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// MarshalYAML normalizes, validates, checksums, and encodes p as YAML.
func MarshalYAML(p PolicyPack) ([]byte, error) {
	if p.Version == 0 {
		p.Version = SchemaVersion
	}
	norm := Normalize(p)
	if err := Validate(norm); err != nil {
		return nil, err
	}
	sum, err := ComputeSHA256(norm)
	if err != nil {
		return nil, err
	}
	norm.SHA256 = sum
	return yaml.Marshal(norm)
}

// ParseYAML strictly decodes, checksum-verifies, and validates a YAML policy pack.
func ParseYAML(data []byte) (PolicyPack, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var raw PolicyPack
	if err := dec.Decode(&raw); err != nil {
		if errors.Is(err, io.EOF) {
			return PolicyPack{}, errors.New("empty policy pack")
		}
		return PolicyPack{}, fmt.Errorf("decode policy pack: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return PolicyPack{}, errors.New("unexpected trailing YAML document")
	}

	norm := Normalize(raw)
	if err := Validate(norm); err != nil {
		return PolicyPack{}, err
	}
	computed, err := ComputeSHA256(norm)
	if err != nil {
		return PolicyPack{}, err
	}
	if norm.SHA256 == "" {
		return PolicyPack{}, errors.New("policy pack sha256 is required")
	}
	if norm.SHA256 != computed {
		return PolicyPack{}, fmt.Errorf("policy pack sha256 mismatch: got %s, computed %s", norm.SHA256, computed)
	}
	norm.SHA256 = computed
	return norm, nil
}

// ReadFromPaths reads the current policy without applying portable pack validation.
func ReadFromPaths(opts ExportOptions) (PolicyPack, error) {
	pack := PolicyPack{
		Version: SchemaVersion,
		Name:    strings.TrimSpace(opts.Name),
	}
	dir := strings.TrimSpace(opts.StateDir)
	if cfgPath := strings.TrimSpace(opts.ConfigPath); cfgPath != "" {
		if data, err := os.ReadFile(cfgPath); err == nil {
			var doc struct {
				Firewall struct {
					Patterns []PatternRule `yaml:"patterns"`
					Registry struct {
						SaltRef string `yaml:"salt_ref"`
					} `yaml:"registry"`
				} `yaml:"firewall"`
			}
			if err := yaml.Unmarshal(data, &doc); err != nil {
				return PolicyPack{}, fmt.Errorf("decode %s: %w", cfgPath, err)
			}
			pack.FirewallPatterns = doc.Firewall.Patterns
			if ref := doc.Firewall.Registry.SaltRef; dir == "" && ref != "" {
				if suffix, ok := strings.CutPrefix(ref, "~/"); ok {
					if home, err := os.UserHomeDir(); err == nil {
						ref = filepath.Join(home, suffix)
					}
				} else {
					ref = os.ExpandEnv(ref)
				}
				dir = filepath.Dir(ref)
			}
		} else if !os.IsNotExist(err) {
			return PolicyPack{}, fmt.Errorf("read %s: %w", cfgPath, err)
		}
	}
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, ".config", "secure-agent")
		}
	}

	if dir != "" {
		allowPath := filepath.Join(dir, "allowlist-overrides.json")
		if data, err := os.ReadFile(allowPath); err == nil {
			var allow map[string][]string
			if err := json.Unmarshal(data, &allow); err != nil || allow == nil {
				return PolicyPack{}, fmt.Errorf("decode %s: invalid JSON object", allowPath)
			}
			pack.Allowlist = allow
		} else if !os.IsNotExist(err) {
			return PolicyPack{}, fmt.Errorf("read %s: %w", allowPath, err)
		}

		expPath := filepath.Join(dir, "expected.json")
		if data, err := os.ReadFile(expPath); err == nil {
			var exp []ExpectedRule
			if err := json.Unmarshal(data, &exp); err != nil || exp == nil {
				return PolicyPack{}, fmt.Errorf("decode %s: invalid JSON array", expPath)
			}
			pack.ExpectedEgress = exp
		} else if !os.IsNotExist(err) {
			return PolicyPack{}, fmt.Errorf("read %s: %w", expPath, err)
		}

		modesPath := filepath.Join(dir, "firewall-modes.json")
		if data, err := os.ReadFile(modesPath); err == nil {
			var modes map[string]string
			if err := json.Unmarshal(data, &modes); err != nil || modes == nil {
				return PolicyPack{}, fmt.Errorf("decode %s: invalid JSON object", modesPath)
			}
			pack.FirewallModes = modes
		} else if !os.IsNotExist(err) {
			return PolicyPack{}, fmt.Errorf("read %s: %w", modesPath, err)
		}
	}

	return Normalize(pack), nil
}

// ExportFromPaths reads the current policy and returns a validated, sealed pack.
func ExportFromPaths(opts ExportOptions) (PolicyPack, error) {
	norm, err := ReadFromPaths(opts)
	if err != nil {
		return PolicyPack{}, err
	}
	if err := Validate(norm); err != nil {
		return PolicyPack{}, err
	}
	sum, err := ComputeSHA256(norm)
	if err != nil {
		return PolicyPack{}, err
	}
	norm.SHA256 = sum
	return norm, nil
}

// DryRunImport computes the exact addition/update/unchanged counts if pack were
// applied on top of current without mutating any state.
func DryRunImport(pack, current PolicyPack) DryRunSummary {
	p := Normalize(pack)
	cur := Normalize(current)
	sum := DryRunSummary{
		Valid:  true,
		Name:   p.Name,
		SHA256: p.SHA256,
	}

	curAllow := make(map[string]map[string]struct{}, len(cur.Allowlist))
	for agent, hosts := range cur.Allowlist {
		set := make(map[string]struct{}, len(hosts))
		for _, h := range hosts {
			set[h] = struct{}{}
		}
		curAllow[agent] = set
	}
	for agent, hosts := range p.Allowlist {
		existing := curAllow[agent]
		for _, h := range hosts {
			if _, ok := existing[h]; ok {
				sum.Unchanged++
			} else {
				sum.AllowlistAdded++
			}
		}
	}

	type expKey struct{ scope, agent, reader, path, dest string }
	curExp := make(map[expKey]struct{}, len(cur.ExpectedEgress))
	for _, r := range cur.ExpectedEgress {
		curExp[expKey{r.Scope, r.Agent, r.Reader, r.Path, r.Dest}] = struct{}{}
	}
	for _, r := range p.ExpectedEgress {
		if _, ok := curExp[expKey{r.Scope, r.Agent, r.Reader, r.Path, r.Dest}]; ok {
			sum.Unchanged++
		} else {
			sum.ExpectedAdded++
		}
	}

	for id, mode := range p.FirewallModes {
		curMode, ok := cur.FirewallModes[id]
		switch {
		case !ok:
			sum.ModesAdded++
		case curMode != mode:
			sum.ModesUpdated++
		default:
			sum.Unchanged++
		}
	}

	curPats := make(map[string]PatternRule, len(cur.FirewallPatterns))
	for _, pat := range cur.FirewallPatterns {
		curPats[pat.ID] = pat
	}
	for _, pat := range p.FirewallPatterns {
		curPat, ok := curPats[pat.ID]
		switch {
		case !ok:
			sum.PatternsAdded++
		case curPat != pat:
			sum.PatternsUpdated++
		default:
			sum.Unchanged++
		}
	}

	return sum
}
