package config

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/inference"
	"github.com/cavi-ai/secure-agent/daemon/internal/loopback"
	"github.com/cavi-ai/secure-agent/daemon/internal/shellreview"
	"go.yaml.in/yaml/v3"
)

//go:embed defaults.yaml
var defaultBytes []byte

//go:embed guard-rules.json
var guardRulesBytes []byte

// GuardRuleDoc is the JSON the directory-guard hook and the correlator both
// read: rule ids, path globs, and directory-scan prefixes.
type GuardRuleDoc struct {
	Rules   []GuardPathRule `json:"rules"`
	DirScan [][]string      `json:"dir_scan"`
}

type GuardPathRule struct {
	ID            string   `json:"id"`
	Paths         []string `json:"paths"`
	Mode          string   `json:"mode"`
	ReadSensitive bool     `json:"read_sensitive"`
}

func ParseGuardRules(b []byte) (GuardRuleDoc, error) {
	var doc GuardRuleDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		return GuardRuleDoc{}, err
	}
	if len(doc.Rules) == 0 {
		return GuardRuleDoc{}, fmt.Errorf("guard-rules.json: no rules")
	}
	return doc, nil
}

func globSafeForCorrelator(p string) bool {
	// sensitive.Classify matches filepath.Base(glob) against the file name.
	// A glob whose base is "*" or "**" (* as in ~/.azure/**) would mark every
	// file on disk sensitive.
	base := filepath.Base(filepath.Clean(p))
	return base != "*" && base != "**"
}

func mergeGuardRulePaths(raw *rawConfig) {
	doc, err := LoadGuardPolicy(filepath.Join(filepath.Dir(expandPath(raw.SocketPath)), "guard-rules.json"))
	if err != nil {
		log.Printf("config: guard-rules.json: %v", err)
		return
	}
	seen := make(map[string]bool, len(raw.SensitiveGlobs)+16)
	for _, g := range raw.SensitiveGlobs {
		seen[g] = true
	}
	for _, r := range doc.Rules {
		if !r.ReadSensitive {
			continue
		}
		for _, p := range r.Paths {
			if p == "" || seen[p] || !globSafeForCorrelator(p) {
				continue
			}
			raw.SensitiveGlobs = append(raw.SensitiveGlobs, p)
			seen[p] = true
		}
	}
	seenPath := make(map[string]bool, len(raw.SensitivePaths)+8)
	for _, p := range raw.SensitivePaths {
		seenPath[p] = true
	}
	for _, pair := range doc.DirScan {
		if len(pair) < 1 || pair[0] == "" || seenPath[pair[0]] {
			continue
		}
		raw.SensitivePaths = append(raw.SensitivePaths, pair[0])
		seenPath[pair[0]] = true
	}
}

type AgentDef struct {
	Name  string   `yaml:"name"`
	Match []string `yaml:"match"`
	// Kind separates real coding agents from shared infrastructure (IDEs,
	// local model servers, MCP servers). Empty means "agent". Infra is still
	// tracked — monitored, killable, resource-visible — but it is never
	// counted as an agent or a session in the headline numbers, and its
	// memory never shows up as "reclaimable".
	Kind string `yaml:"kind,omitempty"`
}

// AgentKindInfra marks a matched process family as shared infrastructure
// rather than a coding agent (see AgentDef.Kind).
const AgentKindInfra = "infra"

// NormalizeAgentKind maps the zero value to the default kind so tagger and
// tracker never special-case "".
func NormalizeAgentKind(kind string) string {
	if kind == AgentKindInfra {
		return AgentKindInfra
	}
	return "agent"
}

// FirewallConfig configures the egress secret-leak firewall (see the
// egress-secret-leak-firewall design doc).
type FirewallConfig struct {
	Mode     string                  `yaml:"mode"` // monitor | block (global default)
	Registry RegistryConfig          `yaml:"registry"`
	Patterns []PatternConfig         `yaml:"patterns"`
	Entropy  EntropyConfig           `yaml:"entropy"`
	Vendors  map[string]VendorConfig `yaml:"vendors"`
	Context  ContextConfig           `yaml:"context"`
}

type RegistryConfig struct {
	SaltRef       string        `yaml:"salt_ref"`
	IngestSources []string      `yaml:"ingest_sources"`
	Fingerprints  []Fingerprint `yaml:"fingerprints"`
}

type Fingerprint struct {
	ID    string `yaml:"id"`
	Type  string `yaml:"type"`
	Len   int    `yaml:"len"`
	Label string `yaml:"label"`
	HMAC  string `yaml:"hmac"`
}

type PatternConfig struct {
	ID   string `yaml:"id" json:"id"`
	Type string `yaml:"type" json:"type"`
	Re   string `yaml:"re" json:"re"`
	Mode string `yaml:"mode" json:"mode"`
}

type EntropyConfig struct {
	Enabled bool    `yaml:"enabled"`
	MinLen  int     `yaml:"min_len"`
	MinBits float64 `yaml:"min_bits"`
	Mode    string  `yaml:"mode"`
}

type VendorConfig struct {
	Hosts      []string `yaml:"hosts"`
	AuthHeader string   `yaml:"auth_header"`
}

type ContextConfig struct {
	AllowOwnVendorAuth    bool `yaml:"allow_own_vendor_auth"`
	TreatBodySecretAsLeak bool `yaml:"treat_body_secret_as_leak"`
}

// WebhookConfig is one HMAC-signed fleet sink.
type WebhookConfig struct {
	URL    string   `yaml:"url"`
	Secret string   `yaml:"secret"`
	Events []string `yaml:"events"` // integrity requires opt-in; empty includes the other event kinds
}

// FleetConfig configures downstream fleet-oversight delivery.
type FleetConfig struct {
	Webhooks []WebhookConfig `yaml:"webhooks"`
	// Hostname overrides os.Hostname() in status envelopes — the display name
	// collectors show for this node.
	Hostname string `yaml:"hostname"`
	// Labels are operator-defined grouping dimensions (env, role, team…)
	// carried in status envelopes for multi-fleet views.
	Labels map[string]string `yaml:"labels"`
	// HeartbeatIntervalSec is the status-envelope cadence (default 60s).
	// Posture-state transitions always push immediately regardless.
	HeartbeatIntervalSec int `yaml:"heartbeat_interval_sec"`
}

// Capability profile names for per-workspace CaMeL-inspired capability budgets.
const (
	CapabilityProfileReadOnly = "read-only"
	CapabilityProfileLocalDev = "local-dev"
	CapabilityProfileRelease  = "release"
)

// CwdOverride pins one directory subtree to specific guard-rule modes — the
// per-project policy layer (deny .env in the production repo, monitor
// everywhere else). Written to guard-cwd-overrides.json for the hook to read.
type CwdOverride struct {
	CwdPrefix          string            `yaml:"cwd_prefix" json:"cwd_prefix"`
	Rules              map[string]string `yaml:"rules" json:"rules"` // rule_id -> monitor|prompt|deny
	CapabilityProfile  string            `yaml:"capability_profile,omitempty" json:"capability_profile,omitempty"`
	AllowedEgressHosts []string          `yaml:"allowed_egress_hosts,omitempty" json:"allowed_egress_hosts,omitempty"`
}

// DirectoryGuardConfig configures the interactive filesystem guard (pillar 2).
// The hook owns the rule set — it is a stdlib-only Python process and cannot
// parse YAML — via its own embedded copy plus the user's guard-modes.json
// override file. The daemon config carries the prompt deadline (the broker
// answers 3 s before it; a hook that stops waiting first withdraws its
// prompt) and the per-project overrides it writes for the hook.
type DirectoryGuardConfig struct {
	ShellReview      shellreview.Config `yaml:"shell_review"`
	PromptDeadlineMS int                `yaml:"prompt_deadline_ms"`
	CwdOverrides     []CwdOverride      `yaml:"cwd_overrides"`
}

// ResourceControlConfig governs whole attributed session families. Zero
// limits disable that dimension. Termination is never a default: operators
// must explicitly select mode=terminate in their private config overlay.
type ResourceControlConfig struct {
	Mode               string                       `yaml:"mode" json:"mode"` // observe | prompt | terminate
	MaxRSSMB           uint64                       `yaml:"max_rss_mb" json:"max_rss_mb"`
	MaxCPUPercent      float64                      `yaml:"max_cpu_percent" json:"max_cpu_percent"`
	SustainSeconds     int                          `yaml:"sustain_seconds" json:"sustain_seconds"`
	CooldownSeconds    int                          `yaml:"cooldown_seconds" json:"cooldown_seconds"`
	Interventions      []ResourceInterventionConfig `yaml:"interventions,omitempty" json:"interventions,omitempty"`
	WorkspaceOverrides []ResourceControlOverride    `yaml:"workspace_overrides,omitempty" json:"workspace_overrides"`
}

type ResourceInterventionConfig struct {
	Action       string `yaml:"action" json:"action"`
	AfterSeconds int    `yaml:"after_seconds" json:"after_seconds"`
	Nice         int    `yaml:"nice,omitempty" json:"nice,omitempty"`
}

// ResourceControlOverride applies a complete policy to one workspace subtree.
// Complete policies make the effective behavior reviewable without hidden
// field inheritance from the machine default.
type ResourceControlOverride struct {
	CwdPrefix       string                       `yaml:"cwd_prefix" json:"cwd_prefix"`
	Mode            string                       `yaml:"mode" json:"mode"`
	MaxRSSMB        uint64                       `yaml:"max_rss_mb" json:"max_rss_mb"`
	MaxCPUPercent   float64                      `yaml:"max_cpu_percent" json:"max_cpu_percent"`
	SustainSeconds  int                          `yaml:"sustain_seconds" json:"sustain_seconds"`
	CooldownSeconds int                          `yaml:"cooldown_seconds" json:"cooldown_seconds"`
	Interventions   []ResourceInterventionConfig `yaml:"interventions,omitempty" json:"interventions,omitempty"`
}

// AdvisorYAML is the on-disk shape of the local advisor config.
type AdvisorYAML struct {
	Protocol             string `yaml:"protocol"`
	Enabled              bool   `yaml:"enabled"`
	Endpoint             string `yaml:"endpoint"`
	APIKeyFile           string `yaml:"api_key_file"`
	Model                string `yaml:"model"`
	TimeoutMS            int    `yaml:"timeout_ms"`
	Managed              bool   `yaml:"managed"`
	ManagedModel         string `yaml:"managed_model"`
	ClassifierEndpoint   string `yaml:"classifier_endpoint"`
	ClassifierAPIKeyFile string `yaml:"classifier_api_key_file"`
	ClassifierModel      string `yaml:"classifier_model"`
	Debug                bool   `yaml:"debug"`
}

// AdvisorConfig configures the local triage advisor. Disabled unless
// explicitly opted in; the endpoint must be loopback (the privacy guarantee
// is enforced at validation time and again at client construction).
// Managed mode: the daemon spawns/supervises the model server itself and
// computes the endpoint — Endpoint is ignored (and must not be set).
type AdvisorConfig struct {
	Protocol             string
	Enabled              bool
	Endpoint             string
	APIKeyFile           string
	Model                string
	Timeout              time.Duration
	Managed              bool
	ManagedModel         string
	ClassifierEndpoint   string
	ClassifierAPIKeyFile string
	ClassifierModel      string
	Debug                bool
}

// SystemAgentConfig configures the system agent behind the console's Agent
// tab: a chat with a model served by a LOCAL Ollama that drafts plans and
// dispatches a harness (Claude Code, Codex, OpenClaw, Hermes Agent) run
// against that same Ollama, so the work never reaches a vendor model. Off
// unless enabled; the endpoint must be loopback, like the advisor's.
type SystemAgentConfig struct {
	Enabled bool `yaml:"enabled"`
	// Debug logs bounded request/tool metadata, never evidence or reply text.
	Debug bool `yaml:"debug"`
	// Endpoint is the Ollama base URL (no /v1).
	Endpoint string `yaml:"endpoint"`
	// Model is the chat model; "" = the first model the server lists.
	Model string `yaml:"model"`
	// HarnessModel is the model dispatched harnesses run; "" = Model. A
	// harness needs a tool-calling model with a long context.
	HarnessModel string `yaml:"harness_model"`
	// TimeoutMinutes bounds one headless dispatch (0 = 30).
	TimeoutMinutes int `yaml:"timeout_minutes"`
	// AutoReview sends new findings to the agent's review queue without a
	// click (batched and spaced; see api.NoteNewFlag).
	AutoReview bool `yaml:"auto_review"`
	// AutoReviewMinSeverity is the detector severity cutoff (0 = 2).
	AutoReviewMinSeverity int `yaml:"auto_review_min_severity"`
	// AutoReviewExcludedRules excludes exact finding rule IDs from automatic
	// review only; detection, notifications and manual review are unchanged.
	AutoReviewExcludedRules []string `yaml:"auto_review_excluded_rules"`
}

// RetentionYAML is the on-disk shape of event retention. Zero values fall
// back to the store defaults (conn churn 24h, everything else 7d).
type RetentionYAML struct {
	ConnEventHours int `yaml:"conn_event_hours"`
	EventDays      int `yaml:"event_days"`
}

// RetentionConfig is per-kind time-based event retention.
type RetentionConfig struct {
	ConnEvent time.Duration
	Event     time.Duration
}

// OTLPConfig configures the OpenTelemetry trace exporter (opt-in). Empty
// endpoint disables it. Sessions and trace events are exported as OTLP/HTTP
// JSON spans; no secrets cross this wire.
type OTLPConfig struct {
	Endpoint string            `yaml:"endpoint"`
	Headers  map[string]string `yaml:"headers"`
	Service  string            `yaml:"service"`
	Labels   map[string]string `yaml:"labels"`
}

// WorktreesConfig configures the worktree hunter. Roots are extra
// directories searched for repositories; StaleDays is the idle age that
// marks a worktree stale (0 = the hunter's default).
type WorktreesConfig struct {
	Roots     []string `yaml:"roots"`
	StaleDays int      `yaml:"stale_days"`
}

// priceYAML is one `pricing` entry: USD per 1M tokens.
type priceYAML struct {
	Input  *float64 `yaml:"input"`
	Output *float64 `yaml:"output"`
}

// LocalInferenceConfig controls passive observation and optional authenticated
// frontends. Gateways never start or replace their model backend.
type LocalInferenceConfig struct {
	Enabled   bool                      `yaml:"enabled"`
	Endpoints []string                  `yaml:"endpoints"`
	Gateways  []inference.GatewayConfig `yaml:"gateways"`
}

type rawConfig struct {
	LocalInference       LocalInferenceConfig  `yaml:"local_inference"`
	DisabledAgents       []string              `yaml:"disabled_agents"`
	SensitiveGlobs       []string              `yaml:"sensitive_globs"`
	SensitivePaths       []string              `yaml:"sensitive_paths"`
	NotSecretPaths       []string              `yaml:"not_secret_paths"`
	KeychainMarkers      []string              `yaml:"keychain_markers"`
	Agents               []AgentDef            `yaml:"agents"`
	VendorAllowlist      map[string][]string   `yaml:"vendor_allowlist"`
	CredentialOwners     []CredentialOwner     `yaml:"credential_owners"`
	NetSampleIntervalMS  int64                 `yaml:"net_sample_interval_ms"`
	SocketPath           string                `yaml:"socket_path"`
	DBPath               string                `yaml:"db_path"`
	JSONLPath            string                `yaml:"jsonl_path"`
	OpenclawHome         string                `yaml:"openclaw_home"`
	HermesHome           string                `yaml:"hermes_home"`
	ProxyEnabled         bool                  `yaml:"proxy_enabled"`
	FileTelemetryEnabled *bool                 `yaml:"file_telemetry_enabled"`
	ProxyPort            int                   `yaml:"proxy_port"`
	ProxyCACertPath      string                `yaml:"proxy_ca_cert_path"`
	ProxyCAKeyPath       string                `yaml:"proxy_ca_key_path"`
	ProxyInspectHosts    []string              `yaml:"proxy_inspect_hosts"`
	BrokeredSecrets      []BrokeredSecret      `yaml:"brokered_secrets"`
	Firewall             FirewallConfig        `yaml:"firewall"`
	DirectoryGuard       DirectoryGuardConfig  `yaml:"directory_guard"`
	ResourceControl      ResourceControlConfig `yaml:"resource_control"`
	Fleet                FleetConfig           `yaml:"fleet"`
	Advisor              AdvisorYAML           `yaml:"advisor"`
	Retention            RetentionYAML         `yaml:"retention"`
	OTLP                 OTLPConfig            `yaml:"otlp"`
	Worktrees            WorktreesConfig       `yaml:"worktrees"`
	SystemAgent          SystemAgentConfig     `yaml:"system_agent"`
	// Pricing entries are decoded one by one (parsePricing) so a single
	// malformed entry is dropped instead of failing the whole overlay.
	Pricing map[string]yaml.Node `yaml:"pricing"`
}

type Config struct {
	LocalInference       LocalInferenceConfig
	SensitiveGlobs       []string
	SensitivePaths       []string
	NotSecretPaths       []string
	KeychainMarkers      []string
	Agents               []AgentDef
	VendorAllowlist      map[string][]string
	CredentialOwners     []CredentialOwner
	DisabledAgents       []string
	NetSampleInterval    time.Duration
	SocketPath           string
	DBPath               string
	JSONLPath            string
	OpenclawHome         string // openclaw state dir holding lcm.db; "" = resolved at runtime
	HermesHome           string // Hermes state root; empty uses environment or discovery
	ProxyEnabled         bool
	FileTelemetryEnabled *bool
	ProxyPort            int
	ProxyCACertPath      string
	ProxyCAKeyPath       string
	// ProxyInspectHosts are the hosts an inspect-mode client's CONNECTs are
	// decrypted and scanned for; every other routed connection is tunneled.
	ProxyInspectHosts []string
	BrokeredSecrets   []BrokeredSecret
	Firewall          FirewallConfig
	DirectoryGuard    DirectoryGuardConfig
	ResourceControl   ResourceControlConfig
	Retention         RetentionConfig
	Fleet             FleetConfig
	Advisor           AdvisorConfig
	OTLP              OTLPConfig
	Worktrees         WorktreesConfig
	SystemAgent       SystemAgentConfig
	// Pricing is the operator price table, model id or prefix → USD per 1M
	// tokens [input, output]. It wins over the built-in table.
	Pricing map[string][2]float64
	// PricingSkipped names each dropped `pricing` entry and why. The loader
	// stays silent (the watcher reloads every 2s); callers log these once
	// when they apply the table.
	PricingSkipped []string
}

// normalizeAgentKinds fills the zero value with the default kind so tagger
// and tracker never special-case "".
func normalizeAgentKinds(defs []AgentDef) []AgentDef {
	for i := range defs {
		defs[i].Kind = NormalizeAgentKind(defs[i].Kind)
	}
	return defs
}

// CanonicalAgentName maps legacy harness names to their current canonical
// IDs (case-insensitively). Unknown names are returned unchanged.
func CanonicalAgentName(name string) string {
	switch strings.ToLower(name) {
	case "cursor", "grok-build":
		return "grok-build"
	case "cursor-ide", "grok-build-ide":
		return "grok-build-ide"
	default:
		return name
	}
}

// LegacyAgentName returns the previous name for a renamed agent, or "" if
// none. Lookup paths check it so persisted rules, mutes, and allowlists
// written before the rename keep matching.
func LegacyAgentName(name string) string {
	switch strings.ToLower(name) {
	case "grok-build":
		return "cursor"
	case "grok-build-ide":
		return "cursor-ide"
	default:
		return ""
	}
}

// filterDisabledAgents drops agents the operator disabled via
// disabled_agents (case-insensitive canonical name match) — the Providers
// settings writes this list. A name in disabled_agents that matches nothing
// is ignored (stale entries must not error).
func filterDisabledAgents(all []AgentDef, disabled []string) []AgentDef {
	if len(disabled) == 0 {
		return all
	}
	off := map[string]bool{}
	for _, d := range disabled {
		off[strings.ToLower(CanonicalAgentName(d))] = true
	}
	out := all[:0]
	for _, a := range all {
		if !off[strings.ToLower(CanonicalAgentName(a.Name))] {
			out = append(out, a)
		}
	}
	return out
}

// ErrOverlayMalformed is returned by LoadStrict when the user overlay exists
// but cannot be parsed. Load (lenient) masks it with compiled-in defaults —
// correct for startup, DANGEROUS for hot-reload: a half-written config would
// silently reconfigure the advisor to defaults. Callers that re-read a file
// that was just written must use LoadStrict and keep the previous state.
var ErrOverlayMalformed = fmt.Errorf("overlay is malformed YAML")

func LoadStrict(explicitPath string) (Config, error) {
	cfg, overlayErr, validateErr := loadWithOverlayError(explicitPath)
	if validateErr != nil {
		return Config{}, validateErr
	}
	if overlayErr != nil {
		return cfg, overlayErr
	}
	return cfg, nil
}

// Load is the lenient variant used at boot: the settings a malformed or
// unreadable overlay fails to set keep their compiled-in defaults (logged
// ONCE here — the loader itself is silent so the hot-reload watcher, which
// calls LoadStrict every 2s, can't spam the log thousands of lines per hour),
// but VALIDATION errors still surface — booting with a sample interval that
// panics the collector is worse than refusing to start.
func Load(explicitPath string) (Config, error) {
	cfg, _, err := LoadWithOverlay(explicitPath)
	return cfg, err
}

// LoadWithOverlay is Load that also returns the overlay problem, so the
// daemon can report it instead of only logging it.
func LoadWithOverlay(explicitPath string) (cfg Config, overlayErr, err error) {
	cfg, overlayErr, validateErr := loadWithOverlayError(explicitPath)
	if validateErr != nil {
		return Config{}, nil, validateErr
	}
	if overlayErr != nil {
		log.Printf("config: WARNING: overlay problem (%s); settings it could not set use compiled-in defaults", SafeError(overlayErr))
	}
	return cfg, overlayErr, nil
}

// DefaultConfigPath is the operator overlay used when no -config path is
// given: ~/.config/secure-agent/config.yaml, or "" without a home directory.
// The loader reads it when it exists; the daemon watches and writes it.
func DefaultConfigPath() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "secure-agent", "config.yaml")
}

// loadWithOverlayError returns the config AND whether the overlay was
// malformed (the settings it failed to set keep their defaults: all of them
// for a YAML syntax error, the mistyped fields for a type error). The
// hot-reload watcher uses this to
// distinguish "operator changed something" from "config was half-written".
func loadWithOverlayError(explicitPath string) (Config, error, error) {
	var raw rawConfig
	var overlayMalformed error
	if err := yaml.Unmarshal(defaultBytes, &raw); err != nil {
		return Config{}, err, err
	}
	mergeGuardRulePaths(&raw)

	targetPath := explicitPath
	if targetPath == "" || targetPath == "/nonexistent" {
		if defaultOverlay := DefaultConfigPath(); defaultOverlay != "" {
			if _, err := os.Stat(defaultOverlay); err == nil {
				targetPath = defaultOverlay
			}
		}
	}

	if targetPath != "" && targetPath != "/nonexistent" {
		data, err := os.ReadFile(expandPath(targetPath))
		switch {
		case err != nil && !os.IsNotExist(err):
			// An overlay that exists but can't be read must not silently fall
			// back to defaults — the user's `mode: block` reverting to monitor
			// with no signal is exactly the failure this tool exists to prevent.
			// Reported via overlayErr; LOGGING is the caller's choice (Load
			// logs once at boot, the watcher's guard logs once per err state).
			overlayMalformed = err
		case err == nil:
			if err := yaml.Unmarshal(data, &raw); err != nil {
				overlayMalformed = fmt.Errorf("%w: %v", ErrOverlayMalformed, err)
			}
		}
	}

	cfg := Config{
		LocalInference:       raw.LocalInference,
		SensitiveGlobs:       expandPaths(raw.SensitiveGlobs),
		SensitivePaths:       expandPaths(raw.SensitivePaths),
		NotSecretPaths:       expandPaths(raw.NotSecretPaths),
		KeychainMarkers:      raw.KeychainMarkers,
		Agents:               normalizeAgentKinds(filterDisabledAgents(raw.Agents, raw.DisabledAgents)),
		DisabledAgents:       raw.DisabledAgents,
		VendorAllowlist:      raw.VendorAllowlist,
		CredentialOwners:     expandOwners(raw.CredentialOwners),
		NetSampleInterval:    time.Duration(raw.NetSampleIntervalMS) * time.Millisecond,
		SocketPath:           expandPath(raw.SocketPath),
		DBPath:               expandPath(raw.DBPath),
		JSONLPath:            expandPath(raw.JSONLPath),
		OpenclawHome:         expandPath(raw.OpenclawHome),
		HermesHome:           expandPath(raw.HermesHome),
		ProxyEnabled:         raw.ProxyEnabled,
		FileTelemetryEnabled: raw.FileTelemetryEnabled,
		ProxyPort:            raw.ProxyPort,
		ProxyCACertPath:      expandPath(raw.ProxyCACertPath),
		ProxyCAKeyPath:       expandPath(raw.ProxyCAKeyPath),
		ProxyInspectHosts:    raw.ProxyInspectHosts,
		BrokeredSecrets:      expandBrokeredSecrets(raw.BrokeredSecrets),
		Firewall:             raw.Firewall,
		DirectoryGuard:       raw.DirectoryGuard,
		ResourceControl:      raw.ResourceControl,
		Fleet:                raw.Fleet,
		Retention: RetentionConfig{
			ConnEvent: time.Duration(raw.Retention.ConnEventHours) * time.Hour,
			Event:     time.Duration(raw.Retention.EventDays) * 24 * time.Hour,
		},
		OTLP: raw.OTLP,
		Worktrees: WorktreesConfig{
			Roots:     expandPaths(raw.Worktrees.Roots),
			StaleDays: raw.Worktrees.StaleDays,
		},
		SystemAgent: raw.SystemAgent,
		Advisor: AdvisorConfig{
			Protocol:             raw.Advisor.Protocol,
			Enabled:              raw.Advisor.Enabled,
			Endpoint:             raw.Advisor.Endpoint,
			APIKeyFile:           raw.Advisor.APIKeyFile,
			Model:                raw.Advisor.Model,
			Timeout:              time.Duration(raw.Advisor.TimeoutMS) * time.Millisecond,
			Managed:              raw.Advisor.Managed,
			ManagedModel:         raw.Advisor.ManagedModel,
			ClassifierEndpoint:   raw.Advisor.ClassifierEndpoint,
			ClassifierAPIKeyFile: raw.Advisor.ClassifierAPIKeyFile,
			ClassifierModel:      raw.Advisor.ClassifierModel,
			Debug:                raw.Advisor.Debug,
		},
	}
	cfg.Pricing, cfg.PricingSkipped = parsePricing(raw.Pricing)
	for i := range cfg.ResourceControl.WorkspaceOverrides {
		cfg.ResourceControl.WorkspaceOverrides[i].CwdPrefix = expandPath(cfg.ResourceControl.WorkspaceOverrides[i].CwdPrefix)
	}
	if cfg.Advisor.Enabled && !cfg.Advisor.Managed && cfg.Advisor.Endpoint == "" {
		cfg.Advisor.Endpoint = "http://127.0.0.1:8080"
	}
	if cfg.SystemAgent.Endpoint == "" {
		cfg.SystemAgent.Endpoint = "http://127.0.0.1:11434"
	}
	if cfg.SystemAgent.TimeoutMinutes == 0 {
		cfg.SystemAgent.TimeoutMinutes = 30
	}
	if cfg.SystemAgent.AutoReviewMinSeverity == 0 {
		cfg.SystemAgent.AutoReviewMinSeverity = 2
	}
	cfg.Firewall.Registry.SaltRef = expandPath(cfg.Firewall.Registry.SaltRef)
	cfg.Firewall.Registry.IngestSources = expandPaths(cfg.Firewall.Registry.IngestSources)

	if err := cfg.Validate(); err != nil {
		return Config{}, overlayMalformed, err
	}
	return cfg, overlayMalformed, nil
}

// parsePricing turns the `pricing` overlay into the price table. An entry
// that is not an {input, output} map, lacks either price, or has a price
// that is not a finite number > 0 is dropped and named in skipped; the rest
// are kept, so one typo neither rejects the overlay nor unprices every model.
func parsePricing(raw map[string]yaml.Node) (map[string][2]float64, []string) {
	if len(raw) == 0 {
		return nil, nil
	}
	ids := make([]string, 0, len(raw))
	for id := range raw {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	prices := make(map[string][2]float64, len(raw))
	var skipped []string
	for _, id := range ids {
		node := raw[id]
		var p priceYAML
		switch {
		case strings.TrimSpace(id) == "":
			skipped = append(skipped, fmt.Sprintf("%q: empty model id", id))
		case node.Decode(&p) != nil:
			skipped = append(skipped, fmt.Sprintf("%s: not an {input, output} map of numbers", id))
		case p.Input == nil || p.Output == nil:
			skipped = append(skipped, fmt.Sprintf("%s: input and output are both required", id))
		case !validPrice(*p.Input) || !validPrice(*p.Output):
			skipped = append(skipped, fmt.Sprintf("%s: prices must be finite numbers > 0", id))
		default:
			prices[id] = [2]float64{*p.Input, *p.Output}
		}
	}
	return prices, skipped
}

func validPrice(v float64) bool { return v > 0 && !math.IsInf(v, 0) }

// Validate rejects values that would crash or silently break subsystems at
// runtime. A non-positive sample interval reaches time.NewTicker, which panics
// — the supervisor then recovers a permanently crash-looping collector.
func (c Config) Validate() error {
	if len(c.LocalInference.Endpoints) > 32 || len(c.LocalInference.Gateways) > 4 {
		return fmt.Errorf("local_inference supports at most 32 configured endpoints and four gateways")
	}
	for _, target := range c.LocalInference.Endpoints {
		if !inference.ValidEndpoint(target) {
			return fmt.Errorf("local_inference.endpoints must be loopback HTTP base URLs")
		}
	}
	ports := map[string]bool{}
	for _, gateway := range c.LocalInference.Gateways {
		if err := gateway.Validate(); err != nil {
			return err
		}
		_, port, _ := net.SplitHostPort(gateway.Listen)
		if ports[port] {
			return fmt.Errorf("inference gateways must use distinct ports")
		}
		ports[port] = true
		if c.ProxyEnabled && port == strconv.Itoa(c.ProxyPort) {
			return fmt.Errorf("inference gateway cannot use the routing proxy port")
		}
	}
	for _, gateway := range c.LocalInference.Gateways {
		u, _ := url.Parse(gateway.Upstream)
		n, _ := strconv.Atoi(u.Port())
		if ports[strconv.Itoa(n)] {
			return fmt.Errorf("inference gateways cannot target another configured gateway")
		}
	}
	for name, path := range map[string]string{"advisor.api_key_file": c.Advisor.APIKeyFile, "advisor.classifier_api_key_file": c.Advisor.ClassifierAPIKeyFile} {
		if path != "" && (!filepath.IsAbs(path) || len(path) > 4096) {
			return fmt.Errorf("%s must be an absolute key-file path", name)
		}
	}
	if c.Advisor.Managed && c.Advisor.APIKeyFile != "" {
		return fmt.Errorf("advisor.api_key_file must not be set for the private managed transport")
	}
	if c.Advisor.ClassifierAPIKeyFile != "" && c.Advisor.ClassifierEndpoint == "" {
		return fmt.Errorf("advisor.classifier_api_key_file requires advisor.classifier_endpoint")
	}
	if c.Advisor.Protocol != "" && c.Advisor.Protocol != "ollama" && c.Advisor.Protocol != "openai" {
		return fmt.Errorf("advisor.protocol must be ollama or openai")
	}
	if err := c.DirectoryGuard.ShellReview.Validate(); err != nil {
		return err
	}
	if c.Advisor.ClassifierEndpoint != "" && !loopback.ValidEndpoint(c.Advisor.ClassifierEndpoint) {
		return fmt.Errorf("advisor.classifier_endpoint must be loopback")
	}
	if c.NetSampleInterval <= 0 {
		return fmt.Errorf("net_sample_interval_ms must be positive, got %d", c.NetSampleInterval.Milliseconds())
	}
	// Port 0 is valid: the kernel assigns a free port (the e2e harness and
	// tests use it), and ProxyServer.Serve reads back the bound port.
	if c.ProxyEnabled && (c.ProxyPort < 0 || c.ProxyPort > 65535) {
		return fmt.Errorf("proxy_port must be 0-65535, got %d", c.ProxyPort)
	}
	if c.DirectoryGuard.PromptDeadlineMS < 0 {
		return fmt.Errorf("directory_guard.prompt_deadline_ms must be >= 0, got %d", c.DirectoryGuard.PromptDeadlineMS)
	}
	if err := ValidateResourceControl(c.ResourceControl); err != nil {
		return err
	}
	if c.Fleet.HeartbeatIntervalSec < 0 {
		return fmt.Errorf("fleet.heartbeat_interval_sec must be >= 0, got %d", c.Fleet.HeartbeatIntervalSec)
	}
	if c.Worktrees.StaleDays < 0 || c.Worktrees.StaleDays > 365 {
		return fmt.Errorf("worktrees.stale_days must be 0-365, got %d", c.Worktrees.StaleDays)
	}
	for _, root := range c.Worktrees.Roots {
		if !filepath.IsAbs(root) {
			return fmt.Errorf("worktrees.roots entries must be absolute (~ is expanded), got %q", root)
		}
	}
	// The advisor's privacy guarantee is enforced, not promised: it may only
	// talk to a loopback endpoint. Anything else is a config error, not a
	// fallback. Managed mode derives its endpoint (spawned server); a manual
	// one alongside it is a contradiction worth rejecting loudly.
	if c.Advisor.Enabled && c.Advisor.Managed {
		if c.Advisor.ManagedModel == "" {
			return fmt.Errorf("advisor.managed_model is required when advisor.managed is true")
		}
		if c.Advisor.Endpoint != "" {
			return fmt.Errorf("advisor.endpoint must not be set when advisor.managed is true (it is derived from the spawned server)")
		}
	} else if c.Advisor.Enabled {
		if err := validateLoopback("advisor.endpoint", c.Advisor.Endpoint); err != nil {
			return err
		}
	}
	// The system agent runs harnesses against this endpoint: loopback keeps
	// every prompt, file and answer on this machine.
	if c.SystemAgent.Enabled {
		if err := validateLoopback("system_agent.endpoint", c.SystemAgent.Endpoint); err != nil {
			return err
		}
	}
	if c.SystemAgent.TimeoutMinutes < 0 || c.SystemAgent.TimeoutMinutes > 240 {
		return fmt.Errorf("system_agent.timeout_minutes must be 0-240, got %d", c.SystemAgent.TimeoutMinutes)
	}
	if c.SystemAgent.AutoReviewMinSeverity < 0 || c.SystemAgent.AutoReviewMinSeverity > 3 {
		return fmt.Errorf("system_agent.auto_review_min_severity must be 1-3 (0 uses 2), got %d", c.SystemAgent.AutoReviewMinSeverity)
	}
	for _, rule := range c.SystemAgent.AutoReviewExcludedRules {
		if strings.TrimSpace(rule) == "" {
			return fmt.Errorf("system_agent.auto_review_excluded_rules must contain nonempty rule IDs")
		}
	}
	for i, ov := range c.DirectoryGuard.CwdOverrides {
		switch strings.TrimSpace(ov.CapabilityProfile) {
		case "", CapabilityProfileReadOnly, CapabilityProfileLocalDev, CapabilityProfileRelease:
		default:
			return fmt.Errorf("directory_guard.cwd_overrides[%d].capability_profile must be read-only, local-dev, or release, got %q", i, ov.CapabilityProfile)
		}
		for _, host := range ov.AllowedEgressHosts {
			h := strings.ToLower(strings.TrimSpace(host))
			if h == "" || strings.ContainsAny(h, " \t\r\n/") || strings.Contains(h, "://") {
				return fmt.Errorf("directory_guard.cwd_overrides[%d].allowed_egress_hosts contains invalid host %q", i, host)
			}
		}
	}
	return nil
}

// validateLoopback rejects an endpoint that is not a URL on 127.0.0.1, ::1
// or localhost.
func validateLoopback(field, endpoint string) error {
	if !loopback.ValidEndpoint(endpoint) {
		return fmt.Errorf("%s must be an HTTP(S) loopback URL (127.0.0.1/::1/localhost), got %q", field, endpoint)
	}
	return nil
}

// ValidateResourceControl validates both the machine default and every scoped
// policy. Workspace prefixes are path-boundary matched, so duplicates and
// non-canonical paths are rejected instead of producing ambiguous precedence.
func ValidateResourceControl(c ResourceControlConfig) error {
	if err := validateResourcePolicy("resource_control", c.Mode, c.MaxRSSMB, c.MaxCPUPercent, c.SustainSeconds, c.CooldownSeconds); err != nil {
		return err
	}
	if err := validateResourceInterventions("resource_control", c.Interventions); err != nil {
		return err
	}
	seen := make(map[string]bool, len(c.WorkspaceOverrides))
	for i, override := range c.WorkspaceOverrides {
		field := fmt.Sprintf("resource_control.workspace_overrides[%d]", i)
		if override.CwdPrefix == "" || !filepath.IsAbs(override.CwdPrefix) {
			return fmt.Errorf("%s.cwd_prefix must be an absolute path", field)
		}
		clean := filepath.Clean(override.CwdPrefix)
		if clean != override.CwdPrefix {
			return fmt.Errorf("%s.cwd_prefix must be normalized, got %q", field, override.CwdPrefix)
		}
		if seen[clean] {
			return fmt.Errorf("%s.cwd_prefix duplicates %q", field, clean)
		}
		seen[clean] = true
		if err := validateResourcePolicy(field, override.Mode, override.MaxRSSMB, override.MaxCPUPercent, override.SustainSeconds, override.CooldownSeconds); err != nil {
			return err
		}
		if err := validateResourceInterventions(field, override.Interventions); err != nil {
			return err
		}
	}
	return nil
}

func validateResourcePolicy(field, mode string, maxRSSMB uint64, maxCPU float64, sustain, cooldown int) error {
	switch mode {
	case "observe", "prompt", "terminate":
	default:
		return fmt.Errorf("%s.mode must be observe, prompt, or terminate, got %q", field, mode)
	}
	if maxCPU < 0 || math.IsNaN(maxCPU) || math.IsInf(maxCPU, 0) {
		return fmt.Errorf("%s.max_cpu_percent must be >= 0", field)
	}
	if maxRSSMB > ^uint64(0)/(1024*1024) {
		return fmt.Errorf("%s.max_rss_mb is too large", field)
	}
	if sustain < 0 || cooldown < 0 {
		return fmt.Errorf("%s sustain_seconds and cooldown_seconds must be >= 0", field)
	}
	const maxDurationSeconds = int64((1<<63 - 1) / int64(time.Second))
	if int64(sustain) > maxDurationSeconds || int64(cooldown) > maxDurationSeconds {
		return fmt.Errorf("%s sustain_seconds and cooldown_seconds are too large", field)
	}
	return nil
}

func validateResourceInterventions(field string, steps []ResourceInterventionConfig) error {
	seen := make(map[string]bool, len(steps))
	previousAfter := -1
	previousRank := -1
	rank := map[string]int{"notify": 0, "lower_priority": 1, "pause": 2, "terminate": 3}
	for i, step := range steps {
		stepField := fmt.Sprintf("%s.interventions[%d]", field, i)
		switch step.Action {
		case "notify", "lower_priority", "pause", "terminate":
		default:
			return fmt.Errorf("%s.action must be notify, lower_priority, pause, or terminate", stepField)
		}
		if seen[step.Action] {
			return fmt.Errorf("%s.action duplicates %q", stepField, step.Action)
		}
		seen[step.Action] = true
		if rank[step.Action] <= previousRank {
			return fmt.Errorf("%s.action must follow notify, lower_priority, pause, terminate order", stepField)
		}
		previousRank = rank[step.Action]
		if step.AfterSeconds < 0 || step.AfterSeconds < previousAfter {
			return fmt.Errorf("%s.after_seconds must be non-negative and ordered", stepField)
		}
		const maxDurationSeconds = int64((1<<63 - 1) / int64(time.Second))
		if int64(step.AfterSeconds) > maxDurationSeconds {
			return fmt.Errorf("%s.after_seconds is too large", stepField)
		}
		previousAfter = step.AfterSeconds
		if step.Action == "lower_priority" {
			if step.Nice < 1 || step.Nice > 19 {
				return fmt.Errorf("%s.nice must be between 1 and 19", stepField)
			}
		} else if step.Nice != 0 {
			return fmt.Errorf("%s.nice is only valid for lower_priority", stepField)
		}
		if step.Action == "terminate" && i != len(steps)-1 {
			return fmt.Errorf("%s terminate must be the final intervention", stepField)
		}
	}
	return nil
}

// ExpandPath expands a leading ~ and $ENV references in p, matching how config
// sources are normalized at load. Exported for runtime-added ingest sources,
// which are stored raw and expanded at use.
func ExpandPath(p string) string { return expandPath(p) }

func expandPath(p string) string {
	if strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return os.ExpandEnv(p)
}

// CredentialOwner names the orgs a credential file, or every file under a
// directory, is meant for, spelled as hostid.Identify names them. The
// process that read it connecting to one of them is the credential in use,
// not a secret leaving.
//
// Programs are executable basename patterns (filepath.Match) of the programs
// that own the credential: their own reads of it are never secret reads.
type CredentialOwner struct {
	Path     string   `yaml:"path"`
	Orgs     []string `yaml:"orgs"`
	Programs []string `yaml:"programs"`
}

func expandOwners(owners []CredentialOwner) []CredentialOwner {
	out := make([]CredentialOwner, 0, len(owners))
	for _, o := range owners {
		if o.Path == "" || len(o.Orgs) == 0 {
			continue
		}
		out = append(out, CredentialOwner{Path: filepath.Clean(expandPath(o.Path)), Orgs: o.Orgs, Programs: o.Programs})
	}
	return out
}

func expandPaths(paths []string) []string {
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = expandPath(p)
	}
	return out
}

// BrokeredSecret binds an agent-supplied placeholder to a credential in
// SecretFile. The proxy substitutes it only in HTTPS headers for the exact
// destination hosts in AllowedHosts.
type BrokeredSecret struct {
	Name         string   `yaml:"name"`
	Placeholder  string   `yaml:"placeholder"`
	SecretFile   string   `yaml:"secret_file"`
	AllowedHosts []string `yaml:"allowed_hosts"`
}

func expandBrokeredSecrets(in []BrokeredSecret) []BrokeredSecret {
	if len(in) == 0 {
		return nil
	}
	out := make([]BrokeredSecret, len(in))
	for i, b := range in {
		hosts := make([]string, len(b.AllowedHosts))
		copy(hosts, b.AllowedHosts)
		out[i] = BrokeredSecret{
			Name:         b.Name,
			Placeholder:  b.Placeholder,
			SecretFile:   expandPath(b.SecretFile),
			AllowedHosts: hosts,
		}
	}
	return out
}
