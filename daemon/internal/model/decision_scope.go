package model

import (
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DecisionScope records permission coordinates, independently of risk and
// review state. ReaderExe is an observed path, not executable verification.
type DecisionScope struct {
	ID            string    `json:"id"`
	Kind          string    `json:"kind"`
	Agent         string    `json:"agent"`
	SessionID     string    `json:"session_id,omitempty"`
	Workspace     string    `json:"workspace,omitempty"`
	ReaderExe     string    `json:"reader_exe,omitempty"`
	RuleID        string    `json:"rule_id"`
	ResourcePath  string    `json:"resource_path"`
	Category      string    `json:"category,omitempty"` // replaces ResourcePath: every untrusted-egress send of one kind
	Operation     string    `json:"operation"`
	Destination   string    `json:"destination,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at,omitzero"`
	RevokedAt     time.Time `json:"revoked_at,omitzero"`
	IdentityBasis string    `json:"identity_basis"`
}

type ScopeChoice struct {
	Kind   string `json:"kind"`
	Expiry string `json:"expiry,omitempty"` // exact: 24h or 7d, chosen explicitly
	// Category: the permission covers the request's send categories instead
	// of its exact sinks. Guard prompts offer it; review decisions do not.
	Category bool `json:"category,omitempty"`
	// Terms is the Allow-button sentence. Empty for once, always, an unknown
	// duration, and a kind permission that names no kinds.
	Terms string `json:"terms,omitempty"`
	// Effect is the confirmation effect with no trailing period. An always
	// choice omits the verdict; the console prefixes it.
	Effect string `json:"effect,omitempty"`
	// Tail is the confirmation's signature, limit, and revocation line.
	Tail string `json:"tail,omitempty"`
}

// Validate checks a review decision's choice. A guard answer is checked
// against the choices its prompt offered instead.
func (c ScopeChoice) Validate() error {
	if c.Category {
		return fmt.Errorf("choose once, session, or exact with expiry 24h or 7d")
	}
	if (c.Kind == "once" || c.Kind == "session") && c.Expiry == "" {
		return nil
	}
	if c.Kind == "exact" && (c.Expiry == "24h" || c.Expiry == "7d") {
		return nil
	}
	return fmt.Errorf("choose once, session, or exact with expiry 24h or 7d")
}

func (c ScopeChoice) Apply(s *DecisionScope, now time.Time) {
	s.Kind = c.Kind
	s.CreatedAt = now
	if c.Expiry == "24h" {
		s.ExpiresAt = now.Add(24 * time.Hour)
	}
	if c.Expiry == "7d" {
		s.ExpiresAt = now.Add(7 * 24 * time.Hour)
	}
}

func ExactPath(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && len(p) <= 4096 && !strings.ContainsRune(p, 0)
}

// EgressRule names the guard rule whose resource is a send sink ("git push
// origin", "WebFetch example.com") rather than a file.
const EgressRule = "untrusted-egress"

// ExactResource is ExactPath for file rules; for EgressRule it is the sink
// the hook named, matched verbatim: non-empty, bounded, printable.
func ExactResource(ruleID, resource string) bool {
	if ruleID != EgressRule {
		return ExactPath(resource)
	}
	return resource != "" && len(resource) <= 500 && strings.TrimSpace(resource) == resource &&
		!strings.ContainsFunc(resource, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

var egressCategoryRE = regexp.MustCompile(`^(git-push|gh-write|network-send|mcp:[A-Za-z0-9_.-]{1,64})$`)

// EgressCategory reports whether c names a kind of untrusted-egress send:
// git-push, gh-write, network-send, or mcp:<server> (one MCP server's sends).
func EgressCategory(c string) bool {
	return egressCategoryRE.MatchString(c)
}

// ValidResource reports whether the permission names exactly one resource:
// an untrusted-egress category, or the exact resource for its rule.
func (s DecisionScope) ValidResource() bool {
	if s.Category != "" {
		return s.RuleID == EgressRule && s.ResourcePath == "" && EgressCategory(s.Category)
	}
	return ExactResource(s.RuleID, s.ResourcePath)
}

// Endpoint retains the port; organization, suffix and host-only matches are
// deliberately insufficient for new permissions. Other policy stores stay separate.
func Endpoint(label string) string {
	i := strings.LastIndex(label, ":")
	if i < 1 {
		return ""
	}
	port, err := strconv.Atoi(label[i+1:])
	if err != nil || port < 1 || port > 65535 {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(strings.Trim(label[:i], "[]"), "."))
	if host == "" || strings.ContainsAny(host, " /\t\n\x00") {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (s DecisionScope) Validate() error {
	if s.Kind == "once" {
		return nil
	}
	if s.Kind != "session" && s.Kind != "exact" && s.Kind != "standing" {
		return fmt.Errorf("invalid scope kind")
	}
	if s.Agent == "" || s.SessionID == "" || !ExactPath(s.Workspace) || !ExactPath(s.ReaderExe) || !s.ValidResource() || s.RuleID == "" || s.CreatedAt.IsZero() ||
		(s.IdentityBasis != "peer-process-tree" && s.IdentityBasis != "observed-session") {
		return fmt.Errorf("incomplete permission identity; choose once")
	}
	if s.Operation == "read-connect" {
		if s.Destination == "" || Endpoint(s.Destination) != s.Destination {
			return fmt.Errorf("exact endpoint required")
		}
	} else if !strings.HasPrefix(s.Operation, "guard:") || len(s.Operation) <= len("guard:") || s.Destination != "" {
		return fmt.Errorf("invalid permission operation")
	}
	if s.Kind == "exact" && (!s.ExpiresAt.After(s.CreatedAt) || s.ExpiresAt.Sub(s.CreatedAt) > 7*24*time.Hour) {
		return fmt.Errorf("exact permission requires bounded expiry")
	}
	if s.Kind == "standing" && (!s.ExpiresAt.IsZero() || s.RuleID != EgressRule) {
		return fmt.Errorf("standing permission is an untrusted-egress permission without expiry")
	}
	return nil
}

func (s DecisionScope) Matches(q DecisionScope, now time.Time) bool {
	if s.Validate() != nil || s.Kind == "once" || !s.RevokedAt.IsZero() || (!s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt)) || now.Before(s.CreatedAt) {
		return false
	}
	return (s.Kind != "session" || s.SessionID == q.SessionID) && s.Agent == q.Agent && s.Workspace == q.Workspace && s.ReaderExe == q.ReaderExe && s.RuleID == q.RuleID && s.ResourcePath == q.ResourcePath && s.Category == q.Category && s.Operation == q.Operation && s.Destination == q.Destination
}

// ScopeApplicability is the label and revoke offer for a saved permission.
// It is computed when the record is read and is not stored on DecisionScope.
type ScopeApplicability struct {
	Label  string `json:"label"`
	Revoke bool   `json:"revoke"`
}

// Applicability is the display and revoke-offer rule. Timestamps are compared
// the way the console parsed them: a revocation time that has not arrived is
// not Revoked. Matches remains the live-request check.
func (s DecisionScope) Applicability(now time.Time) ScopeApplicability {
	nowMS := now.UnixMilli()
	if !s.RevokedAt.IsZero() {
		revokedMS, ok := scopeMillis(s.RevokedAt)
		if ok && revokedMS <= nowMS {
			return ScopeApplicability{Label: "Revoked"}
		}
		return ScopeApplicability{Label: "Revocation time unavailable or in the future; applicability unknown"}
	}
	createdMS, createdOK := scopeMillis(s.CreatedAt)
	if !createdOK || createdMS > nowMS {
		return ScopeApplicability{Label: "Creation time unavailable or in the future; applicability unknown"}
	}
	if s.Operation != "read-connect" && !strings.HasPrefix(s.Operation, "guard:") {
		return ScopeApplicability{Label: "Operation unavailable; applicability unknown"}
	}
	if s.Kind == "exact" {
		expiresMS, expiresOK := scopeMillis(s.ExpiresAt)
		if s.ExpiresAt.IsZero() || !expiresOK || expiresMS <= createdMS {
			return ScopeApplicability{Label: "Expiry unavailable; applicability unknown"}
		}
		if expiresMS <= nowMS {
			return ScopeApplicability{Label: "Expired"}
		}
		return ScopeApplicability{Label: "Timed permission", Revoke: true}
	}
	if s.Kind == "session" {
		return ScopeApplicability{Label: "Session permission", Revoke: true}
	}
	if s.Kind == "standing" && s.ExpiresAt.IsZero() {
		return ScopeApplicability{Label: "Standing permission", Revoke: true}
	}
	return ScopeApplicability{Label: "Permission kind unavailable; applicability unknown"}
}

func scopeMillis(t time.Time) (int64, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, t.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, false
	}
	return parsed.UnixMilli(), true
}

// MismatchReason explains a previous permission without implying executable
// authenticity or weakening the coordinates checked by Matches.
func (s DecisionScope) MismatchReason(q DecisionScope, now time.Time) string {
	if s.Validate() != nil || !ExactPath(q.Workspace) || !ExactPath(q.ReaderExe) || q.SessionID == "" {
		return "Live session or executable identity is incomplete; choose once."
	}
	if !s.RevokedAt.IsZero() {
		return "The previous permission was revoked."
	}
	if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
		return "The previous permission expired."
	}
	if s.Kind == "session" && s.SessionID != q.SessionID {
		return "This is a different session from the previous permission."
	}
	if s.Workspace != q.Workspace {
		return "The workspace differs from the previous permission."
	}
	if s.ReaderExe != q.ReaderExe {
		return "The executable path differs from the previous permission."
	}
	if s.Operation != q.Operation {
		return "The operation differs from the previous permission."
	}
	if s.Destination != q.Destination {
		return "The recipient differs from the previous permission."
	}
	return "The saved permission could not be revalidated for this request."
}

// ReadConnectScopes derives coordinates from typed recorded evidence only.
// Incomplete paths, identity or recipients cannot produce reusable permission.
func ReadConnectScopes(f Flag) ([]DecisionScope, error) {
	if f.Rule != "sensitive-read-then-connect" || f.SessionID == "" || !ExactPath(f.Workspace) {
		return nil, fmt.Errorf("incomplete context")
	}
	var reads, connects []EvidenceItem
	for _, e := range f.Evidence {
		if e.Kind == "read" {
			if (e.Sub != "sensitive read" && e.Sub != "agent tool read") || !ExactPath(e.Exe) || !ExactPath(e.Label) {
				return nil, fmt.Errorf("reader or resource unknown")
			}
			reads = append(reads, e)
		}
		if e.Kind == "connect" && e.Sub == "egress" {
			if Endpoint(e.Label) == "" {
				return nil, fmt.Errorf("endpoint unknown")
			}
			connects = append(connects, e)
		}
	}
	if len(reads) == 0 || len(connects) == 0 || len(reads)*len(connects) > 128 {
		return nil, fmt.Errorf("complete bounded read/connect evidence required")
	}
	out := make([]DecisionScope, 0, len(reads)*len(connects))
	for _, r := range reads {
		for _, c := range connects {
			out = append(out, DecisionScope{Agent: f.Agent, SessionID: f.SessionID, Workspace: f.Workspace, ReaderExe: r.Exe, ResourcePath: r.Label, RuleID: f.Rule, Operation: "read-connect", Destination: Endpoint(c.Label), IdentityBasis: "observed-session"})
		}
	}
	return out, nil
}
