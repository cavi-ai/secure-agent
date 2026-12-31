package model

import (
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func flagActor(f Flag) string {
	a := strings.TrimSpace(f.Agent)
	if a == "" {
		return "An agent"
	}
	return strings.ToUpper(a[:1]) + a[1:]
}

func firstEvidenceDetail(f Flag, kinds ...string) string {
	for _, e := range f.Evidence {
		if len(kinds) > 0 && !slices.Contains(kinds, e.Kind) {
			continue
		}
		if s := strings.TrimSpace(e.Label); s != "" {
			if strings.Contains(s, "/") {
				return " (" + filepath.Base(s) + ")"
			}
			return " (" + s + ")"
		}
		if s := strings.TrimSpace(e.Text); s != "" {
			return " (" + s + ")"
		}
	}
	return ""
}

func hasStructuredEvidence(f Flag) bool {
	for _, e := range f.Evidence {
		if e.Kind != "" && e.Kind != "text" {
			return true
		}
	}
	return false
}

// AssessFinding reads producer-owned fields only. Neither legacy display
// text nor an advisor verdict establishes payload contents or control results.
func AssessFinding(f Flag) FindingAssessment {
	ruleLabel := strings.TrimSpace(f.Rule)
	fallbackReason := "Unverified finding (legacy evidence only; inspect recorded details)."
	if ruleLabel != "" {
		fallbackReason = "Unverified " + ruleLabel + " finding (legacy evidence only; inspect recorded details)."
	}
	a := FindingAssessment{
		DetectorSeverity: f.Severity,
		EvidenceBasis:    []string{}, Risk: "unknown", Control: "unknown", ResidualRisk: "unknown",
		ReviewState: "unreviewed", Reason: fallbackReason,
		Limits: []string{"A configured policy does not establish that this operation was blocked or allowed."}, Advice: f.Advisor,
	}
	if f.Acknowledged {
		a.ReviewState = "reviewed"
	}
	if f.Rule == "monitor-stopped" {
		a.Risk = "informational"
		a.ResidualRisk = "none-established"
		a.Control = "observed-only"
		a.EvidenceBasis = []string{EvidenceKindMonitorRun}
		a.Reason = "Previous monitor run ended without a recorded stop."
		a.Limits = []string{"Diagnostic record of daemon lifecycle; does not indicate agent exfiltration."}
		for _, e := range f.Evidence {
			if e.Kind == EvidenceKindMonitorRun && e.Text != "" {
				a.Reason = e.Text
				break
			}
		}
		return a
	}
	if f.Rule == "proxy-secret-leak" {
		for _, e := range f.Evidence {
			if e.Kind != "violation" || e.Sub != "payload inspection" || e.Payload == nil || !e.Payload.IsLeak() {
				continue
			}
			p := e.Payload
			a.EvidenceBasis = []string{p.Layer + "-payload"}
			a.Risk, a.ResidualRisk, a.Control = "critical", "transmission-attempt", "observed-only"
			match := "A typed secret pattern"
			if p.Layer == "fingerprint" {
				match = "A registered secret fingerprint"
			}
			field := map[string]string{"auth-header": "authorization header", "other-header": "header", "query": "query string", "body": "body"}[p.Field]
			a.Reason = match + " matched an inspected outbound request " + field + ". The local proxy observed this attempt without blocking it."
			a.Limits = []string{"This result covers this request at this local proxy. Earlier exposure and external credential revocation are not verified."}
			if p.RequestAction == "block" {
				a.Control = "blocked"
				a.Reason = match + " matched an inspected outbound request " + field + ". The local proxy rejected this request before forwarding."
				if p.FindingAction == "would-block" {
					a.Limits = append(a.Limits, "This match's rule was monitor-only; another match blocked the request.")
				}
			} else {
				a.Limits = append(a.Limits, "Monitor-only observation does not establish whether forwarding succeeded or the recipient accepted the request.")
			}
			if p.Layer == "pattern" {
				a.Limits = append(a.Limits, "A typed pattern match may be a false positive.")
			}
			return a
		}
	}
	if f.Rule == "untrusted-egress" {
		return assessUntrustedEgress(f, a)
	}
	if f.Rule == "secret-in-transcript" {
		return assessTranscript(f, a)
	}
	if ruleAssessed, ok := assessStructuredRule(f, a); ok {
		return ruleAssessed
	}
	var reads, conns []EvidenceItem
	for _, e := range f.Evidence {
		switch {
		case e.Kind == "text":
			a.EvidenceBasis = appendBasis(a.EvidenceBasis, "legacy-text")
		case f.Rule == "sensitive-read-then-connect" && e.Kind == "read" && e.Label != "" && (e.Sub == "sensitive read" || e.Sub == "agent tool read"):
			reads = append(reads, e)
		case f.Rule == "sensitive-read-then-connect" && e.Kind == "connect" && e.Sub == "egress" && e.Label != "":
			conns = append(conns, e)
		}
	}
	if len(reads) == 0 {
		a.Limits = append(a.Limits, "Legacy or unsupported evidence cannot establish a payload match. Inspect the recorded evidence.")
		return a
	}
	a.Risk, a.ResidualRisk, a.RecommendationID = "review", "possible-exposure", "inspect-file"
	a.Reason = "A sensitive file read was observed. Review its purpose and the nearby connections."
	a.Limits = append(a.Limits, "Read and connection timing does not establish that secret bytes were transmitted or identify the receiving service.")
	modelVisible, sameReader, sibling := false, false, false
	for _, r := range reads {
		if r.Sub == "agent tool read" {
			modelVisible = true
			a.EvidenceBasis = appendBasis(a.EvidenceBasis, "model-visible-read")
		} else {
			a.EvidenceBasis = appendBasis(a.EvidenceBasis, "os-read")
		}
		readAt, err := time.Parse(time.RFC3339Nano, r.TS)
		if err != nil || r.PID <= 0 {
			continue
		}
		for _, c := range conns {
			connAt, err := time.Parse(time.RFC3339Nano, c.TS)
			if err != nil || c.PID <= 0 || connAt.Before(readAt) {
				continue
			}
			// Match the detector's directional relation: the reader or its
			// descendant connected after reading. A common ancestor alone
			// cannot establish that the reader made the connection.
			if r.PID == c.PID || slices.Contains(c.Chain, r.PID) {
				sameReader = true
				a.EvidenceBasis = appendBasis(a.EvidenceBasis, "same-tree-connect")
			} else if !slices.Contains(r.Chain, c.PID) {
				for _, pid := range r.Chain {
					if pid > 0 && slices.Contains(c.Chain, pid) {
						sibling = true
						a.EvidenceBasis = appendBasis(a.EvidenceBasis, "sibling-connect")
						break
					}
				}
			}
		}
	}
	switch {
	case modelVisible:
		a.Risk, a.ResidualRisk = "critical", "model-exposure"
		a.Reason = "A sensitive file was read through an agent tool and became model-visible."
	case sameReader:
		a.Risk = "high"
		a.Reason = "The reader or its descendant connected after reading a sensitive file. Possible exposure needs review."
	case sibling:
		a.Reason = "Sibling processes read a sensitive file and connected nearby in time. This is a temporal lead."
	}
	return a
}

type structuredRuleSpec struct {
	basis    string
	risk     string
	residual string
	control  string
	limit    string
	reason   func(actor, detail string) string
}

var structuredRuleSpecs = map[string]structuredRuleSpec{
	"keychain-security-cli": {
		basis: "os-exec", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit:  "Command execution was observed; whether credentials were extracted is not established.",
		reason: func(actor, detail string) string { return actor + " ran the macOS keychain CLI" + detail + "." },
	},
	"keychain-access": {
		basis: "os-read", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit:  "Keychain file access was observed; whether secrets were decrypted or transmitted is not established.",
		reason: func(actor, detail string) string { return actor + " opened a macOS keychain file" + detail + "." },
	},
	"tcc-tamper": {
		basis: "os-write", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit: "The permission database change was observed without blocking it.",
		reason: func(actor, detail string) string {
			return actor + " modified macOS privacy permissions (TCC)" + detail + "."
		},
	},
	"launch-item-change": {
		basis: "os-write", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit: "The launch item change was observed; review persistence before allowing it.",
		reason: func(actor, detail string) string {
			return actor + " modified a macOS background launch item" + detail + "."
		},
	},
	"trust-change": {
		basis: "os-write", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit:  "The trust configuration change was observed without blocking it.",
		reason: func(actor, detail string) string { return actor + " modified macOS trust settings" + detail + "." },
	},
	"xprotect-detection": {
		basis: "malware-alert", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit:  "Review quarantine status and affected workspace files.",
		reason: func(_, detail string) string { return "macOS XProtect detected malware" + detail + "." },
	},
	"monitor-state-write": {
		basis: "os-write", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit:  "The write was observed without blocking it; verify daemon state integrity.",
		reason: func(actor, detail string) string { return actor + " modified Secure Agent state files" + detail + "." },
	},
	"proxy-prompt-injection": {
		basis: "proxy-response", risk: "critical", residual: "possible-exposure", control: "observed-only",
		limit: "Pattern detection on response content does not establish delivery to a model.",
		reason: func(actor, detail string) string {
			return "Prompt injection detected in an inbound response to " + actor + detail + "."
		},
	},
	"mcp-tool-poisoning": {
		basis: "mcp-catalog", risk: "critical", residual: "none-established", control: "blocked",
		limit: "This result covers the blocked MCP catalog or request at the local MCP proxy.",
		reason: func(actor, detail string) string {
			return "Blocked poisoned MCP tool definition or request for " + actor + detail + "."
		},
	},
	"mcp-tool-poisoning-monitored": {
		basis: "mcp-catalog", risk: "review", residual: "possible-exposure", control: "observed-only",
		limit: "Monitor-only mode observed the MCP tool poisoning pattern without blocking it.",
		reason: func(actor, detail string) string {
			return "Observed poisoned MCP tool definition for " + actor + detail + " (monitor-only)."
		},
	},
	"mcp-rug-pull": {
		basis: "mcp-catalog", risk: "critical", residual: "none-established", control: "blocked",
		limit: "This result covers the blocked MCP tool catalog change or unpinned call at the local MCP proxy.",
		reason: func(actor, detail string) string {
			return "Blocked unverified MCP tool catalog change or unpinned call for " + actor + detail + "."
		},
	},
	"proxy-untrusted-egress": {
		basis: "proxy-policy", risk: "critical", residual: "none-established", control: "blocked",
		limit: "This result covers the blocked request at the local proxy.",
		reason: func(actor, detail string) string {
			return "Blocked outbound connection from " + actor + detail + " after untrusted input."
		},
	},
	"proxy-untrusted-egress-monitored": {
		basis: "proxy-policy", risk: "review", residual: "possible-exposure", control: "observed-only",
		limit: "Monitor-only mode observed the connection without blocking it.",
		reason: func(actor, detail string) string {
			return "Observed outbound connection from " + actor + detail + " after untrusted input (monitor-only)."
		},
	},
	"proxy-inspection-incomplete": {
		basis: "proxy-coverage", risk: "review", residual: "unknown", control: "observed-only",
		limit: "Fail-open policy applied; payload contents beyond the inspection limit are unknown.",
		reason: func(actor, detail string) string {
			return "Local proxy could not inspect the full outbound request from " + actor + detail + "."
		},
	},
}

func assessStructuredRule(f Flag, a FindingAssessment) (FindingAssessment, bool) {
	spec, ok := structuredRuleSpecs[f.Rule]
	if !ok || !hasStructuredEvidence(f) {
		return a, false
	}
	actor := flagActor(f)
	detail := firstEvidenceDetail(f)
	a.EvidenceBasis = []string{spec.basis}
	a.Risk = spec.risk
	a.ResidualRisk = spec.residual
	a.Control = spec.control
	a.Reason = spec.reason(actor, detail)
	a.Limits = []string{spec.limit}
	if f.Rule == "proxy-prompt-injection" && slices.ContainsFunc(f.Evidence, func(e EvidenceItem) bool {
		return e.Kind == "violation" && e.Sub == EvidenceSubStrippedResponseHeader
	}) {
		a.Control = "blocked"
		a.ResidualRisk = "none-established"
		a.Reason = "The proxy stripped an inbound response header containing a prompt injection pattern" + detail + "."
		a.Limits = []string{"This control applies only to the removed response header."}
	}
	return a, true
}

func appendBasis(basis []string, value string) []string {
	if !slices.Contains(basis, value) {
		return append(basis, value)
	}
	return basis
}

// StrongestFindingAssessment uses the same evidence order as stored reviews.
// Review state belongs to the whole group; it never weakens observed risk.
func StrongestFindingAssessment(flags []Flag) *FindingAssessment {
	var strongest *FindingAssessment
	open := false
	for _, f := range flags {
		a := AssessFinding(f)
		open = open || !f.Acknowledged
		if strongest == nil || findingAssessmentOutranks(*strongest, a) {
			strongest = &a
		}
	}
	if strongest != nil {
		if open {
			strongest.ReviewState = "unreviewed"
		} else {
			strongest.ReviewState = "reviewed"
		}
		strongest.Limits = append(strongest.Limits, "This assessment describes the strongest member; grouped activity does not establish shared intent.")
	}
	return strongest
}

// FindingAssessmentMerge couples the chosen facts to their evidence source.
// Changed excludes advice and workflow so neither creates an evidence revision.
type FindingAssessmentMerge struct {
	Assessment   FindingAssessment
	Changed      bool
	NextEvidence bool
}

// MergeFindingAssessment retains the strongest observed facts, including late
// arrivals. Advice, timestamps, count and workflow are not semantic evidence.
func MergeFindingAssessment(old, next FindingAssessment) FindingAssessmentMerge {
	basis := append(slices.Clone(old.EvidenceBasis), next.EvidenceBasis...)
	slices.Sort(basis)
	basis = slices.Compact(basis)
	chosen := old
	nextEvidence := findingAssessmentOutranks(old, next)
	if nextEvidence {
		chosen = next
	}
	if next.Control != "unknown" && next.Control != "" {
		chosen.Control = next.Control
	}
	changed := !slices.Equal(basis, old.EvidenceBasis) || chosen.Risk != old.Risk || chosen.ResidualRisk != old.ResidualRisk || chosen.Control != old.Control || next.DetectorSeverity > old.DetectorSeverity
	chosen.EvidenceBasis = basis
	chosen.Advice = nil
	chosen.DetectorSeverity = max(old.DetectorSeverity, next.DetectorSeverity)
	return FindingAssessmentMerge{Assessment: chosen, Changed: changed, NextEvidence: nextEvidence}
}

// GroupFindingSeverity ranks a finding for a grouped card. High and review
// share a rank. Review merge uses findingAssessmentRank, where high outranks
// review. An unknown assessment must not silently lower a detector's priority.
func GroupFindingSeverity(a FindingAssessment, detectorSeverity int) int {
	switch a.Risk {
	case "critical":
		return 3
	case "high", "review":
		return 2
	case "informational":
		return 1
	default:
		return max(a.DetectorSeverity, detectorSeverity)
	}
}

func findingAssessmentRank(a FindingAssessment) int {
	switch a.Risk {
	case "critical":
		return 4
	case "high":
		return 3
	case "review":
		return 2
	case "informational":
		return 1
	default:
		return a.DetectorSeverity
	}
}

func findingAssessmentOutranks(stored, next FindingAssessment) bool {
	nextRank, storedRank := findingAssessmentRank(next), findingAssessmentRank(stored)
	return nextRank > storedRank || (nextRank == storedRank && stored.Risk == "unknown" && next.Risk != "unknown")
}
