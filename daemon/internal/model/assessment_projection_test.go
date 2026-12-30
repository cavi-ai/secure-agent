package model

import (
	"reflect"
	"strings"
	"testing"
)

func TestGroupFindingSeverityFoldsReviewBesideMergeRank(t *testing.T) {
	high := FindingAssessment{Risk: "high", DetectorSeverity: 1}
	review := FindingAssessment{Risk: "review", DetectorSeverity: 1}
	if GroupFindingSeverity(high, 0) != GroupFindingSeverity(review, 0) {
		t.Fatal("grouped cards split high and review")
	}
	if !findingAssessmentOutranks(review, high) || findingAssessmentOutranks(high, review) {
		t.Fatal("review merge no longer lets high outrank review")
	}
	if GroupFindingSeverity(FindingAssessment{Risk: "unknown", DetectorSeverity: 4}, 9) != 9 {
		t.Fatal("unknown group rank lowered the detector")
	}
}

func TestMergeFindingAssessmentKeepsFactsAndEvidenceTogether(t *testing.T) {
	old := FindingAssessment{Risk: "high", Control: "unknown", ResidualRisk: "possible-exposure", DetectorSeverity: 3,
		EvidenceBasis: []string{"os-read", "same-tree-connect"}, Reason: "same reader", ReviewState: "reviewed"}
	for _, tc := range []struct {
		name                string
		next                FindingAssessment
		risk, control       string
		changed, nextSource bool
	}{
		{"stronger late evidence", FindingAssessment{Risk: "critical", Control: "unknown", ResidualRisk: "model-exposure", EvidenceBasis: []string{"model-visible-read"}}, "critical", "unknown", true, true},
		{"weaker late evidence", FindingAssessment{Risk: "review", Control: "unknown", ResidualRisk: "possible-exposure", EvidenceBasis: old.EvidenceBasis}, "high", "unknown", false, false},
		{"control only", FindingAssessment{Risk: "high", Control: "blocked", ResidualRisk: "possible-exposure", EvidenceBasis: old.EvidenceBasis}, "high", "blocked", true, false},
		{"advice and review are not evidence", FindingAssessment{Risk: "high", Control: "unknown", ResidualRisk: "possible-exposure", EvidenceBasis: old.EvidenceBasis, ReviewState: "unreviewed", Advice: &AdvisorVerdict{Assessment: "benign"}}, "high", "unknown", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := MergeFindingAssessment(old, tc.next)
			if got.Assessment.Risk != tc.risk || got.Assessment.Control != tc.control || got.Changed != tc.changed || got.NextEvidence != tc.nextSource {
				t.Fatalf("merge = %+v", got)
			}
			if got.Assessment.DetectorSeverity != 3 || got.Assessment.Advice != nil {
				t.Fatalf("merge lost detector priority or promoted advice: %+v", got)
			}
			if !tc.nextSource && got.Assessment.Reason != old.Reason {
				t.Fatalf("weaker evidence replaced the explanation: %+v", got)
			}
		})
	}
}

func TestMergeFindingAssessmentPreservesUnknownPriorityAndKnownTies(t *testing.T) {
	unknown := FindingAssessment{Risk: "unknown", DetectorSeverity: 3}
	high := FindingAssessment{Risk: "high", DetectorSeverity: 3}
	review := FindingAssessment{Risk: "review", DetectorSeverity: 3}
	if got := MergeFindingAssessment(unknown, review); got.NextEvidence || got.Assessment.Risk != "unknown" {
		t.Fatalf("weaker evidence erased unknown detector priority: %+v", got)
	}
	if got := MergeFindingAssessment(unknown, high); !got.NextEvidence || got.Assessment.Risk != "high" {
		t.Fatalf("known equal-rank evidence did not replace unknown: %+v", got)
	}
	if got := MergeFindingAssessment(high, unknown); got.NextEvidence || got.Assessment.Risk != "high" {
		t.Fatalf("unknown evidence displaced known equal-rank evidence: %+v", got)
	}
}

func TestMergeFindingAssessmentRetainsAllBasisWithoutMutatingInputs(t *testing.T) {
	old := FindingAssessment{Risk: "critical", EvidenceBasis: []string{"os-read", "model-visible-read"}}
	next := FindingAssessment{Risk: "review", EvidenceBasis: []string{"os-read", "sibling-connect"}}
	got := MergeFindingAssessment(old, next)
	if !got.Changed || got.NextEvidence || !reflect.DeepEqual(got.Assessment.EvidenceBasis, []string{"model-visible-read", "os-read", "sibling-connect"}) {
		t.Fatalf("merge lost evidence basis: %+v", got)
	}
	got.Assessment.EvidenceBasis[0] = "changed"
	if !reflect.DeepEqual(old.EvidenceBasis, []string{"os-read", "model-visible-read"}) || !reflect.DeepEqual(next.EvidenceBasis, []string{"os-read", "sibling-connect"}) {
		t.Fatal("merge changed its source assessments")
	}
}

func TestStrongestFindingAssessmentEmptyAndUnknown(t *testing.T) {
	if got := StrongestFindingAssessment(nil); got != nil {
		t.Fatalf("empty group invented an assessment: %+v", got)
	}
	got := StrongestFindingAssessment([]Flag{{Severity: 1, Acknowledged: true}, {Severity: 3, Acknowledged: true}})
	if got.Risk != "unknown" || got.DetectorSeverity != 3 || got.ReviewState != "reviewed" || len(got.Limits) == 0 {
		t.Fatalf("unknown group lost detector priority or review state: %+v", got)
	}
}

func TestAssessFindingStructuredRulesAndMonitorStopped(t *testing.T) {
	for _, tc := range []struct {
		rule, kind, label, risk, control, basis, wantSubstr string
	}{
		{"keychain-security-cli", "keychain", "security find-generic-password", "critical", "observed-only", "os-exec", "ran the macOS keychain CLI"},
		{"keychain-access", "read", "/Users/dev/Library/Keychains/login.keychain-db", "critical", "observed-only", "os-read", "opened a macOS keychain file"},
		{"tcc-tamper", "tcc", "kTCCServiceAllFiles", "critical", "observed-only", "os-write", "modified macOS privacy permissions (TCC)"},
		{"launch-item-change", "launch-item", "/tmp/com.example.plist", "critical", "observed-only", "os-write", "modified a macOS background launch item"},
		{"trust-change", "profile", "corp.mobileconfig", "critical", "observed-only", "os-write", "modified macOS trust settings"},
		{"xprotect-detection", "malware", "bad.bin", "critical", "observed-only", "malware-alert", "macOS XProtect detected malware"},
		{"monitor-state-write", "write", "/tmp/events.db", "critical", "observed-only", "os-write", "modified Secure Agent state files"},
		{"proxy-prompt-injection", "violation", "ignore previous", "critical", "observed-only", "proxy-response", "Prompt injection detected"},
		{"proxy-untrusted-egress", "violation", "evil.example:443", "critical", "blocked", "proxy-policy", "Blocked outbound connection"},
		{"proxy-untrusted-egress-monitored", "violation", "evil.example:443", "review", "observed-only", "proxy-policy", "Observed outbound connection"},
		{"proxy-inspection-incomplete", "violation", "body-limit", "review", "observed-only", "proxy-coverage", "could not inspect the full outbound request"},
	} {
		t.Run(tc.rule, func(t *testing.T) {
			f := Flag{ID: "f-" + tc.rule, Rule: tc.rule, Agent: "claude", Severity: 3, Evidence: []EvidenceItem{{Kind: tc.kind, Label: tc.label}}}
			a := AssessFinding(f)
			if a.Risk != tc.risk || a.Control != tc.control {
				t.Fatalf("%s risk/control = %s/%s, want %s/%s", tc.rule, a.Risk, a.Control, tc.risk, tc.control)
			}
			if !reflect.DeepEqual(a.EvidenceBasis, []string{tc.basis}) {
				t.Fatalf("%s basis = %v, want [%s]", tc.rule, a.EvidenceBasis, tc.basis)
			}
			if !strings.Contains(a.Reason, tc.wantSubstr) {
				t.Fatalf("%s reason = %q, want %q", tc.rule, a.Reason, tc.wantSubstr)
			}
			if strings.Contains(a.Reason, "The detector reported this finding") {
				t.Fatalf("%s still emitted the fallback reason: %q", tc.rule, a.Reason)
			}
		})
	}

	ms := AssessFinding(Flag{ID: "ms", Rule: "monitor-stopped", Agent: "secure-agentd", Severity: 3,
		Evidence: []EvidenceItem{{Kind: EvidenceKindMonitorRun, Text: "Monitor run pid 99 ended without stop intent."}}})
	if ms.Risk != "informational" || ms.ResidualRisk != "none-established" || ms.Control != "observed-only" {
		t.Fatalf("monitor-stopped = %+v", ms)
	}
}

func TestAssessPromptInjectionDistinguishesStrippedHeaders(t *testing.T) {
	flag := Flag{Rule: "proxy-prompt-injection", Evidence: []EvidenceItem{{
		Kind: "violation", Label: "example detection", Sub: EvidenceSubStrippedResponseHeader,
	}}}
	if a := AssessFinding(flag); a.Control != "blocked" || a.ResidualRisk != "none-established" {
		t.Fatalf("stripped response header: %+v", a)
	}
	flag.Evidence[0].Sub = "payload inspection"
	if a := AssessFinding(flag); a.Control != "observed-only" || a.ResidualRisk != "possible-exposure" {
		t.Fatalf("response observed without a forwarding outcome: %+v", a)
	}
}
