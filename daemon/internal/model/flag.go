package model

import "time"

// EvidenceKindMonitorRun identifies the daemon's previous-run evidence.
const EvidenceKindMonitorRun = "monitor-run"

// EvidenceSubStrippedResponseHeader identifies a header removed by the proxy.
const EvidenceSubStrippedResponseHeader = "stripped response header"

// EvidenceItem is structured flag evidence. Text is its display string.
type EvidenceItem struct {
	Kind  string `json:"kind"` // read | connect | keychain | exec | tcc | violation
	Label string `json:"label"`
	Sub   string `json:"sub,omitempty"`
	Rule  string `json:"rule,omitempty"` // read items: the classifier rule or glob that matched
	TS    string `json:"ts,omitempty"`
	Text  string `json:"text,omitempty"`
	// Offset: transcript items, the byte offset of the line the secret was on.
	Offset int64 `json:"offset,omitempty"`
	// PID and Exe: read items, the process that opened the file (it may
	// differ from the process that connected out).
	Chain []int32 `json:"chain,omitempty"` // process ancestors recorded at observation
	PID   int32   `json:"pid,omitempty"`
	Exe   string  `json:"exe,omitempty"`
	// Owners: read items, the orgs credential_owners names for the file;
	// empty when none is on record.
	Owners []string `json:"owners,omitempty"`
	// Payload is producer-owned local request-gate evidence; it never
	// contains matched values.
	Payload *PayloadEvidence `json:"payload,omitempty"`
}

// String renders the display string.
func (e EvidenceItem) String() string {
	if e.Text != "" {
		return e.Text
	}
	if e.Sub != "" {
		return e.Label + " (" + e.Sub + ")"
	}
	return e.Label
}

// EvidenceStrings renders the list as display strings.
func (f Flag) EvidenceStrings() []string {
	out := make([]string, 0, len(f.Evidence))
	for _, ev := range f.Evidence {
		out = append(out, ev.String())
	}
	return out
}

type Flag struct {
	ID       string    `json:"id"`
	Rule     string    `json:"rule"`
	Severity int       `json:"severity"`
	TS       time.Time `json:"ts"`
	PID      int32     `json:"pid"`
	Agent    string    `json:"agent"`
	// SessionID groups the flag with its harness session, so fleet consumers
	// can follow one agent run end-to-end even after PIDs are recycled.
	SessionID string `json:"session_id,omitempty"`
	// Workspace is the session's working directory, stamped at ingest. It is
	// the key for per-workspace notification scopes — "page me for leaks in
	// the prod repo, stay quiet in my scratch clones".
	Workspace string `json:"workspace,omitempty"`
	// Evidence is structured: producers set Kind/Label/Sub at detection time.
	Evidence []EvidenceItem `json:"evidence"`
	// Title is the operator-facing rule name, stamped at serve time from the
	// daemon's single rule-title table. Not persisted; empty in stored rows.
	Title string `json:"title,omitempty"`
	// ReviewID is served only when the durable projection matches this source.
	ReviewID string `json:"review_id,omitempty"`
	// Advisor carries the local advisor's triage verdict when one exists.
	// Advisory only — never an enforcement input.
	Advisor *AdvisorVerdict `json:"advisor,omitempty"`
	// Acknowledged: the operator acted on this flag (applied a disposition).
	// Acknowledged flags stop counting as critical and render dimmed —
	// "acted upon" instead of an endless red row.
	Acknowledged bool `json:"acknowledged,omitempty"`
	// AckReason says why the daemon acknowledged the flag itself (a start-up
	// reclassification); empty when the operator acted on it.
	AckReason string `json:"ack_reason,omitempty"`
	// Process is the raising process as it was when the flag was raised, so a
	// finding still names its process after the process exits.
	Process *FlagProcess `json:"process,omitempty"`
	// Repeats counts later occurrences of the same pattern the correlator
	// folded into this flag instead of raising new ones; LastSeen is the
	// newest of them.
	Repeats  int        `json:"repeats,omitempty"`
	LastSeen *time.Time `json:"last_seen,omitempty"`
	// Explain is the plain-language reading of the flag, stamped at serve
	// time (GET /flags/{id}/explain, and the first 25 unacknowledged flags
	// of /flags and /snapshot). Not persisted.
	Explain *FlagExplain `json:"explain,omitempty"`
}

// FlagProcess snapshots the process that raised a flag. Never argv beyond
// argv[0], never the environment.
type FlagProcess struct {
	Exe  string `json:"exe,omitempty"`
	Name string `json:"name"`
	// Args0 is argv[0], secret-shaped values scrubbed.
	Args0 string `json:"args0,omitempty"`
	PPID  int32  `json:"ppid,omitempty"`
	// Launcher is the nearest ancestor app bundle and the harness root,
	// e.g. "Claude.app › claude-code 2.1.281".
	Launcher string `json:"launcher,omitempty"`
}
