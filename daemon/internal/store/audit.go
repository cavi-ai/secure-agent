package store

import (
	"log"
	"time"
)

// AuditEntry is one durable record of a policy/control change (a rule promoted
// or demoted, fingerprints ingested or reloaded). The newest maxAudit rows
// are retained. No field ever carries a secret value.
type AuditEntry struct {
	ID       int64  `json:"id"`
	TS       string `json:"ts"`
	Action   string `json:"action"` // "rule-mode" | "fingerprint-ingest" | "fingerprint-reload"
	Rule     string `json:"rule,omitempty"`
	FromMode string `json:"from_mode,omitempty"`
	ToMode   string `json:"to_mode,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// PutAudit records a policy/control change. The store stamps the timestamp so
// callers never thread a clock. Audit is a long-lived security log — it keeps far
// more history than events — but it is still bounded: the entries are inserted by
// API-triggerable actions, so an unbounded table would let any process with
// socket access grow the DB without limit by looping mode toggles.
func (s *Store) PutAudit(a AuditEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`INSERT INTO audit (ts, action, rule, from_mode, to_mode, detail) VALUES (?, ?, ?, ?, ?, ?)`,
		ts, a.Action, a.Rule, a.FromMode, a.ToMode, a.Detail,
	)
	s.noteWrite("operator audit", err)
	if err != nil {
		log.Printf("store: failed to insert audit %s: %v", a.Action, err)
	}
	if maxAudit > 0 {
		_, _ = s.db.Exec(`DELETE FROM audit WHERE id < (SELECT id FROM audit ORDER BY id DESC LIMIT 1 OFFSET ?)`, maxAudit-1)
	}
}

func (s *Store) RecentAudit(limit int) []AuditEntry {
	rows, err := s.db.Query(`SELECT id, ts, action, rule, from_mode, to_mode, detail FROM audit ORDER BY id DESC LIMIT ?`, normalizeLimit(limit))
	if err != nil {
		log.Printf("store: query audit error: %v", err)
		return nil
	}
	defer rows.Close()

	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.TS, &a.Action, &a.Rule, &a.FromMode, &a.ToMode, &a.Detail); err == nil {
			out = append(out, a)
		}
	}
	if err := rows.Err(); err != nil {
		log.Printf("store: audit cursor error (result may be truncated): %v", err)
	}
	return out
}
