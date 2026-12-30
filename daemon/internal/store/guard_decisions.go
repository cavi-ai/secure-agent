package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// GuardDecision is a redacted outcome of one guard request. A path, command,
// and prompt never enter this table.
type GuardDecision struct {
	ID           string   `json:"id"`
	SessionID    string   `json:"session_id,omitempty"`
	RuleID       string   `json:"rule_id"`
	Verdict      string   `json:"verdict"`
	Scope        string   `json:"scope"`
	At           string   `json:"at"`
	ResolutionID string   `json:"resolution_id,omitempty"`
	ScopeIDs     []string `json:"scope_ids,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

const guardDecisionsSchema = `CREATE TABLE IF NOT EXISTS guard_decisions (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL,
	rule_id TEXT NOT NULL,
	verdict TEXT NOT NULL,
	scope TEXT NOT NULL,
	at TEXT NOT NULL,
	receipt_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_guard_decisions_session_at ON guard_decisions(session_id, at, id);`

const (
	guardDecisionTimeLayout = "2006-01-02T15:04:05.000000000Z"
	maxGuardDecisions       = 10000
	guardDecisionPruneEvery = 256
)

// PutGuardDecision is best effort with a short deadline, so a busy database
// cannot hold the operator's answer behind SQLite's normal busy timeout.
func (s *Store) PutGuardDecision(d GuardDecision) {
	s.putGuardDecision(d, func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 100*time.Millisecond)
	})
}

// PutGuardDecisionForTest stores d with no deadline. Test-only: fixtures must
// not drop decisions on a loaded machine.
func (s *Store) PutGuardDecisionForTest(d GuardDecision) {
	s.putGuardDecision(d, func() (context.Context, context.CancelFunc) {
		return context.WithCancel(context.Background())
	})
}

// putGuardDecision bounds the insert and the periodic prune by one bound()
// context each.
func (s *Store) putGuardDecision(d GuardDecision, bound func() (context.Context, context.CancelFunc)) {
	if d.ID == "" {
		return
	}
	at, err := time.Parse(time.RFC3339Nano, d.At)
	if err != nil {
		return
	}
	// Fixed-width UTC sorts by instant in SQLite's TEXT index. RFC3339Nano's
	// variable fractional precision does not.
	d.At = at.UTC().Format(guardDecisionTimeLayout)
	ctx, cancel := bound()
	defer cancel()
	metadata, err := json.Marshal(struct {
		ResolutionID string   `json:"resolution_id,omitempty"`
		ScopeIDs     []string `json:"scope_ids,omitempty"`
		Reason       string   `json:"reason,omitempty"`
	}{d.ResolutionID, d.ScopeIDs, d.Reason})
	if err != nil {
		return
	}
	result, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO guard_decisions (id, session_id, rule_id, verdict, scope, at, receipt_json) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		d.ID, d.SessionID, d.RuleID, d.Verdict, d.Scope, d.At, string(metadata))
	s.noteWrite("guard decisions", err)
	if err != nil {
		return
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return
	}
	writes := s.guardDecisionWrites.Add(1)
	if writes != 1 && writes%guardDecisionPruneEvery != 0 {
		return
	}
	s.mu.Lock()
	retention := s.eventRetention
	s.mu.Unlock()
	if retention <= 0 {
		retention = DefaultEventRetention
	}
	pruneCtx, pruneCancel := bound()
	defer pruneCancel()
	_ = s.pruneGuardDecisions(pruneCtx, retention, maxGuardDecisions)
}

// pruneGuardDecisions applies the configured event age limit and a count
// backstop. It runs periodically on guard inserts, including the first insert
// after startup, without holding the store's event publication lock.
func (s *Store) pruneGuardDecisions(ctx context.Context, retention time.Duration, cap int) error {
	cutoff := time.Now().Add(-retention).UTC().Format(guardDecisionTimeLayout)
	_, err := s.db.ExecContext(ctx, `DELETE FROM guard_decisions WHERE at < ? OR id NOT IN (
		SELECT id FROM guard_decisions ORDER BY at DESC, id DESC LIMIT ?)`, cutoff, cap)
	return err
}

// GuardDecisionHistory selects only rows explicitly attributed to sessionID,
// and distinguishes unavailable storage from empty history.
func (s *Store) GuardDecisionHistory(sessionID string, limit int) ([]GuardDecision, error) {
	return guardDecisionHistoryQuery(s.db, sessionID, limit)
}

func guardDecisionHistoryQuery(q rowQuerier, sessionID string, limit int) ([]GuardDecision, error) {
	if limit <= 0 {
		return nil, nil
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := q.Query(`SELECT id, session_id, rule_id, verdict, scope, at, receipt_json FROM guard_decisions WHERE session_id = ? ORDER BY at DESC, id DESC LIMIT ?`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]GuardDecision, 0)
	for rows.Next() {
		var d GuardDecision
		var metadata string
		if err := rows.Scan(&d.ID, &d.SessionID, &d.RuleID, &d.Verdict, &d.Scope, &d.At, &metadata); err != nil {
			return nil, err
		}
		var extra struct {
			ResolutionID string   `json:"resolution_id"`
			ScopeIDs     []string `json:"scope_ids"`
			Reason       string   `json:"reason"`
		}
		if err := json.Unmarshal([]byte(metadata), &extra); err != nil {
			return nil, fmt.Errorf("guard receipt metadata: %w", err)
		}
		d.ResolutionID, d.ScopeIDs, d.Reason = extra.ResolutionID, extra.ScopeIDs, extra.Reason
		out = append(out, d)
	}
	return out, rows.Err()
}
