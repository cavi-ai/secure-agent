package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

// reattributeFlagsSQL seeks idx_flags_pid. Numbered parameters reuse the cutoff
// throughout its timestamp normalization without duplicating bound values.
var reattributeFlagsSQL = `UPDATE flags SET agent = ?1 WHERE pid = ?2 AND agent LIKE 'untagged:%' AND ` + timestampOrderExpr("ts") + ` >= ` + timestampOrderExpr("?3")

// Flag retention and lists share full timestamp precision and identity ties.
var trimFlagsSQL = `DELETE FROM flags WHERE rowid IN (
	SELECT rowid FROM flags ORDER BY ` + timestampOrderExpr("ts") + `, id
	LIMIT max(0, (SELECT COUNT(*) FROM flags) - ?))`

var flagTimeIndexSQL = `CREATE INDEX IF NOT EXISTS idx_flags_instant_time ON flags(` + timestampOrderExpr("ts") + `, id);
	DROP INDEX IF EXISTS idx_flags_time;`

// FlagGeneration changes after every write to flags or advisor verdicts, so
// a caller can reuse a flag read until it does.
func (s *Store) FlagGeneration() uint64 { return s.flagGen.Load() }

// flagsChanged records a write to flags or advisor verdicts (caller holds mu).
func (s *Store) flagsChanged() { s.flagGen.Add(1) }

// PutFlag reports the SQLite outcome. A mirror failure remains independently
// visible in write health and does not invalidate a successfully saved row.
// A flag already stored under the id keeps its acknowledgement and repeats:
// a changed rewrite updates only the finding's own columns, and an identical
// one (an event read again after a restart) is reported unchanged.
func (s *Store) PutFlag(fl model.Flag) (result WriteResult, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	evJSON, err := json.Marshal(fl.Evidence)
	if err != nil {
		result.HealthChanged = s.noteWrite("flags", err)
		return result, err
	}
	tsStr := fl.TS.UTC().Format(time.RFC3339Nano)
	var procJSON sql.NullString
	if fl.Process != nil {
		b, marshalErr := json.Marshal(fl.Process)
		if marshalErr != nil {
			result.HealthChanged = s.noteWrite("flags", marshalErr)
			return result, marshalErr
		}
		procJSON = sql.NullString{String: string(b), Valid: true}
	}
	var acknowledgedAt sql.NullString
	if fl.Rule == "sensitive-read-then-connect" && fl.Acknowledged {
		acknowledgedAt = sql.NullString{String: time.Now().UTC().Format(time.RFC3339Nano), Valid: true}
	}

	res, err := s.db.Exec(
		`INSERT INTO flags (id, rule, severity, ts, pid, agent, session_id, workspace, evidence, process, acknowledged) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET rule=excluded.rule, severity=excluded.severity, ts=excluded.ts, pid=excluded.pid, agent=excluded.agent,
		   session_id=CASE WHEN flags.session_id != '' AND EXISTS(SELECT 1 FROM finding_review_members WHERE flag_id = flags.id) THEN flags.session_id ELSE excluded.session_id END,
		   workspace=excluded.workspace, evidence=excluded.evidence, process=excluded.process
		 WHERE (flags.rule, flags.severity, flags.ts, flags.pid, flags.agent, flags.session_id, flags.workspace, flags.evidence, flags.process)
		   IS NOT (excluded.rule, excluded.severity, excluded.ts, excluded.pid, excluded.agent,
		     CASE WHEN flags.session_id != '' AND EXISTS(SELECT 1 FROM finding_review_members WHERE flag_id = flags.id) THEN flags.session_id ELSE excluded.session_id END,
		     excluded.workspace, excluded.evidence, excluded.process)`,
		fl.ID, fl.Rule, fl.Severity, tsStr, fl.PID, fl.Agent, fl.SessionID, fl.Workspace, string(evJSON), procJSON, acknowledgedAt,
	)
	var n int64
	if err == nil {
		n, err = res.RowsAffected()
	}
	if err == nil && n == 0 {
		// Unchanged only when the identical flag is stored; otherwise the
		// write was dropped.
		var one int
		if s.db.QueryRow(`SELECT 1 FROM flags WHERE id=?`, fl.ID).Scan(&one) != nil {
			err = fmt.Errorf("flag write affected no rows")
		}
	}
	result.HealthChanged = s.noteWrite("flags", err)
	if err != nil {
		log.Printf("store: failed to insert flag %s: %v", fl.ID, err)
		return result, err
	}
	if n == 0 {
		return result, nil
	}
	result.Changed = true
	s.flagsChanged()
	if fl.Rule == "sensitive-read-then-connect" {
		if stored, ok := s.getFlagLocked(fl.ID); ok {
			fl = stored
		}
		_, reviewErr := s.observeFindingReviewLocked(fl, model.AssessFinding(fl))
		result.HealthChanged = s.noteWrite("finding reviews", reviewErr) || result.HealthChanged
	}
	s.bumpRollupLocked(fmt.Sprintf("flag:s%d", fl.Severity), fl.TS)

	// Retention: flags are insert-only like events and must be capped too, or
	// an always-on daemon on a noisy host grows the DB without limit.
	_, _ = s.db.Exec(trimFlagsSQL, maxFlags)

	if s.flagMirror != nil {
		err := s.flagMirror.append(fl)
		result.HealthChanged = s.noteWrite("flag mirror", err) || result.HealthChanged
		if err != nil {
			log.Printf("store: flag mirror write failed: %v", err)
		}
	}
	return result, nil
}

// FlagFilter narrows a flag history query. A zero value returns the most recent
// flags — RecentFlags is exactly that. Since is any RFC3339 timestamp (any
// offset); stored timestamps and the bound are normalized to UTC with full
// nanosecond precision before comparison.
type FlagFilter struct {
	Agent       string // exact match; empty = any
	Rule        string // exact match; empty = any
	SessionID   string // exact match; empty = any
	MinSeverity int    // severity >= this; 0 = any
	Since       string // ts >= this; empty = any
	Limit       int    // 0 = 50
	// Unacted excludes acknowledged (reviewed/dismissed) flags — a flag the
	// operator already closed must not keep demanding attention (posture).
	Unacted bool
}

// ackRuleHostQuery selects the open flags of rule (for agent, when set); it
// seeks idx_flags_rule_agent.
func ackRuleHostQuery(rule, agent string) (string, []any) {
	q := `SELECT id, evidence FROM flags WHERE rule = ? AND (acknowledged IS NULL OR acknowledged = '')`
	args := []any{rule}
	if agent != "" {
		q += ` AND agent = ?`
		args = append(args, agent)
	}
	return q, args
}

// AcknowledgeRuleHost marks every UNacknowledged flag of `rule` whose
// evidence cites `host` (of `agent` when set) as acted-upon. Called when the operator mutes a
// rule+host pair: the mute suppresses future flags AND the existing ones
// leave the critical list — otherwise "ignore" looks like it did nothing.
// Idempotent; returns the number of flags newly acknowledged.
func (s *Store) AcknowledgeRuleHost(rule, host, agent string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, args := ackRuleHostQuery(rule, agent)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		log.Printf("store: acknowledge-rule-host query error: %v", err)
		return 0
	}
	defer rows.Close()
	type pair struct{ id, ev string }
	var candidates []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.ev); err == nil {
			candidates = append(candidates, p)
		}
	}
	rows.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	n := 0
	for _, c := range candidates {
		// host "*" is the rule-level disposition: every open flag of the rule
		// leaves the list, not just those citing one host.
		if host != "*" && !evidenceCitesHost(c.ev, host) {
			continue
		}
		if _, err := s.db.Exec(`UPDATE flags SET acknowledged = ? WHERE id = ?`, now, c.id); err == nil {
			n++
		}
	}
	if n > 0 {
		s.flagsChanged()
	}
	return n
}

// evidenceCitesHost: evidence JSON contains host as a connection target,
// localhost-alias aware.
func evidenceCitesHost(evidenceJSON, host string) bool {
	if host == "" {
		return false
	}
	var items []model.EvidenceItem
	_ = json.Unmarshal([]byte(evidenceJSON), &items)
	want := strings.ToLower(host)
	isLocal := want == "localhost" || want == "127.0.0.1" || want == "::1" || strings.HasPrefix(want, "127.")
	for _, item := range items {
		// Structured connection targets are authoritative; display wording
		// must not determine whether an operator's destination mute applies.
		h := item.Label
		if item.Kind != "connect" || h == "" {
			line := item.String()
			idx := strings.Index(line, "connected to ")
			if idx < 0 {
				continue
			}
			h = line[idx+len("connected to "):]
			if at := strings.Index(h, " at "); at >= 0 {
				h = h[:at]
			}
		}
		if h == "" {
			continue
		}
		// Strip port (IPv6-bracket aware).
		if strings.HasPrefix(h, "[") {
			if end := strings.Index(h, "]"); end > 0 {
				h = h[1:end]
			}
		} else if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") && !strings.Contains(h, "::") {
			host2 := h[:i]
			if !strings.Contains(host2, ":") {
				h = host2
			}
		}
		h = strings.ToLower(h)
		if h == want {
			return true
		}
		if isLocal && (h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasPrefix(h, "127.")) {
			return true
		}
	}
	return false
}

// AcknowledgeFlag marks a flag acted-upon: it stops counting as critical
// and renders dimmed. Idempotent (re-ack is a no-op success).
func (s *Store) AcknowledgeFlag(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(
		`UPDATE flags SET acknowledged = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		log.Printf("store: acknowledge flag error: %v", err)
		return false
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.flagsChanged()
		if wrote, err := s.syncLegacyReviewsLocked([]string{id}); wrote || err != nil {
			s.noteWrite("finding reviews", err)
		}
	}
	return n > 0
}

// AcknowledgeFlags marks every id acted-upon in one transaction and returns
// how many rows it touched (a re-ack counts; an unknown id does not). Any
// error rolls the batch back and returns 0.
func (s *Store) AcknowledgeFlags(ids []string) int {
	return s.AcknowledgeFlagsReason(ids, "")
}

// AcknowledgeFlagsReason is AcknowledgeFlags recording why: the daemon's own
// acknowledgements carry a reason, the operator's carry none.
func (s *Store) AcknowledgeFlagsReason(ids []string, reason string) int {
	if len(ids) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("store: acknowledge flags begin: %v", err)
		return 0
	}
	stmt, err := tx.Prepare(`UPDATE flags SET acknowledged = ?, ack_reason = ? WHERE id = ?`)
	if err != nil {
		_ = tx.Rollback()
		log.Printf("store: acknowledge flags prepare: %v", err)
		return 0
	}
	defer stmt.Close()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	n := 0
	for _, id := range ids {
		res, err := stmt.Exec(now, reason, id)
		if err != nil {
			_ = tx.Rollback()
			log.Printf("store: acknowledge flags error: %v", err)
			return 0
		}
		k, _ := res.RowsAffected()
		n += int(k)
	}
	if err := tx.Commit(); err != nil {
		log.Printf("store: acknowledge flags commit: %v", err)
		return 0
	}
	if n > 0 {
		s.flagsChanged()
	}
	if wrote, err := s.syncLegacyReviewsLocked(ids); wrote || err != nil {
		s.noteWrite("finding reviews", err)
	}
	return n
}

// ReattributeFlags relabels pid's "untagged:" flags stamped at or after since
// to agent, once the tagger has caught up with the process. Returns how many
// rows changed.
func (s *Store) ReattributeFlags(pid int32, agent string, since time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(reattributeFlagsSQL, agent, pid, since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		log.Printf("store: reattribute flags error: %v", err)
		return 0
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.flagsChanged()
	}
	return int(n)
}

// BumpFlagRepeat folds one more occurrence into flag id: repeats + 1 and
// last_seen = at when at is newer. False when no such flag is stored.
func (s *Store) BumpFlagRepeat(id string, at time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(
		`UPDATE flags SET repeats = COALESCE(repeats, 0) + 1,
		 last_seen = CASE WHEN last_seen IS NULL OR `+timestampOrderExpr("last_seen")+` < `+timestampOrderExpr(":repeat_at")+` THEN :repeat_at ELSE last_seen END
		 WHERE id = :flag_id`,
		sql.Named("repeat_at", at.UTC().Format(time.RFC3339Nano)), sql.Named("flag_id", id))
	if err != nil {
		log.Printf("store: flag repeat %s: %v", id, err)
		return false
	}
	n, _ := res.RowsAffected()
	if n == 1 {
		s.flagsChanged()
		if f, ok := s.getFlagLocked(id); ok && f.Rule == "sensitive-read-then-connect" {
			_, reviewErr := s.observeFindingReviewLocked(f, model.AssessFinding(f))
			s.noteWrite("finding reviews", reviewErr)
		}
	}
	return n == 1
}

// GetFlag fetches one flag by ID (for the re-triage endpoint). Absent ID →
// ok=false; the caller answers 404 rather than re-enqueueing a ghost.
// GetFlag distinguishes a missing row from an unavailable or malformed
// detail, using the same checked decoder as flag history.
// GetFlag is one read statement, so it does not take mu.
func (s *Store) GetFlag(id string) (model.Flag, bool, error) {
	return s.flagResultQuery(s.db, id)
}

func (s *Store) getFlagLocked(id string) (model.Flag, bool) {
	fl, found, _ := s.flagResultQuery(s.db, id)
	return fl, found
}

const flagSelect = `SELECT id, rule, severity, ts, pid, agent, session_id, workspace, evidence, acknowledged, ack_reason, process, repeats, last_seen FROM flags`

func (s *Store) flagResultQuery(q rowQuerier, id string) (flag model.Flag, found bool, readErr error) {
	defer func() { s.noteRead("flag detail", readErr) }()
	rows, err := q.Query(flagSelect+" WHERE id = ?", id)
	if err != nil {
		return model.Flag{}, false, err
	}
	flags, err := scanFlagsResult(rows)
	if err != nil {
		return model.Flag{}, false, err
	}
	if len(flags) == 0 {
		return model.Flag{}, false, nil
	}
	return flags[0], true, nil
}

// GetFlagWithAdvisor is GetFlag with its advisor verdict joined — the shape
// a flag delta publishes (wire.go), so a verdict that lands after the flag
// itself can be re-pushed with the same fields the popover already renders.
func (s *Store) GetFlagWithAdvisor(id string) (model.Flag, bool) {
	fl, ok, err := s.GetFlag(id)
	if err != nil {
		return model.Flag{}, false
	}
	if !ok {
		return fl, false
	}
	flags := []model.Flag{fl}
	_ = s.AttachFindingReviewIDs(flags)
	s.attachAdvisor(flags)
	return flags[0], true
}

// flagQuery builds QueryFlags' statement. Its ORDER BY matches idx_flags_instant_time,
// so a LIMIT walks the index instead of sorting every row.
func flagQuery(f FlagFilter) (string, []any) {
	q := flagSelect + " WHERE 1=1"
	var args []any
	if f.Agent != "" {
		q += " AND agent = ?"
		args = append(args, f.Agent)
	}
	if f.Rule != "" {
		q += " AND rule = ?"
		args = append(args, f.Rule)
	}
	if f.SessionID != "" {
		q += " AND session_id = ?"
		args = append(args, f.SessionID)
	}
	if f.MinSeverity > 0 {
		q += " AND severity >= ?"
		args = append(args, f.MinSeverity)
	}
	if f.Since != "" {
		q += " AND " + timestampOrderExpr("ts") + " >= " + timestampOrderExpr(":flag_since")
		args = append(args, sql.Named("flag_since", f.Since))
	}
	if f.Unacted {
		q += " AND (acknowledged IS NULL OR acknowledged = '')"
	}
	// Order by the normalized instant, not the raw RFC3339 text: local-offset
	// stamps sort wrong lexicographically across a DST change, which with LIMIT
	// can drop the truly-newest rows.
	q += " ORDER BY " + timestampOrderExpr("ts") + " DESC, id DESC LIMIT ?"
	args = append(args, flagLimit(f.Limit))
	return q, args
}

// QueryFlags never returns partial flags after a query, decode or
// cursor error. Nullable optional fields in older schemas remain valid. It
// is one read statement plus advice lookups, so it does not take mu: WAL
// readers see the last committed state while a write is in progress.
func (s *Store) QueryFlags(f FlagFilter) (out []model.Flag, readErr error) {
	defer func() { s.noteRead("flags", readErr) }()
	q, args := flagQuery(f)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	flags, err := scanFlagsResult(rows)
	if err != nil {
		return nil, err
	}
	s.attachAdvisor(flags)
	return flags, nil
}

func scanFlagsResult(rows *sql.Rows) ([]model.Flag, error) {
	defer rows.Close()

	flags := []model.Flag{}
	for rows.Next() {
		var fl model.Flag
		var tsStr string
		var rule, agent, evStr, sessionID, workspace sql.NullString
		var ack, ackReason, proc, lastSeen sql.NullString
		var repeats sql.NullInt64
		if err := rows.Scan(&fl.ID, &rule, &fl.Severity, &tsStr, &fl.PID, &agent, &sessionID, &workspace, &evStr, &ack, &ackReason, &proc, &repeats, &lastSeen); err != nil {
			return nil, err
		}
		var err error
		fl.TS, err = time.Parse(time.RFC3339Nano, tsStr)
		if err != nil {
			return nil, fmt.Errorf("invalid flag timestamp: %w", err)
		}
		if lastSeen.String != "" {
			ts, err := time.Parse(time.RFC3339Nano, lastSeen.String)
			if err != nil {
				return nil, fmt.Errorf("invalid flag repeat timestamp: %w", err)
			}
			fl.LastSeen = &ts
		}
		if evStr.String != "" {
			if err := json.Unmarshal([]byte(evStr.String), &fl.Evidence); err != nil {
				return nil, fmt.Errorf("invalid flag evidence: %w", err)
			}
		}
		if proc.String != "" {
			var p model.FlagProcess
			if err := json.Unmarshal([]byte(proc.String), &p); err != nil {
				return nil, fmt.Errorf("invalid flag process: %w", err)
			}
			if p.Name != "" {
				fl.Process = &p
			}
		}
		fl.Rule, fl.Agent = rule.String, agent.String
		fl.Repeats = int(repeats.Int64)
		fl.SessionID, fl.Workspace = sessionID.String, workspace.String
		fl.Acknowledged, fl.AckReason = ack.String != "", ackReason.String
		flags = append(flags, fl)
	}
	// A mid-cursor error must not be served as a complete history.
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return flags, nil
}

// maxFlagQuery bounds QueryFlags above normalizeLimit's 1000 so a pattern
// window reads a whole flag storm in one query.
const maxFlagQuery = 5000

func flagLimit(limit int) int {
	if limit > maxFlagQuery {
		return maxFlagQuery
	}
	if limit > 1000 {
		return limit
	}
	return normalizeLimit(limit)
}

// CriticalFlagsMissingAdvisor rejects failed reads without returning a
// partial backfill. Nullable legacy metadata is decoded like other flag reads.
func (s *Store) CriticalFlagsMissingAdvisor(since time.Time, limit int) (flags []model.Flag, readErr error) {
	defer func() { s.noteRead("advisor backfill", readErr) }()
	// Invalid dates must reach the decoder rather than disappear from the
	// time filter or fall beyond the limit behind valid rows.
	at := timestampOrderExpr("ts")
	rows, err := s.db.Query(
		flagSelect+` WHERE severity >= 3
		 AND NOT EXISTS (SELECT 1 FROM advisor_verdicts v WHERE v.subject_id = flags.id AND v.kind = 'flag')
		 AND (`+at+` IS NULL OR `+at+` >= ?)
		 ORDER BY `+at+` IS NULL DESC, `+at+` DESC, ts DESC LIMIT ?`,
		instantArg(since), normalizeLimit(limit),
	)
	if err != nil {
		return nil, err
	}
	return scanFlagsResult(rows)
}

// ReclassifyReadConnectSeverity changes only unresolved weak correlations.
// It retains every finding, evidence row and operator disposition.
func (s *Store) ReclassifyReadConnectSeverity(ids []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, id := range ids {
		res, err := s.db.Exec(`UPDATE flags SET severity=2 WHERE id=? AND rule='sensitive-read-then-connect' AND severity=3 AND acknowledged IS NULL`, id)
		if err != nil {
			log.Printf("store: reclassify severity: %v", err)
			continue
		}
		count, _ := res.RowsAffected()
		n += int(count)
	}
	if n > 0 {
		s.flagsChanged()
	}
	return n
}
