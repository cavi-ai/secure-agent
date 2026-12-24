package store

import (
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
)

// GuardRule is one durable allow/deny decision for an agent's access to a
// directory-guard resource, keyed on (agent, rule_id). It records a decision
// and where it came from — never any secret value.
type GuardRule struct {
	ID        int64  `json:"id"`
	Agent     string `json:"agent"`
	RuleID    string `json:"rule_id"`
	Decision  string `json:"decision"` // "allow" | "deny"
	Source    string `json:"source"`   // "prompt" | "onboarding"
	CreatedAt string `json:"created_at"`
}

// GuardPathAllow is one operator-granted per-path exception: this exact
// path (and its descendants) is allowed for one agent under one rule —
// without widening the rule itself.
type GuardPathAllow struct {
	Agent     string `json:"agent"`
	RuleID    string `json:"rule_id"`
	Path      string `json:"path"`
	CreatedAt string `json:"created_at"`
}

func guardPathAllowKey(path string) string {
	if path == "" {
		return ""
	}
	return filepath.Clean(path)
}

// PutGuardPathAllow records one per-path allow (idempotent upsert).
func (s *Store) PutGuardPathAllow(g GuardPathAllow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`INSERT INTO guard_path_allows (agent, rule_id, path, created_at)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(agent, rule_id, path) DO UPDATE SET created_at=excluded.created_at`,
		g.Agent, g.RuleID, guardPathAllowKey(g.Path), ts)
	if err != nil {
		log.Printf("store: put guard_path_allows error: %v", err)
	}
	return err
}

// guardAgentAlias returns the alternate name for a renamed agent (e.g.
// "cursor" for "grok-build", or vice versa), or agent itself if none.
func guardAgentAlias(agent string) string {
	if canon := config.CanonicalAgentName(agent); canon != agent {
		return canon
	}
	if legacy := config.LegacyAgentName(agent); legacy != "" {
		return legacy
	}
	return agent
}

// guardPathAllowed answers whether path is allowed for agent/ruleID:
// exact match, or any ancestor-prefix match (an allow on ~/.ssh/config
// covers ~/.ssh/config/sub too — descendants inherit, siblings don't).
func (s *Store) guardPathAllowed(agent, ruleID, path string) bool {
	rows, err := s.db.Query(
		`SELECT path FROM guard_path_allows WHERE (agent = ? OR agent = ?) AND rule_id = ?`,
		agent, guardAgentAlias(agent), ruleID,
	)
	if err != nil {
		log.Printf("store: query guard_path_allows error: %v", err)
		return false // fail closed: a read error is NOT an approval
	}
	defer rows.Close()
	for rows.Next() {
		var allowed string
		if err := rows.Scan(&allowed); err != nil {
			continue
		}
		allowed = guardPathAllowKey(allowed)
		if path == allowed || (allowed == "/" && strings.HasPrefix(path, "/")) || (len(path) > len(allowed) && path[:len(allowed)] == allowed && path[len(allowed)] == '/') {
			return true
		}
	}
	return false
}

// GuardPathAllowed is the public check used by /guard/decision. Path is
// cleaned so "a/b/" and "a//b" match their canonical form.
func (s *Store) GuardPathAllowed(agent, ruleID, path string) bool {
	return s.guardPathAllowed(agent, ruleID, filepath.Clean(path))
}

// ListGuardPathAllows returns recent per-path allows, newest first, or an error
// without partial records if the read fails.
func (s *Store) ListGuardPathAllows(limit int) ([]GuardPathAllow, error) {
	rows, err := s.db.Query(
		`SELECT agent, rule_id, path, created_at FROM guard_path_allows ORDER BY `+timestampOrderExpr("created_at")+` DESC LIMIT ?`,
		normalizeLimit(limit),
	)
	if err != nil {
		return nil, fmt.Errorf("list guard path allows: %w", err)
	}
	defer rows.Close()
	out := []GuardPathAllow{}
	for rows.Next() {
		var g GuardPathAllow
		if err := rows.Scan(&g.Agent, &g.RuleID, &g.Path, &g.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan guard path allow: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read guard path allows: %w", err)
	}
	return out, nil
}

// DeleteGuardPathAllow revokes one exception, including legacy spellings of its path.
// Storage failures return an error rather than reporting an absent exception.
func (s *Store) DeleteGuardPathAllow(agent, ruleID, path string) (removed bool, writeErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if writeErr != nil || removed {
			s.noteWrite("guard path revocations", writeErr)
		}
	}()
	tx, err := s.db.Begin()
	if err != nil {
		return false, fmt.Errorf("begin guard path allow revocation: %w", err)
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT path FROM guard_path_allows WHERE agent = ? AND rule_id = ?`, agent, ruleID)
	if err != nil {
		return false, fmt.Errorf("read guard path allows for revocation: %w", err)
	}
	defer rows.Close()
	key := guardPathAllowKey(path)
	var matches []string
	for rows.Next() {
		var stored string
		if err := rows.Scan(&stored); err != nil {
			return false, fmt.Errorf("scan guard path allow for revocation: %w", err)
		}
		if guardPathAllowKey(stored) == key {
			matches = append(matches, stored)
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("read guard path allows for revocation: %w", err)
	}
	if len(matches) == 0 {
		return false, nil
	}
	for _, stored := range matches {
		if _, err := tx.Exec(`DELETE FROM guard_path_allows WHERE agent = ? AND rule_id = ? AND path = ?`, agent, ruleID, stored); err != nil {
			return false, fmt.Errorf("delete guard path allow: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit guard path allow revocation: %w", err)
	}
	return true, nil
}

// PutGuardRule saves an agent's rule-wide answer. A failed save is returned
// and stays in write health until a later save succeeds.
func (s *Store) PutGuardRule(g GuardRule) (writeErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.noteWrite("guard rules", writeErr) }()
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(
		`INSERT INTO guard_rules (agent, rule_id, decision, source, created_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(agent, rule_id) DO UPDATE SET decision=excluded.decision, source=excluded.source, created_at=excluded.created_at`,
		g.Agent, g.RuleID, g.Decision, g.Source, ts,
	)
	if err != nil {
		log.Printf("store: failed to put guard rule %s/%s: %v", g.Agent, g.RuleID, err)
		return fmt.Errorf("put guard rule: %w", err)
	}
	return nil
}

func (s *Store) LookupGuardRule(agent, ruleID string) (GuardRule, bool) {
	var g GuardRule
	err := s.db.QueryRow(
		`SELECT agent, rule_id, decision, source, created_at FROM guard_rules WHERE agent = ? AND rule_id = ?`,
		agent, ruleID,
	).Scan(&g.Agent, &g.RuleID, &g.Decision, &g.Source, &g.CreatedAt)
	if err == nil {
		return g, true
	}
	alias := guardAgentAlias(agent)
	if alias != agent {
		err = s.db.QueryRow(
			`SELECT agent, rule_id, decision, source, created_at FROM guard_rules WHERE agent = ? AND rule_id = ?`,
			alias, ruleID,
		).Scan(&g.Agent, &g.RuleID, &g.Decision, &g.Source, &g.CreatedAt)
		if err == nil {
			return g, true
		}
	}
	return GuardRule{}, false
}

// ListGuardRules returns recent decisions, newest first, or an error without
// partial records if the read fails.
func (s *Store) ListGuardRules(limit int) ([]GuardRule, error) {
	rows, err := s.db.Query(
		`SELECT agent, rule_id, decision, source, created_at FROM guard_rules ORDER BY `+timestampOrderExpr("created_at")+` DESC LIMIT ?`,
		normalizeLimit(limit),
	)
	if err != nil {
		return nil, fmt.Errorf("list guard rules: %w", err)
	}
	defer rows.Close()
	out := []GuardRule{}
	for rows.Next() {
		var g GuardRule
		if err := rows.Scan(&g.Agent, &g.RuleID, &g.Decision, &g.Source, &g.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan guard rule: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read guard rules: %w", err)
	}
	return out, nil
}

// DeleteGuardRule revokes one decision; removing an absent one is a no-op.
// Storage failures return an error rather than reporting an absent decision.
func (s *Store) DeleteGuardRule(agent, ruleID string) (removed bool, writeErr error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if writeErr != nil || removed {
			s.noteWrite("guard rule revocations", writeErr)
		}
	}()
	res, err := s.db.Exec(`DELETE FROM guard_rules WHERE agent = ? AND rule_id = ?`, agent, ruleID)
	if err != nil {
		return false, fmt.Errorf("delete guard rule: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("guard rule deletion result: %w", err)
	}
	return n > 0, nil
}
