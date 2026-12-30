package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// schemaVersion is the user_version of the schema below.
const schemaVersion = 4

// errSchemaVersion reports a database stamped with another schema version.
var errSchemaVersion = errors.New("unsupported database schema version")

// initializeSchema creates the schema in an empty database and refuses a
// database stamped with another version. testdata/schema.golden pins the
// result.
func initializeSchema(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return err
	}
	if version != schemaVersion {
		var tables int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&tables); err != nil {
			return err
		}
		if version != 0 || tables > 0 {
			return fmt.Errorf("%w %d", errSchemaVersion, version)
		}
	}
	tableIndexes, err := createTables(tx)
	if err != nil {
		return err
	}
	if err := createIndexes(tx, tableIndexes); err != nil {
		return err
	}
	if version != schemaVersion {
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, schemaVersion)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// createTables creates every missing table and returns the CREATE INDEX
// statements listed beside them.
func createTables(tx *sql.Tx) ([]string, error) {
	createQueries := []string{
		`CREATE TABLE IF NOT EXISTS flags (
			id TEXT PRIMARY KEY,
			rule TEXT,
			severity INT,
			ts TEXT,
			pid INT,
			agent TEXT,
			session_id TEXT,
			workspace TEXT,
			evidence TEXT,
			acknowledged TEXT,
			ack_reason TEXT,
			process TEXT,
			repeats INTEGER,
			last_seen TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind INT,
			ts TEXT,
			pid INT,
			exe_path TEXT,
			session_id TEXT,
			path TEXT,
			remote_host TEXT,
			remote_port INT,
			detail TEXT,
			tool TEXT,
			tool_status TEXT,
			duration_ms INTEGER,
			model TEXT,
			tokens_in INTEGER,
			tokens_out INTEGER,
			cost_usd REAL,
			call_id TEXT,
			provider TEXT,
			record INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE INDEX IF NOT EXISTS idx_flags_pid ON flags(pid);`,
		`CREATE INDEX IF NOT EXISTS idx_flags_rule_agent ON flags(rule, agent);`,
		`CREATE INDEX IF NOT EXISTS idx_events_pid_ts ON events(pid, ts);`,
		`CREATE INDEX IF NOT EXISTS idx_events_kind_id ON events(kind, id);`,
		`CREATE INDEX IF NOT EXISTS idx_events_session_kind_id ON events(session_id, kind, id);`,
		`CREATE INDEX IF NOT EXISTS idx_events_host ON events(remote_host, id, ts) WHERE remote_host != '';`,
		`CREATE TABLE IF NOT EXISTS incidents (
			id TEXT PRIMARY KEY,
			flag_id TEXT,
			pid INT,
			risk TEXT,
			report_json TEXT,
			created_at TEXT,
			status TEXT DEFAULT 'open',
			acknowledged_at TEXT,
			resolved_at TEXT,
			resolution_note TEXT,
			remediation_json TEXT,
			rule TEXT,
			session_id TEXT,
			subject TEXT,
			aggregate_count INTEGER,
			last_flag_at TEXT,
			flag_ids TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			ts TEXT,
			action TEXT,
			rule TEXT,
			from_mode TEXT,
			to_mode TEXT,
			detail TEXT
		);`,
		`CREATE TABLE IF NOT EXISTS guard_rules (
			agent TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			decision TEXT NOT NULL,
			source TEXT,
			created_at TEXT,
			PRIMARY KEY (agent, rule_id)
		);`,
		// Per-path guard exceptions: exact paths (and their descendants) one
		// agent+rule may always access, WITHOUT widening to the whole rule.
		// The Little-Snitch per-path model: trust the specific file, not the
		// class. PRIMARY KEY includes the path so revocation is exact.
		`CREATE TABLE IF NOT EXISTS guard_path_allows (
			agent TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			path TEXT NOT NULL,
			created_at TEXT,
			PRIMARY KEY (agent, rule_id, path)
		);`,
		// Hourly rollups: pre-aggregated counters so trend views (24h/7d
		// charts, advisor week-over-week context) are O(buckets), not
		// O(events). bucket is the UTC hour ("2006-01-02T15").
		`CREATE TABLE IF NOT EXISTS rollup_hourly (
			bucket TEXT NOT NULL,
			kind TEXT NOT NULL,
			count INT NOT NULL,
			PRIMARY KEY (bucket, kind)
		);`,
		`CREATE INDEX IF NOT EXISTS idx_rollup_hourly_bucket ON rollup_hourly(bucket);`,
		// Local-advisor verdicts, keyed by the subject they annotate (a flag
		// id or an incident id). Advisory metadata only.
		`CREATE TABLE IF NOT EXISTS advisor_verdicts (
			subject_id TEXT PRIMARY KEY,
			kind TEXT,
			assessment TEXT,
			confidence REAL,
			rationale TEXT,
			suggested_action TEXT,
			model TEXT,
			created_at TEXT
		);`,
		// Local-advisor plans, keyed by subject ("flag:<id>", "incident:<id>",
		// "file:<path>"); the plan JSON carries its evidence key.
		`CREATE TABLE IF NOT EXISTS advisor_plans (
			subject_id TEXT PRIMARY KEY,
			plan_json TEXT,
			created_at TEXT
		);`,
		// Operator labels: every judgment (allow, mute, guard answer, kill,
		// explicit mark) on a finding's subject, for similar-case recall.
		`CREATE TABLE IF NOT EXISTS operator_labels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			kind TEXT, rule TEXT, agent TEXT, pattern TEXT,
			label TEXT, reason TEXT, source TEXT, created_at TEXT
		);`,
		`CREATE INDEX IF NOT EXISTS idx_operator_labels_agent_pattern ON operator_labels(agent, pattern);`,
		`CREATE INDEX IF NOT EXISTS idx_operator_labels_rule ON operator_labels(rule);`,
		`CREATE TABLE IF NOT EXISTS resource_episodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			captured_at TEXT NOT NULL,
			severity TEXT NOT NULL,
			session_key TEXT NOT NULL,
			session_id TEXT,
			episode_json TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_resource_episodes_captured_at ON resource_episodes(captured_at);`,
		egressEpisodesSchema,
		expectedEgressSchema,
		guardDecisionsSchema,
		shellReviewsSchema,
		decisionScopesSchema,
		sessionsSchema,
		integritySchema,
		`CREATE INDEX IF NOT EXISTS idx_sessions_status ON sessions(status, last_seen_at);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_activity ON sessions(status, ` + timestampOrderExpr("last_seen_at") + ` DESC, id DESC);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_root_identity ON sessions(root_pid, root_started_at);`,
		worktreeReposSchema,
		cleanupLogSchema,
		findingReviewsSchema,
		interventionsSchema,
		`CREATE INDEX IF NOT EXISTS idx_interventions_session ON interventions(session_id,requested_at);`,
		agentAsksSchema,
		scanCacheSchema,
		hookRunsSchema,
		monitorRunsSchema,
	}
	createQueries = append(createQueries, sysAgentSchemas...)

	var indexes []string
	for _, q := range createQueries {
		if strings.HasPrefix(q, `CREATE INDEX`) {
			indexes = append(indexes, q)
			continue
		}
		if _, err := tx.Exec(q); err != nil {
			return nil, fmt.Errorf("failed to init db schema: %w", err)
		}
	}
	return indexes, nil
}

// createIndexes creates every index, then the ones listed beside the tables.
func createIndexes(tx *sql.Tx, tableIndexes []string) error {
	for _, q := range []string{
		`CREATE INDEX IF NOT EXISTS idx_hook_runs_session_time ON hook_runs(session_id, ` + timestampOrderExpr("ts") + ` DESC, run_id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_resource_episodes_session_at ON resource_episodes(session_id, captured_at, id)`,
		// Record rows are pruned on their own budget; the partial index keeps
		// that walk off the bulk rows.
		`CREATE INDEX IF NOT EXISTS idx_events_record ON events(kind, id) WHERE record = 1;`,
		// One row per harness tool call: a completion (same session+call_id)
		// upserts the start row instead of appending a second. Only rows with
		// a call id are indexed, so file, network and process events add no
		// entry; the upserts name the same predicate in their conflict target.
		callIndexSQL,
	} {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("create schema index: %w", err)
		}
	}
	for _, q := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_events_turn_dedupe ON events(kind,session_id,ts) WHERE kind=13 AND session_id!=''`,
		traceActivityIndexSQL,
		sessionActivityIndexSQL,
		// findOpenIncidentSQL's expressions and lookups by flag id.
		`CREATE INDEX IF NOT EXISTS idx_incidents_open_key ON incidents(COALESCE(rule,''), COALESCE(session_id,''), COALESCE(subject,''));`,
		`CREATE INDEX IF NOT EXISTS idx_incidents_flag ON incidents(flag_id);`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("create schema index: %w", err)
		}
	}
	if _, err := tx.Exec(sessionTimeIndexSQL); err != nil {
		return fmt.Errorf("create schema index: %w", err)
	}
	for _, q := range []string{flagTimeIndexSQL, incidentRetentionIndexSQL} {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("create schema index: %w", err)
		}
	}
	if err := createIncidentLinks(tx); err != nil {
		return err
	}
	if err := createMemoryIndexes(tx); err != nil {
		return err
	}
	for _, q := range tableIndexes {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("create schema index: %w", err)
		}
	}
	return nil
}
