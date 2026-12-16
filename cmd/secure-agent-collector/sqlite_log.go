package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	_ "modernc.org/sqlite"
)

const defaultSQLiteMaxRowsPerNode = 50000

type sqliteLog struct {
	mu             sync.Mutex
	db             *sql.DB
	maxRowsPerNode int
	maxAppliedID   map[string]int64
	snapshotNode   func(nodeID string) (nodeCheckpoint, bool)
}

func openSQLiteLog(dbPath string, maxRowsPerNode int) (*sqliteLog, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("create collector db dir: %w", err)
	}
	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create collector db: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod collector db: %w", err)
	}
	_ = f.Close()

	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(3000)&_pragma=journal_size_limit(67108864)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open collector db: %w", err)
	}
	db.SetMaxOpenConns(1)

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS envelopes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			node_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			received_at TEXT NOT NULL,
			envelope_json TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_envelopes_node_id ON envelopes(node_id, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_envelopes_node_kind_id ON envelopes(node_id, kind, id DESC)`,
		`CREATE TABLE IF NOT EXISTS rollup_checkpoints (
			node_id TEXT PRIMARY KEY,
			through_id INTEGER NOT NULL,
			checkpoint_json TEXT NOT NULL
		)`,
	}
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("init collector schema: %w", err)
		}
	}

	return &sqliteLog{
		db:             db,
		maxRowsPerNode: maxRowsPerNode,
		maxAppliedID:   map[string]int64{},
	}, nil
}

func (l *sqliteLog) replay(s *Store) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	through := map[string]int64{}
	cpRows, err := l.db.Query(`SELECT node_id, through_id, checkpoint_json FROM rollup_checkpoints`)
	if err != nil {
		return fmt.Errorf("query checkpoints: %w", err)
	}
	for cpRows.Next() {
		var nodeID string
		var throughID int64
		var raw string
		if err := cpRows.Scan(&nodeID, &throughID, &raw); err != nil {
			_ = cpRows.Close()
			return fmt.Errorf("scan checkpoint: %w", err)
		}
		var cp nodeCheckpoint
		if err := json.Unmarshal([]byte(raw), &cp); err != nil {
			_ = cpRows.Close()
			return fmt.Errorf("decode checkpoint for %q: %w", nodeID, err)
		}
		if err := s.restoreNode(nodeID, cp); err != nil {
			_ = cpRows.Close()
			return err
		}
		through[nodeID] = throughID
		l.maxAppliedID[nodeID] = throughID
	}
	if err := cpRows.Err(); err != nil {
		_ = cpRows.Close()
		return fmt.Errorf("read checkpoints: %w", err)
	}
	_ = cpRows.Close()

	rows, err := l.db.Query(`SELECT id, node_id, received_at, envelope_json FROM envelopes ORDER BY id ASC`)
	if err != nil {
		return fmt.Errorf("query envelopes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var nodeID, receivedAt, raw string
		if err := rows.Scan(&id, &nodeID, &receivedAt, &raw); err != nil {
			return fmt.Errorf("scan envelope: %w", err)
		}
		if id > l.maxAppliedID[nodeID] {
			l.maxAppliedID[nodeID] = id
		}
		if id <= through[nodeID] {
			continue
		}
		var env Envelope
		if err := json.Unmarshal([]byte(raw), &env); err != nil {
			return fmt.Errorf("decode envelope %d: %w", id, err)
		}
		_ = s.applyOnce(env, receivedAt, false)
	}
	return rows.Err()
}

func (l *sqliteLog) Append(env Envelope, receivedAt string) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	res, err := tx.Exec(
		`INSERT INTO envelopes (node_id, kind, received_at, envelope_json) VALUES (?, ?, ?, ?)`,
		env.NodeID, env.Kind, receivedAt, string(raw),
	)
	if err != nil {
		return err
	}
	newID, err := res.LastInsertId()
	if err != nil {
		return err
	}

	if l.maxRowsPerNode > 0 {
		var count int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM envelopes WHERE node_id = ?`, env.NodeID).Scan(&count); err != nil {
			return err
		}
		if count > l.maxRowsPerNode {
			prevMaxID := l.maxAppliedID[env.NodeID]
			if l.snapshotNode != nil && prevMaxID > 0 {
				if cp, ok := l.snapshotNode(env.NodeID); ok {
					cpJSON, err := json.Marshal(cp)
					if err != nil {
						return err
					}
					if _, err := tx.Exec(
						`INSERT INTO rollup_checkpoints (node_id, through_id, checkpoint_json) VALUES (?, ?, ?)
						 ON CONFLICT(node_id) DO UPDATE SET through_id = excluded.through_id, checkpoint_json = excluded.checkpoint_json`,
						env.NodeID, prevMaxID, string(cpJSON),
					); err != nil {
						return err
					}
				}
			}
			excess := count - l.maxRowsPerNode
			if _, err := tx.Exec(
				`DELETE FROM envelopes WHERE id IN (SELECT id FROM envelopes WHERE node_id = ? ORDER BY id ASC LIMIT ?)`,
				env.NodeID, excess,
			); err != nil {
				return err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return err
	}
	l.maxAppliedID[env.NodeID] = newID
	return nil
}

func (l *sqliteLog) Query(nodeID string, kinds map[string]bool, limit int) []envelopeFile {
	l.mu.Lock()
	defer l.mu.Unlock()

	var q strings.Builder
	q.WriteString(`SELECT received_at, envelope_json FROM envelopes WHERE node_id = ?`)
	args := []any{nodeID}

	if len(kinds) > 0 {
		sorted := make([]string, 0, len(kinds))
		for k := range kinds {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		placeholders := make([]string, len(sorted))
		for i, k := range sorted {
			placeholders[i] = "?"
			args = append(args, k)
		}
		q.WriteString(` AND kind IN (`)
		q.WriteString(strings.Join(placeholders, ","))
		q.WriteString(`)`)
	}
	q.WriteString(` ORDER BY id DESC`)
	if limit > 0 {
		q.WriteString(` LIMIT ?`)
		args = append(args, limit)
	}

	rows, err := l.db.Query(q.String(), args...)
	if err != nil {
		return nil
	}
	defer rows.Close()

	var out []envelopeFile
	for rows.Next() {
		var receivedAt, raw string
		if err := rows.Scan(&receivedAt, &raw); err != nil {
			continue
		}
		var env Envelope
		if json.Unmarshal([]byte(raw), &env) != nil {
			continue
		}
		out = append(out, envelopeFile{ReceivedAt: receivedAt, Envelope: env})
	}
	return out
}

func (l *sqliteLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return nil
	}
	err := l.db.Close()
	l.db = nil
	return err
}
