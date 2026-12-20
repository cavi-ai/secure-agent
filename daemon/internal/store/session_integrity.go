package store

import (
	"context"
	"database/sql"
	"errors"
)

// Retain previous decisions with their original evidence. The session is the
// retention boundary, including rekeys that discard a provisional identity.
const integritySchema = `CREATE TABLE IF NOT EXISTS session_integrity (
 session_id TEXT NOT NULL, worktree TEXT NOT NULL, revision INTEGER NOT NULL,
 evidence BLOB NOT NULL, PRIMARY KEY(session_id,worktree,revision)
);
CREATE TRIGGER IF NOT EXISTS integrity_delete AFTER DELETE ON sessions BEGIN
 DELETE FROM session_integrity WHERE session_id=OLD.id;
END;
CREATE TRIGGER IF NOT EXISTS integrity_move AFTER UPDATE OF id ON sessions BEGIN
 UPDATE session_integrity SET session_id=NEW.id WHERE session_id=OLD.id;
END;`

func (s *Store) LoadIntegrity(ctx context.Context, id, worktree string) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, `SELECT evidence FROM session_integrity WHERE session_id=? AND worktree=? ORDER BY revision DESC LIMIT 1`, id, worktree).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return b, err
}

func (s *Store) SaveIntegrity(ctx context.Context, id, worktree string, revision int, evidence []byte) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() { s.noteWrite("session integrity", err) }()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT INTO session_integrity SELECT id,?,?,? FROM sessions WHERE id=?`, worktree, revision, evidence, id)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return errors.New("integrity session missing")
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM session_integrity WHERE session_id=? AND worktree=? AND revision<=?`, id, worktree, revision-32); err != nil {
		return err
	}
	return tx.Commit()
}
