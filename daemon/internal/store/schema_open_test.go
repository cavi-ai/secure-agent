package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultSchemaNullIncidentRemainsUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	s, err := Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO incidents(id,status,report_json) VALUES ('corrupt',NULL,'{"id":"corrupt"}')`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, _, err := s.IncidentStatus("corrupt"); err == nil {
		t.Fatal("corrupt current-schema workflow became readable")
	}
}

func schemaFixture(t *testing.T, schema string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "other.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return path
}

// A store stamped with another schema version is kept under a new name,
// unchanged, and a new store begins.
func TestOpenKeepsAStoreWithAnotherSchemaVersion(t *testing.T) {
	for _, version := range []int{0, 1, 2, 3, 5, 2147483647} {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			path := schemaFixture(t, fmt.Sprintf(`CREATE TABLE events (id INTEGER PRIMARY KEY, kind INT, ts TEXT, pid INT, exe_path TEXT, path TEXT, remote_host TEXT, remote_port INT, detail TEXT);
		INSERT INTO events VALUES (1,8,'2026-10-07T00:00:00Z',42,'agent','/file','',0,'preserved'); PRAGMA user_version=%d`, version))
			s, err := Open(path, "")
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var stamped, events int
			if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&stamped); err != nil || stamped != schemaVersion {
				t.Fatalf("new store version = %d, %v", stamped, err)
			}
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&events); err != nil || events != 0 {
				t.Fatalf("new store holds %d earlier events, %v", events, err)
			}
			kept, err := filepath.Glob(path + ".schema-*Z")
			if err != nil || len(kept) != 1 {
				t.Fatalf("kept stores = %v, %v", kept, err)
			}
			assertStoreUnchanged(t, kept[0], version)
		})
	}
}

func TestOpenKeepsDatabaseInPlaceWhileReaderPinsWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	db, err := sql.Open("sqlite", path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const version = schemaVersion + 1
	if _, err := db.Exec(fmt.Sprintf(`CREATE TABLE events (id INTEGER PRIMARY KEY, detail TEXT); PRAGMA user_version=%d`, version)); err != nil {
		t.Fatal(err)
	}
	reader, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var count int
	if err := reader.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO events VALUES (1, 'preserved')`); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if s, err := Open(path, ""); err == nil {
		s.Close()
		t.Fatal("opened a new store while the earlier store was in use")
	}
	if current, err := os.Stat(path); err != nil || !os.SameFile(original, current) {
		t.Fatalf("blocked rotation moved the active database: %v", err)
	}
	if kept, err := filepath.Glob(path + ".schema-*"); err != nil || len(kept) != 0 {
		t.Fatalf("blocked rotation created archive files: %v, %v", kept, err)
	}

	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	kept, err := filepath.Glob(path + ".schema-*")
	if err != nil || len(kept) != 1 {
		t.Fatalf("archive files = %v, %v; want one standalone database", kept, err)
	}
	assertStoreUnchanged(t, kept[0], version)
}

// A database stamped with the current version whose tables do not fit the
// schema is refused and left as it was.
func TestOpenRefusesAMismatchedLayout(t *testing.T) {
	path := schemaFixture(t, fmt.Sprintf(`CREATE TABLE events (id INTEGER PRIMARY KEY, kind INT, ts TEXT, pid INT, detail TEXT);
		INSERT INTO events VALUES (1,8,'2026-10-07T00:00:00Z',42,'preserved'); PRAGMA user_version=%d`, schemaVersion))
	if s, err := Open(path, ""); err == nil {
		s.Close()
		t.Fatal("mismatched layout accepted")
	}
	assertStoreUnchanged(t, path, schemaVersion)
}

func assertStoreUnchanged(t *testing.T, path string, version int) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var actualVersion, tables int
	var detail string
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&actualVersion); err != nil || actualVersion != version {
		t.Fatalf("rejection changed version: %d, %v", actualVersion, err)
	}
	if err := db.QueryRow(`SELECT detail FROM events WHERE id=1`).Scan(&detail); err != nil || detail != "preserved" {
		t.Fatalf("rejection changed an existing row: %q, %v", detail, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='flags'`).Scan(&tables); err != nil || tables != 0 {
		t.Fatalf("rejection created a partial schema: %d, %v", tables, err)
	}
}
