package store

import (
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var updateSchemaGolden = flag.Bool("update-schema-golden", false, "rewrite testdata/schema.golden")

// schemaShape lists every table's columns (name, type, not null, default)
// and every named index's definition, sorted, so two databases compare by
// value.
func schemaShape(t *testing.T, db *sql.DB) string {
	t.Helper()
	var out []string
	rows, err := db.Query(`SELECT type, name, COALESCE(sql,'') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND type IN ('table','index') ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	type object struct{ kind, name, sql string }
	var objects []object
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.kind, &o.name, &o.sql); err != nil {
			t.Fatal(err)
		}
		objects = append(objects, o)
	}
	rows.Close()
	for _, o := range objects {
		if o.kind == "index" {
			out = append(out, "index "+o.name+": "+strings.Join(strings.Fields(o.sql), " "))
			continue
		}
		cols, err := db.Query(`SELECT name, type, "notnull", COALESCE(dflt_value,'') FROM pragma_table_info(?)`, o.name)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for cols.Next() {
			var name, typ, def string
			var notNull int
			if err := cols.Scan(&name, &typ, &notNull, &def); err != nil {
				t.Fatal(err)
			}
			names = append(names, fmt.Sprintf("%s %s notnull=%d default=%s", name, strings.ToUpper(typ), notNull, def))
		}
		cols.Close()
		sort.Strings(names)
		out = append(out, "table "+o.name+": "+strings.Join(names, "; "))
	}
	return strings.Join(out, "\n") + "\n"
}

// The schema a fresh database gets is pinned, so restructuring the schema
// code is checked against it.
func TestFreshSchemaMatchesGolden(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "events.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got := schemaShape(t, s.db)
	golden := filepath.Join("testdata", "schema.golden")
	if *updateSchemaGolden {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("fresh schema differs from %s (rerun with -update-schema-golden only for an intended change)", golden)
	}
}
