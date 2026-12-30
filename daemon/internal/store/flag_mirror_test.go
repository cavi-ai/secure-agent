package store

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/internal/mirrorchain"
)

func TestFlagMirrorsHaveIndependentRotationLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	small, err := openFlagMirror(filepath.Join(dir, "small.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer small.close()
	small.rotateBytes = 1
	standard, err := openFlagMirror(filepath.Join(dir, "standard.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer standard.close()
	for _, mirror := range []*flagMirror{small, standard} {
		for _, id := range []string{"first", "second", "third"} {
			if err := mirror.append(model.Flag{ID: id}); err != nil {
				t.Fatal(err)
			}
		}
	}
	assertMirrorIDs(t, small.path, "third")
	assertMirrorIDs(t, small.path+".1", "second")
	assertMirrorIDs(t, standard.path, "first", "second", "third")
	if _, err := os.Stat(standard.path + ".1"); !os.IsNotExist(err) {
		t.Fatalf("another mirror's limit caused rotation: %v", err)
	}
	for _, path := range []string{small.path, small.path + ".1", standard.path} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mirror permissions = %o, want 600", info.Mode().Perm())
		}
	}
}

func assertMirrorIDs(t *testing.T, path string, want ...string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	for _, id := range want {
		var flag model.Flag
		if err := decoder.Decode(&flag); err != nil {
			t.Fatal(err)
		}
		if flag.ID != id {
			t.Fatalf("mirror flag = %q, want %q", flag.ID, id)
		}
	}
	var extra model.Flag
	if err := decoder.Decode(&extra); err != io.EOF {
		t.Fatalf("unexpected extra mirror record: %+v, error: %v", extra, err)
	}
}

func TestFlagMirrorReopensWithUnsealedOrIncompleteData(t *testing.T) {
	t.Parallel()
	sealed, _, err := mirrorchain.SealLine([]byte(`{"id":"before"}`), mirrorchain.Genesis)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"unsealed", []byte("{\"id\":\"before\"}\n")},
		{"missing newline", sealed},
		{"partial record", []byte(`{"id":"before"`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "events.jsonl")
			if err := os.WriteFile(path, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			previous := []byte("previous rotation\n")
			if err := os.WriteFile(path+".1", previous, 0o600); err != nil {
				t.Fatal(err)
			}
			mirror, err := openFlagMirror(path)
			if err != nil {
				t.Fatal(err)
			}
			defer mirror.close()
			if err := mirror.append(model.Flag{ID: "after"}); err != nil {
				t.Fatal(err)
			}
			if result, err := VerifyFlagMirror(path); err != nil || !result.Valid || result.Entries != 1 {
				t.Fatalf("new segment: %+v, %v", result, err)
			}
			assertMirrorIDs(t, path, "after")
			archives, err := filepath.Glob(path + ".unverified-*")
			if err != nil || len(archives) != 1 {
				t.Fatalf("preserved archives: %v, %v", archives, err)
			}
			if original, err := os.ReadFile(archives[0]); err != nil || !bytes.Equal(original, tc.data) {
				t.Fatalf("original mirror was not preserved: %v", err)
			}
			if original, err := os.ReadFile(path + ".1"); err != nil || !bytes.Equal(original, previous) {
				t.Fatalf("previous rotation was not preserved: %v", err)
			}
		})
	}
}

func TestFlagMirrorHashChainAndTamperDetection(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")

	m, err := openFlagMirror(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"f1", "f2", "f3"} {
		if err := m.append(model.Flag{ID: id, Rule: "proxy-secret-leak", Severity: 3}); err != nil {
			t.Fatal(err)
		}
	}
	m.close()

	// Reopen and append f4 to verify chain continuity across restarts.
	m2, err := openFlagMirror(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := m2.append(model.Flag{ID: "f4", Rule: "proxy-secret-leak", Severity: 3}); err != nil {
		t.Fatal(err)
	}
	m2.close()

	res, err := VerifyFlagMirror(path)
	if err != nil {
		t.Fatalf("VerifyFlagMirror valid file: %v", err)
	}
	if !res.Valid || res.Entries != 4 || res.HeadSHA256 == "" {
		t.Fatalf("unexpected valid result: %+v", res)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}

	writeLines := func(name string, ls []string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("modified middle line", func(t *testing.T) {
		edited := append([]string(nil), lines...)
		edited[1] = strings.Replace(edited[1], `"f2"`, `"fx"`, 1)
		p := writeLines("mod-mid.jsonl", edited)
		r, err := VerifyFlagMirror(p)
		if err == nil || r.Valid || r.FailedLine != 2 {
			t.Fatalf("expected failure on line 2, got res=%+v err=%v", r, err)
		}
	})

	t.Run("modified last line", func(t *testing.T) {
		edited := append([]string(nil), lines...)
		edited[3] = strings.Replace(edited[3], `"f4"`, `"fy"`, 1)
		p := writeLines("mod-last.jsonl", edited)
		r, err := VerifyFlagMirror(p)
		if err == nil || r.Valid || r.FailedLine != 4 {
			t.Fatalf("expected failure on line 4, got res=%+v err=%v", r, err)
		}
	})

	t.Run("deleted head line", func(t *testing.T) {
		p := writeLines("del-head.jsonl", lines[1:])
		r, err := VerifyFlagMirror(p)
		if err == nil || r.Valid || r.FailedLine != 1 {
			t.Fatalf("expected failure on line 1, got res=%+v err=%v", r, err)
		}
	})

	t.Run("deleted middle line", func(t *testing.T) {
		deleted := []string{lines[0], lines[2], lines[3]}
		p := writeLines("del-mid.jsonl", deleted)
		r, err := VerifyFlagMirror(p)
		if err == nil || r.Valid || r.FailedLine != 2 {
			t.Fatalf("expected failure on line 2, got res=%+v err=%v", r, err)
		}
	})

	t.Run("reordered lines", func(t *testing.T) {
		swapped := []string{lines[0], lines[2], lines[1], lines[3]}
		p := writeLines("swap.jsonl", swapped)
		r, err := VerifyFlagMirror(p)
		if err == nil || r.Valid || r.FailedLine != 2 {
			t.Fatalf("expected failure on line 2, got res=%+v err=%v", r, err)
		}
	})

	t.Run("rotated files verify independently", func(t *testing.T) {
		rotPath := filepath.Join(dir, "rot.jsonl")
		rm, err := openFlagMirror(rotPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rm.close()
		rm.rotateBytes = 1
		for _, id := range []string{"r1", "r2", "r3"} {
			if err := rm.append(model.Flag{ID: id, Rule: "proxy-secret-leak", Severity: 2}); err != nil {
				t.Fatal(err)
			}
		}
		for _, p := range []string{rotPath, rotPath + ".1"} {
			r, err := VerifyFlagMirror(p)
			if err != nil || !r.Valid || r.Entries == 0 {
				t.Fatalf("VerifyFlagMirror(%s) = %+v, err=%v", p, r, err)
			}
		}
	})
}
