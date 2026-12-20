// Package integrity relates an observed workspace to independent CI results.
package integrity

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

type Snapshot struct {
	Signals   []Signal          `json:"signals,omitempty"`
	Limited   bool              `json:"limited,omitempty"`
	Head      string            `json:"head"`
	Digest    string            `json:"digest"`
	Staged    int               `json:"staged"`
	Unstaged  int               `json:"unstaged"`
	Untracked int               `json:"untracked"`
	Protected map[string]string `json:"protected"`
}

func (s Snapshot) clean() bool {
	return s.Head != "" && s.Staged+s.Unstaged+s.Untracked == 0
}

func digest(data string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(data))) }

var errCapture = errors.New("project snapshot incomplete")

// Avoid status, diff and hash-object: they can run checkout-defined filters.
func git(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-optional-locks", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "core.untrackedCache=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_NO_LAZY_FETCH=1", "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0"}
	// Honor the user's global ignore list when discovering untracked files.
	// In particular, editor configuration may contain local credentials.
	if slices.Contains(args, "--exclude-standard") {
		if home, err := os.UserHomeDir(); err == nil {
			cmd.Env = append(cmd.Env, "HOME="+home)
		}
		if xdg := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(xdg) {
			cmd.Env = append(cmd.Env, "XDG_CONFIG_HOME="+xdg)
		}
	} else {
		cmd.Env = append(cmd.Env, "GIT_CONFIG_GLOBAL=/dev/null")
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(out, limit+1))
	if err != nil || len(data) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, errCapture
	}
	return data, cmd.Wait()
}

// Match a file against Git's blob identifier without invoking clean filters.
// The separate SHA-256 manifest includes the index and untracked state.
func fileID(ctx context.Context, root *os.Root, name string, remaining *int64, sha256Repo bool, content *bytes.Buffer) (string, error) {
	st, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return "missing", nil
	}
	if err != nil || !st.Mode().IsRegular() || st.Size() > *remaining || ctx.Err() != nil {
		return "", errCapture
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(actual, st) {
		return "", errCapture
	}
	var h hash.Hash = sha1.New()
	if sha256Repo {
		h = sha256.New()
	}
	fmt.Fprintf(h, "blob %d\x00", st.Size())
	var dst io.Writer = h
	if codeFile.MatchString(name) {
		if st.Size() <= 1<<20 {
			dst = io.MultiWriter(h, content)
		} else {
			content.WriteByte(0)
		}
	}
	n, err := io.Copy(dst, io.LimitReader(f, st.Size()+1))
	if err != nil || n != st.Size() {
		return "", errCapture
	}
	*remaining -= n
	mode := "100644"
	if st.Mode()&0100 != 0 {
		mode = "100755"
	}
	return mode + " " + hex.EncodeToString(h.Sum(nil)), nil
}

func capture(parent context.Context, p Policy) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	first, err := scan(ctx, p)
	if err != nil {
		return Snapshot{}, err
	}
	second, err := scan(ctx, p)
	if err != nil || first.Digest != second.Digest {
		return Snapshot{}, errCapture
	}
	return first, nil
}

func scan(ctx context.Context, p Policy) (Snapshot, error) {
	var s Snapshot
	head, err := git(ctx, p.Root, "rev-parse", "--show-toplevel", "HEAD")
	if err != nil {
		return s, err
	}
	rootName, rev, ok := strings.Cut(strings.TrimSuffix(string(head), "\n"), "\n")
	if !ok || rootName != p.Root || !commitID.MatchString(rev) {
		return s, errCapture
	}
	s.Head = rev
	base, err := readTree(ctx, p.Root, rev)
	if err != nil {
		return s, err
	}
	changes := comparison{base: maps.Clone(base)}
	if p.base != "" && p.base != rev {
		changes.base, err = readTree(ctx, p.Root, p.base)
		if err != nil {
			return s, err
		}
	}
	return scanIndex(ctx, p, s, base, &changes)
}

func readTree(ctx context.Context, dir, rev string) (map[string]string, error) {
	if !commitID.MatchString(rev) {
		return nil, errCapture
	}
	tree, err := git(ctx, dir, "ls-tree", "-rz", rev)
	if err != nil {
		return nil, err
	}
	base := map[string]string{}
	for row := range bytes.SplitSeq(tree, []byte{0}) {
		if len(row) == 0 {
			continue
		}
		info, name, ok := strings.Cut(string(row), "\t")
		if !ok || !strings.Contains(info, " blob ") {
			return nil, errCapture
		}
		base[name] = strings.Replace(info, " blob ", " ", 1)
	}
	return base, nil
}

func scanIndex(ctx context.Context, p Policy, s Snapshot, base map[string]string, changes *comparison) (Snapshot, error) {
	rev := s.Head
	var content bytes.Buffer
	index, err := git(ctx, p.Root, "ls-files", "--stage", "-z")
	if err != nil {
		return s, err
	}
	extra, err := git(ctx, p.Root, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return s, err
	}
	r, err := os.OpenRoot(p.Root)
	if err != nil {
		return s, err
	}
	defer r.Close()
	manifest := sha256.New()
	fmt.Fprintf(manifest, "%s\x00%s\x00%s\x00", rev, index, extra)
	remaining := int64(256 << 20)
	files := map[string]string{}
	for _, listing := range []struct {
		data    []byte
		tracked bool
	}{{index, true}, {extra, false}} {
		for entry := range bytes.SplitSeq(listing.data, []byte{0}) {
			if len(entry) == 0 {
				continue
			}
			name := string(entry)
			var staged string
			if listing.tracked {
				info, path, ok := strings.Cut(name, "\t")
				if !ok || !strings.HasSuffix(info, " 0") {
					return s, errCapture
				}
				name = path
				staged = strings.TrimSuffix(info, " 0")
				if base[name] != staged {
					s.Staged++
				}
				delete(base, name)
			} else {
				s.Untracked++
			}
			if len(files) >= 50000 || !filepath.IsLocal(name) {
				return s, errCapture
			}
			content.Reset()
			id, err := fileID(ctx, r, name, &remaining, len(rev) == 64, &content)
			if err != nil {
				return s, err
			}
			if listing.tracked && id != staged {
				s.Unstaged++
			}
			files[name] = id
			changes.compare(ctx, p, name, id, content.Bytes())
			fmt.Fprintf(manifest, "%s\x00%s\x00", name, id)
		}
	}
	s.Staged += len(base)
	for _, name := range slices.Sorted(maps.Keys(changes.base)) {
		changes.compare(ctx, p, name, "missing", nil)
	}
	changes.finish(&s)
	s.Protected = map[string]string{}
	for _, name := range p.Protected {
		value, ok := files[name]
		if !ok {
			// A protected input hidden by ignore rules cannot be verified.
			if _, err := r.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				return s, errCapture
			}
		}
		s.Protected[digest(name)] = value
	}
	s.Digest = hex.EncodeToString(manifest.Sum(nil))
	return s, nil
}
