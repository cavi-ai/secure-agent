package worktreehunter

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/safefile"
)

// globalDirs are home-relative globs where agent apps keep worktrees outside
// the repository. Each match is a worktree whose .git file names its repo.
// A missing directory costs one failed stat.
var globalDirs = []string{
	".codex/worktrees/*/*",              // Codex app: <hash>/<repo>
	".grok/build-desktop/worktrees/*/*", // Grok Build desktop: <repo>/<id>
	".grok/worktrees/*/*",               // Grok Build: <repo>/<id>
	".cursor/worktrees/*/*",             // Cursor (legacy): <repo>/<id>
	".claude/worktrees/*",               // Claude Code (home-level)
	"conductor/workspaces/*/*",          // Conductor: <repo>/<name>
}

// repoContainers are repo-relative directories agents create worktrees in.
var repoContainers = []string{
	".worktrees",
	"worktrees",
	".claude/worktrees",
	".claude/.worktrees",
	".codex/worktrees",
	".grok/worktrees",
	".cursor/worktrees",
}

// rootScanDepth bounds the walk under a configured scan root.
const rootScanDepth = 3

// repoRef identifies one repository by its common git directory.
type repoRef struct {
	// Common is the shared git dir (<main>/.git, or the bare repo dir).
	Common string
	// Main is the main worktree, or the bare repo dir.
	Main string
	Bare bool
}

// orphanDir is a directory that claims to be a worktree (its .git file
// names an admin entry) while git no longer knows it: the entry is gone, so
// `git worktree` cannot remove it and its files are the only copy.
type orphanDir struct {
	Path string
	// Main is the repository the dead gitdir pointed into, when the path
	// has the <main>/.git/worktrees/<name> shape.
	Main string
	// Name is the admin entry the dead gitdir named (<name> above).
	Name string
}

// resolveRepo walks up from dir to the nearest .git entry, the way git
// does, and names the repository it belongs to. A .git file whose gitdir no
// longer exists yields an orphan instead.
func resolveRepo(dir string) (ref repoRef, orphan *orphanDir, ok bool) {
	if !filepath.IsAbs(dir) {
		return repoRef{}, nil, false
	}
	dir = filepath.Clean(dir)
	for {
		dotGit := filepath.Join(dir, ".git")
		st, err := lstatGitEntry(dir)
		if err == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFDIR {
				if !isGitDirectory(dotGit) {
					return repoRef{}, nil, false
				}
				return repoRef{Common: canonical(dotGit), Main: canonical(dir)}, nil, true
			}
			return resolveGitFile(dir)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return repoRef{}, nil, false
		}
		if isBareRepo(dir) {
			c := canonical(dir)
			return repoRef{Common: c, Main: c, Bare: true}, nil, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return repoRef{}, nil, false
		}
		dir = parent
	}
}

// lstatGitEntry stats dir's .git entry through a descriptor on dir, without
// following a link at that entry.
func lstatGitEntry(dir string) (unix.Stat_t, error) {
	var st unix.Stat_t
	parent, err := safefile.OpenLookupDir(dir)
	if err != nil {
		return st, err
	}
	defer unix.Close(parent)
	err = unix.Fstatat(parent, ".git", &st, unix.AT_SYMLINK_NOFOLLOW)
	return st, err
}

// resolveGitFile follows a worktree's (or submodule's) .git file.
func resolveGitFile(dir string) (repoRef, *orphanDir, bool) {
	data, err := readGitPointer(dir, ".git")
	if err != nil {
		return repoRef{}, nil, false
	}
	gitdir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
	if !ok {
		return repoRef{}, nil, false
	}
	gitdir = strings.TrimSpace(gitdir)
	if gitdir == "" {
		return repoRef{}, nil, false
	}
	if !filepath.IsAbs(gitdir) {
		gitdir = filepath.Join(dir, gitdir)
	}
	admin, err := safefile.OpenLookupDir(gitdir)
	if errors.Is(err, fs.ErrNotExist) {
		return repoRef{}, &orphanDir{Path: canonical(dir), Main: mainFromAdminDir(gitdir), Name: filepath.Base(filepath.Clean(gitdir))}, false
	}
	if err != nil {
		return repoRef{}, nil, false
	}
	defer unix.Close(admin)
	common := gitdir
	if c, err := readGitPointerAt(admin, "commondir"); err == nil {
		common = strings.TrimSpace(string(c))
		if common == "" {
			return repoRef{}, nil, false
		}
		if !filepath.IsAbs(common) {
			common = filepath.Join(gitdir, common)
		}
		if !isGitDirectory(common) {
			return repoRef{}, nil, false
		}
	} else if !errors.Is(err, fs.ErrNotExist) || !hasGitMetadata(admin) {
		return repoRef{}, nil, false
	}
	common = canonical(common)
	if filepath.Base(common) == ".git" {
		return repoRef{Common: common, Main: filepath.Dir(common)}, nil, true
	}
	// A submodule (.git/modules/<name>) or a worktree of a bare repo.
	return repoRef{Common: common, Main: common, Bare: true}, nil, true
}

func readGitPointer(dir, name string) ([]byte, error) {
	parent, err := safefile.OpenLookupDir(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(parent)
	return readGitPointerAt(parent, name)
}

// Git pointer files contain a single local path. Bound the read independently
// of the reported size of the already opened, regular file.
func readGitPointerAt(parent int, name string) ([]byte, error) {
	const maxPointerBytes = 8192
	f, err := safefile.OpenRegularNoFollowAt(parent, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxPointerBytes {
		return nil, fs.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPointerBytes+1))
	if len(data) > maxPointerBytes {
		return nil, fs.ErrInvalid
	}
	return data, err
}

// mainFromAdminDir maps <main>/.git/worktrees/<name> to <main>.
func mainFromAdminDir(gitdir string) string {
	gitdir = filepath.Clean(gitdir)
	wt := filepath.Dir(gitdir)
	if filepath.Base(wt) != "worktrees" || filepath.Base(filepath.Dir(wt)) != ".git" {
		return ""
	}
	return canonical(filepath.Dir(filepath.Dir(wt)))
}

// isBareRepo reports whether dir itself is a bare repository (HEAD, objects
// and refs at its top level, named *.git). A checkout's own .git directory
// is not one: the walk continues to the checkout above it.
func isBareRepo(dir string) bool {
	if filepath.Base(dir) == ".git" || filepath.Ext(dir) != ".git" {
		return false
	}
	return isGitDirectory(dir)
}

// isGitDirectory checks the common repository metadata before discovery
// accepts it. Repository selectors may point to bare repos and submodules.
func isGitDirectory(dir string) bool {
	parent, err := safefile.OpenLookupDir(dir)
	if err != nil {
		return false
	}
	defer unix.Close(parent)
	return hasGitMetadata(parent)
}

func hasGitMetadata(parent int) bool {
	var head unix.Stat_t
	if err := unix.Fstatat(parent, "HEAD", &head, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	switch head.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		var target [8192]byte
		n, err := unix.Readlinkat(parent, "HEAD", target[:])
		if err != nil || n == len(target) {
			return false
		}
		ref := string(target[:n])
		if !strings.HasPrefix(ref, "refs/") || !filepath.IsLocal(ref) {
			return false
		}
	default:
		return false
	}
	// Validate fixed entries of the same directory. Git permits external storage links.
	for _, name := range []string{"objects", "refs"} {
		var storage unix.Stat_t
		if err := unix.Fstatat(parent, name, &storage, 0); err != nil || storage.Mode&unix.S_IFMT != unix.S_IFDIR {
			return false
		}
	}
	return true
}

// canonical resolves symlinks so the same repo found through /var and
// /private/var dedupes; a path that no longer resolves stays as given.
func canonical(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return filepath.Clean(p)
}

// found is one repository the discovery pass turned up.
type found struct {
	Ref    repoRef
	Source string
}

// discovery is the result of one discovery pass.
type discovery struct {
	Repos   []found
	Orphans []orphanDir
}

// discoverInput is everything discovery reads besides the filesystem.
type discoverInput struct {
	Home       string
	Roots      []string
	Saved      []model.WorktreeRepo
	Workspaces []model.WorkspaceActivity
}

// discover turns every seed into a repository: saved repos, agent session
// workspaces, the global agent worktree directories and configured scan
// roots; then each repo's worktree containers, which can name further repos
// and orphans. Hidden saved repos are dropped wherever they are found.
func discover(ctx context.Context, in discoverInput) discovery {
	var d discovery
	seen := map[string]int{} // common dir -> index in d.Repos
	hidden := map[string]bool{}
	orphanSeen := map[string]bool{}
	add := func(dir, source string) {
		ref, orphan, ok := resolveRepo(dir)
		if orphan != nil && !orphanSeen[orphan.Path] {
			orphanSeen[orphan.Path] = true
			d.Orphans = append(d.Orphans, *orphan)
		}
		if !ok || hidden[ref.Main] {
			return
		}
		if _, dup := seen[ref.Common]; dup {
			return
		}
		seen[ref.Common] = len(d.Repos)
		d.Repos = append(d.Repos, found{Ref: ref, Source: source})
	}

	for _, r := range in.Saved {
		if r.Hidden {
			hidden[canonical(r.Path)] = true
		}
	}
	for _, r := range in.Saved {
		if !r.Hidden {
			add(r.Path, r.Source)
		}
	}
	for _, w := range in.Workspaces {
		if ctx.Err() != nil {
			return d
		}
		add(w.Workspace, model.RepoSourceSession)
	}
	if in.Home != "" {
		for _, pattern := range globalDirs {
			matches, _ := filepath.Glob(filepath.Join(in.Home, pattern))
			for _, m := range matches {
				add(m, model.RepoSourceScan)
			}
		}
	}
	for _, root := range in.Roots {
		for _, repo := range walkRoot(ctx, root, rootScanDepth) {
			add(repo, model.RepoSourceRoot)
		}
	}
	// Containers of every repo found so far; a container can hold worktrees
	// of other repositories and orphans. One level: repos found here do not
	// get their containers scanned again in this pass.
	for _, f := range append([]found(nil), d.Repos...) {
		if f.Ref.Bare {
			continue
		}
		for _, c := range repoContainers {
			matches, _ := filepath.Glob(filepath.Join(f.Ref.Main, c, "*"))
			for _, m := range matches {
				if st, err := os.Stat(m); err == nil && st.IsDir() {
					add(m, model.RepoSourceScan)
				}
			}
		}
	}
	return d
}

// walkRoot finds repositories under root down to depth levels, without
// descending into a repository or into node_modules/vendor trees.
func walkRoot(ctx context.Context, root string, depth int) []string {
	var out []string
	var walk func(dir string, level int)
	walk = func(dir string, level int) {
		if ctx.Err() != nil {
			return
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			out = append(out, dir)
			return
		}
		if level == depth {
			return
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			if !e.IsDir() || strings.HasPrefix(name, ".") || name == "node_modules" || name == "vendor" {
				continue
			}
			walk(filepath.Join(dir, name), level+1)
		}
	}
	walk(filepath.Clean(root), 0)
	return out
}
