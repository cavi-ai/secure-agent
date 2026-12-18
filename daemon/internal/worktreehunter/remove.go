package worktreehunter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/diskusage"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
)

var (
	// ErrNotWorktree is returned for a path that is not a linked worktree
	// git lists (the main worktree included).
	ErrNotWorktree = errors.New("not a linked worktree of a repository git knows")
	// ErrNothingToPrune is returned when a repository lists no worktree
	// whose directory is gone.
	ErrNothingToPrune = errors.New("no worktree of this repository has a missing directory")
)

// NotRemovableError refuses a removal: the fresh verdict is not remove.
type NotRemovableError struct {
	Row Worktree
}

func (e *NotRemovableError) Error() string {
	return fmt.Sprintf("worktree is %s, not remove: %s", e.Row.State, strings.Join(e.Row.Reasons, "; "))
}

// removeTimeout bounds `git worktree remove`, which deletes the whole
// tree: 200,000 files take 16 s on an external disk, past gitTimeout.
const removeTimeout = 10 * time.Minute

// RemovalOptions binds a request to a reported checkout and, when supplied,
// the facts used to approve deletion of reviewed scratch files.
type RemovalOptions struct {
	ExpectedIdentity string
	Review           *RemovalReview
}

func (o RemovalOptions) validate(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("path must be absolute")
	}
	if o.Review != nil && (o.Review.Head == "" || len(o.Review.Reasons) == 0) {
		return errors.New("reviewed head and reasons are required")
	}
	return nil
}

// removalIdentity covers the registered checkout and the disk objects a
// new worktree at the same path would replace. The .git pointer timestamp
// distinguishes registrations even if the filesystem reuses their inodes.
func removalIdentity(repo string, l listed) string {
	dir, err := os.Lstat(l.Path)
	if err != nil || !dir.IsDir() {
		return ""
	}
	pointer, err := os.Lstat(filepath.Join(l.Path, ".git"))
	if err != nil || !pointer.Mode().IsRegular() {
		return ""
	}
	disk, dirOK := dir.Sys().(*syscall.Stat_t)
	gitFile, pointerOK := pointer.Sys().(*syscall.Stat_t)
	if !dirOK || !pointerOK {
		return ""
	}
	hash := sha256.New()
	fmt.Fprintf(hash, "%q %q %q %q %t %d %d %d %d %d", repo, l.Path, l.Branch, l.Head, l.Detached,
		disk.Dev, disk.Ino, gitFile.Dev, gitFile.Ino, pointer.ModTime().UnixNano())
	return hex.EncodeToString(hash.Sum(nil))
}

// Remove inspects path again now and runs `git worktree remove` (never
// --force) only when that fresh verdict is remove. The branch and every
// commit stay; git itself still refuses a tree that turned dirty in between.
// It holds the scan lock, so no scan interleaves with a removal, and it
// finishes even when ctx is canceled: a half-deleted worktree is worse than
// a late answer. Its progress shows in Removals.
func (h *Hunter) Remove(ctx context.Context, path string) (Worktree, error) {
	return h.RemoveWithOptions(ctx, path, RemovalOptions{})
}

// RemoveReviewed permanently deletes an explicitly reviewed, clean worktree
// and its ignored scratch files while retaining its branch and commits.
func (h *Hunter) RemoveReviewed(ctx context.Context, path string, review RemovalReview) (Worktree, error) {
	return h.RemoveWithOptions(ctx, path, RemovalOptions{Review: &review})
}

// RemoveWithOptions removes a freshly eligible worktree with any supplied
// identity and review constraints.
func (h *Hunter) RemoveWithOptions(ctx context.Context, path string, opts RemovalOptions) (Worktree, error) {
	if err := opts.validate(path); err != nil {
		return Worktree{}, err
	}
	job, err := h.beginRemoval(path)
	if err != nil {
		return Worktree{}, err
	}
	row, err := h.remove(context.WithoutCancel(ctx), path, job, opts)
	job.finish(row, err)
	return row, err
}

func (h *Hunter) remove(ctx context.Context, path string, p removalProgress, opts RemovalOptions) (Worktree, error) {
	defer h.lockForAction(func() { p.phase(PhaseWaiting) })()

	p.phase(PhaseChecking)
	rs, l, row, err := h.checkRemoval(ctx, path, opts)
	if err != nil {
		if errors.Is(err, ErrNotWorktree) {
			h.dropStaleLinkedRowLocked(path)
		}
		return row, err
	}
	// Measured now, not from the cache: this is the space the ledger books.
	p.phase(PhaseMeasuring)
	skip := map[string]bool{}
	for _, o := range rs.list {
		if o.Path != l.Path {
			skip[o.Path] = true
		}
	}
	u := diskusage.Dir(ctx, l.Path, skip)
	p.measured(u.Bytes, u.Files)
	if opts.Review != nil || opts.ExpectedIdentity != "" {
		rs, l, row, err = h.checkRemoval(ctx, path, opts)
	}
	row.SizeBytes, row.SizePartial = u.Bytes, u.Partial
	if err != nil {
		return row, err
	}
	p.phase(PhaseDeleting)
	if opts.ExpectedIdentity != "" {
		if err := verifyRemovalIdentity(ctx, rs.ref, l.Path, opts.ExpectedIdentity); err != nil {
			return row, err
		}
	}
	// git refuses a worktree with submodules unless forced. The fresh
	// verdict above already found the worktree and each submodule clean and
	// every submodule commit on a remote; --force skips only git's own
	// repeat of that check.
	args := []string{"worktree", "remove"}
	if row.Submodules > 0 {
		args = append(args, "--force")
	}
	if _, err := gitWithin(ctx, removeTimeout, rs.ref.Main, append(args, "--", l.Path)...); err != nil {
		if _, statErr := os.Stat(l.Path); statErr == nil {
			return row, fmt.Errorf("%w (the worktree is still on disk and registered with git)", err)
		}
		return row, err
	}
	h.st.PutAudit(store.AuditEntry{
		Action: "worktree-remove",
		Detail: fmt.Sprintf("path=%s branch=%s head=%s reason=%s", l.Path, orDetached(l.Branch), shortSHA(l.Head), strings.Join(row.Reasons, "; ")),
	})
	h.st.PutCleanup(model.CleanupEntry{
		TS: h.now(), Action: "worktree-remove", Path: l.Path, Repo: rs.ref.Main, Bytes: row.SizeBytes,
		Detail: "branch " + orDetached(l.Branch) + " kept; " + strings.Join(row.Reasons, "; "),
	})
	h.forgetSize(l.Path)
	h.dropRow(l.Path)
	return row, nil
}

func (h *Hunter) checkRemoval(ctx context.Context, path string, opts RemovalOptions) (*repoScan, listed, Worktree, error) {
	rs, l, err := h.locate(ctx, path)
	if err != nil {
		return nil, listed{}, Worktree{}, err
	}
	row := h.judge(ctx, rs, l)
	if opts.ExpectedIdentity != "" && row.RemovalIdentity != opts.ExpectedIdentity {
		return nil, listed{}, row, ErrReviewChanged
	}
	if opts.Review != nil {
		if err := validateRemovalReview(row, opts.Review); err != nil {
			return nil, listed{}, row, err
		}
	} else if row.State != StateRemove {
		return nil, listed{}, row, &NotRemovableError{Row: row}
	}
	for _, other := range rs.list {
		if other.Path != l.Path && strings.HasPrefix(other.Path, l.Path+string(filepath.Separator)) {
			return nil, listed{}, row, fmt.Errorf("%w: another registered worktree is inside this folder", ErrReviewChanged)
		}
	}
	return rs, l, row, nil
}

// Verify the registration again after inspection, just before invoking git.
func verifyRemovalIdentity(ctx context.Context, repo repoRef, path, expected string) error {
	worktrees, err := listWorktrees(ctx, repo.Main)
	if err != nil {
		return err
	}
	for _, w := range worktrees {
		if w.Path == path && removalIdentity(repo.Common, w) == expected {
			return nil
		}
	}
	return ErrReviewChanged
}

// dropRow takes a removed worktree out of the cached scan; the scan keeps
// its time, so the next report answers from it without the row.
func (h *Hunter) dropRow(path string) { h.dropFromCache(map[string]bool{path: true}, nil) }

// dropStaleLinkedRowLocked removes path from the cached scan when it is a
// linked worktree row whose git registration has disappeared, without ever
// dropping a main repository row. Callers hold the scan lock.
func (h *Hunter) dropStaleLinkedRowLocked(path string) {
	want := canonical(path)
	var matched string
	h.mu.Lock()
	if h.cached != nil {
		for _, r := range h.cached.Repos {
			for _, w := range r.Worktrees {
				if w.State != StateMain && (w.Path == path || canonical(w.Path) == want) {
					matched = w.Path
					break
				}
			}
			if matched != "" {
				break
			}
		}
	}
	h.mu.Unlock()
	if matched != "" {
		h.dropFromCache(map[string]bool{matched: true}, nil)
	}
}

// Prune runs `git worktree prune` in the repository containing repo when it
// lists at least one unlocked worktree whose directory is gone, and returns
// those paths. It takes their rows out of the cached scan.
func (h *Hunter) Prune(ctx context.Context, repo string) ([]string, error) {
	if !filepath.IsAbs(repo) {
		return nil, errors.New("path must be absolute")
	}
	defer h.lockForAction(nil)()

	ref, _, ok := resolveRepo(repo)
	if !ok {
		return nil, ErrNotRepo
	}
	list, err := listWorktrees(ctx, ref.Main)
	if err != nil {
		return nil, err
	}
	var gone []string
	for i, l := range list {
		if i == 0 || l.Bare || l.Locked {
			continue
		}
		if _, err := os.Stat(l.Path); err != nil || l.Prunable {
			gone = append(gone, l.Path)
		}
	}
	if len(gone) == 0 {
		return nil, ErrNothingToPrune
	}
	if _, err := git(ctx, ref.Main, "worktree", "prune"); err != nil {
		return nil, err
	}
	h.st.PutAudit(store.AuditEntry{
		Action: "worktree-prune",
		Detail: fmt.Sprintf("repo=%s pruned=%s", ref.Main, strings.Join(gone, ",")),
	})
	for _, p := range gone {
		h.st.PutCleanup(model.CleanupEntry{TS: h.now(), Action: "worktree-prune", Path: p, Repo: ref.Main, Detail: "directory was already gone"})
	}
	pruned := map[string]bool{}
	for _, p := range gone {
		pruned[p] = true
	}
	h.dropFromCache(pruned, nil)
	return gone, nil
}

// locate finds path among its repository's linked worktrees.
func (h *Hunter) locate(ctx context.Context, path string) (*repoScan, listed, error) {
	ref, _, ok := resolveRepo(path)
	if !ok {
		return nil, listed{}, ErrNotWorktree
	}
	rs := &repoScan{ref: ref, out: &RepoReport{Path: ref.Main}}
	h.prepareRepo(ctx, rs)
	if rs.out.Error != "" {
		return nil, listed{}, errors.New(rs.out.Error)
	}
	want := canonical(path)
	for i, l := range rs.list {
		if i > 0 && !l.Bare && canonical(l.Path) == want {
			return rs, l, nil
		}
	}
	return nil, listed{}, ErrNotWorktree
}

// judge inspects one worktree and classifies it with the current options.
func (h *Hunter) judge(ctx context.Context, rs *repoScan, l listed) Worktree {
	opts := h.Options()
	w, f := h.inspectOne(ctx, rs, false, l, h.st.WorkspaceActivity())
	classify(&w, f, h.now(), staleDuration(opts.StaleDays))
	return w
}

func orDetached(branch string) string {
	if branch == "" {
		return "(detached)"
	}
	return branch
}
