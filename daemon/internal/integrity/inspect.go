package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func PolicyPath() string {
	if path := os.Getenv("SECURE_AGENT_INTEGRITY_POLICY"); path != "" {
		return path
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "secure-agent", "integrity.json")
}

// Discover scopes enrollment to the containing checkout, including linked
// worktrees. Never derive a network address from checkout configuration.
func Discover(ctx context.Context, dir string, provider *Provider, claims bool) (Policy, error) {
	if provider != nil && !provider.valid() {
		return Policy{}, errors.New("invalid CI provider, repository, or check selection")
	}
	b, err := git(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return Policy{}, errors.New("no Git checkout found")
	}
	root, err := filepath.EvalSymlinks(strings.TrimSuffix(string(b), "\n"))
	if err != nil || !filepath.IsAbs(root) || root == "/" {
		return Policy{}, errCapture
	}
	id := digest(root)[:16]
	name := filepath.Base(root)
	if !label.MatchString(name) {
		name = "project-" + id
	}
	p := Policy{Root: root, Project: name, Worktree: id, Observe: true, CI: provider, Claims: claims}
	settings, err := json.Marshal(p)
	if err != nil {
		return Policy{}, err
	}
	p.ID = "observe-" + digest(string(settings))[:16]
	return p, nil
}

// Enroll is deliberately create-only. Never replace a signed policy.
func Enroll(p Policy) error {
	path := PolicyPath()
	if os.Getenv("SECURE_AGENT_INTEGRITY_POLICY") == "" && filepath.IsAbs(path) && !strings.HasPrefix(path, p.Root+"/") {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || parent != filepath.Dir(path) || strings.HasPrefix(path, p.Root+"/") {
		return errors.New("policy requires a canonical directory outside the checkout")
	}
	body, err := json.MarshalIndent([]Policy{p}, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errors.New("cannot create enrollment file, existing policies are preserved")
	}
	_, err = f.Write(append(body, '\n'))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

func Inspect(ctx context.Context, p Policy, base string) (IntegrityRecord, error) {
	return inspect(ctx, p, base, nil)
}

func inspect(ctx context.Context, p Policy, base string, review *PullReview) (IntegrityRecord, error) {
	p.names = make(map[string]string)
	if base != "" {
		rev, err := git(ctx, p.Root, "rev-parse", "--verify", "--end-of-options", base+"^{commit}")
		if err != nil {
			return IntegrityRecord{}, errors.New("base commit unavailable")
		}
		// A branch behind main did not delete files introduced upstream.
		tip := "HEAD"
		if review != nil {
			tip = review.Head
		}
		ancestor, err := git(ctx, p.Root, "merge-base", tip, strings.TrimSpace(string(rev)))
		if err != nil {
			return IntegrityRecord{}, errors.New("no common base commit")
		}
		p.base = strings.TrimSpace(string(ancestor))
	}
	s, err := capture(ctx, p)
	if err != nil {
		return IntegrityRecord{}, errCapture
	}
	if p.base == "" {
		p.base = s.Head
	}
	if review != nil && (!s.clean() || s.Head != review.Head) {
		return IntegrityRecord{}, errors.New("review requires a clean checkout of the exact GitHub pull request head")
	}
	state := State{Base: Snapshot{Head: p.base}, Current: s}
	now := time.Now().UTC()
	if p.CI != nil {
		state.Hosted = p.CI.fetch(ctx, s, now)
		if review != nil {
			if err := review.collect(ctx, *p.CI, state.Hosted); err != nil {
				return IntegrityRecord{}, err
			}
		}
		next, err := scan(ctx, p)
		if err != nil || next.Digest != s.Digest {
			return IntegrityRecord{}, errors.New("checkout changed while reading CI")
		}
	}
	r := evaluate(p, state, s.Digest, now)
	r.LocalPaths = p.names
	r.Observed = now
	r.Revision = 1
	return r, nil
}
