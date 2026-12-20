// Package project exposes the daemon's workspace evaluator to the CLI.
package project

import (
	"context"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
)

type Provider = integrity.Provider
type Record = integrity.IntegrityRecord
type Handoff = integrity.Handoff
type PullRequest = integrity.PullRequest
type PullReview = integrity.PullReview

func BindPull(ctx context.Context, repo string, number int, verified Handoff) (PullRequest, error) {
	return integrity.BindPull(ctx, repo, number, verified)
}

func InspectPull(ctx context.Context, dir string, provider *Provider, number int) (Record, string, *PullReview, error) {
	p, err := integrity.Discover(ctx, dir, provider, false)
	if err != nil {
		return Record{}, "", nil, err
	}
	record, review, err := integrity.InspectPull(ctx, p, number)
	if err != nil {
		return Record{}, "", nil, err
	}
	return record, p.Root, &review, nil
}

func NormalizeNotice(body []byte) ([]byte, error) { return integrity.NormalizeNotice(body) }
func ValidSession(id string) bool                 { return integrity.ValidSession(id) }
func VerifyCurrent(body []byte, path, worktree, session, head string, minimum int) (Handoff, error) {
	return integrity.VerifyCurrent(body, path, worktree, session, head, minimum)
}

func Inspect(ctx context.Context, dir, base string, provider *Provider, claims, enroll bool) (Record, string, error) {
	p, err := integrity.Discover(ctx, dir, provider, claims)
	if err != nil {
		return Record{}, "", err
	}
	r, err := integrity.Inspect(ctx, p, base)
	if err == nil && enroll {
		err = integrity.Enroll(p)
	}
	return r, p.Root, err
}
