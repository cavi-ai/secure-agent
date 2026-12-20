// Package project exposes the daemon's workspace evaluator to the CLI.
package project

import (
	"context"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
)

type Provider = integrity.Provider
type Record = integrity.IntegrityRecord
type Handoff = integrity.Handoff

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
