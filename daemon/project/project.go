// Package project exposes the daemon's workspace evaluator to the CLI.
package project

import (
	"context"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
)

type Provider = integrity.Provider
type Record = integrity.IntegrityRecord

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
