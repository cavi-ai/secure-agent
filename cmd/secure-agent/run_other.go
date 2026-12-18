//go:build !darwin

package main

import (
	"fmt"
	"io"

	"github.com/cavi-ai/secure-agent/internal/sandbox"
)

func execSandboxed(_ sandbox.Config, _ string, _ []string, _ []string, _ io.Reader, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "run: --sandbox currently requires macOS sandbox-exec; refusing to run unsandboxed")
	return 1
}
