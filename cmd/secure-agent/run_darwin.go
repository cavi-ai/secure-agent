//go:build darwin

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"

	"github.com/cavi-ai/secure-agent/internal/sandbox"
)

var sandboxExecBinary = "/usr/bin/sandbox-exec"

func execSandboxed(cfg sandbox.Config, profile string, cmdArgs []string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if _, err := os.Stat(sandboxExecBinary); err != nil {
		fmt.Fprintf(stderr, "run: %s is unavailable (%v); refusing to run unsandboxed\n", sandboxExecBinary, err)
		return 1
	}

	f, err := os.CreateTemp("", "sa-sandbox-*.sb")
	if err != nil {
		fmt.Fprintf(stderr, "run: cannot create sandbox profile file: %v\n", err)
		return 1
	}
	profilePath := f.Name()
	defer os.Remove(profilePath)

	if err := f.Chmod(0o600); err != nil {
		f.Close()
		fmt.Fprintf(stderr, "run: cannot lock down sandbox profile permissions: %v\n", err)
		return 1
	}
	if _, err := io.WriteString(f, profile); err != nil {
		f.Close()
		fmt.Fprintf(stderr, "run: cannot write sandbox profile: %v\n", err)
		return 1
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(stderr, "run: cannot close sandbox profile: %v\n", err)
		return 1
	}

	args := append([]string{"-f", profilePath, "--"}, cmdArgs...)
	cmd := exec.Command(sandboxExecBinary, args...)
	cmd.Dir = cfg.Workspace
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return exitCodeOf(err, stderr)
	}
	return 0
}
