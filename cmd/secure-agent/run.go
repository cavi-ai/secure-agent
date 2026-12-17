package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cavi-ai/secure-agent/internal/sandbox"
)

type stringListFlag []string

func (s *stringListFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringListFlag) Set(v string) error {
	if strings.TrimSpace(v) != "" {
		*s = append(*s, v)
	}
	return nil
}

func handleRun(args []string) {
	os.Exit(runCommand(os.Stdout, os.Stderr, os.Stdin, args))
}

func defaultSnippetPath() string {
	return filepath.Join(filepath.Dir(getSocketPath()), "agent-env.sh")
}

func resolveProxyFromSnippet(snippetPath string) (port int, token string) {
	if strings.TrimSpace(snippetPath) == "" {
		return 0, ""
	}
	data, err := os.ReadFile(snippetPath)
	if err != nil {
		return 0, ""
	}
	port, token, ok := sandbox.ParseSnippet(data)
	if !ok {
		return 0, ""
	}
	return port, token
}

func runCommand(stdout, stderr io.Writer, stdin io.Reader, args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useSandbox := fs.Bool("sandbox", false, "run the command inside an OS sandbox restricting writes and direct network egress")
	workspaceFlag := fs.String("workspace", "", "workspace root permitted for writes (defaults to current directory)")
	proxyPort := fs.Int("proxy-port", 0, "local proxy port (auto-detected from agent-env.sh when 0)")
	proxyToken := fs.String("proxy-token", "", "local proxy bearer token (auto-detected from agent-env.sh when empty)")
	inspect := fs.Bool("inspect", false, "use proxy inspect mode instead of tunnel mode")
	caCert := fs.String("ca-cert", "", "optional proxy CA certificate path for NODE_EXTRA_CA_CERTS")
	snippetPath := fs.String("snippet", defaultSnippetPath(), "path to agent-env.sh for proxy auto-discovery")
	printProfile := fs.Bool("print-profile", false, "print the generated sandbox profile and exit without executing")
	var allowWrite stringListFlag
	fs.Var(&allowWrite, "allow-write", "additional writable directory (repeatable)")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	cmdArgs := fs.Args()
	if !*printProfile && len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "Usage: secure-agent run [--sandbox] [--workspace DIR] [--proxy-port PORT] [--allow-write DIR] -- <command> [args...]")
		return 1
	}

	ws := strings.TrimSpace(*workspaceFlag)
	if ws == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "run: cannot determine working directory: %v\n", err)
			return 1
		}
		ws = cwd
	}
	absWS, err := filepath.Abs(ws)
	if err != nil {
		fmt.Fprintf(stderr, "run: invalid workspace %q: %v\n", ws, err)
		return 1
	}

	port := *proxyPort
	token := *proxyToken
	if port == 0 || token == "" {
		sPort, sTok := resolveProxyFromSnippet(*snippetPath)
		if port == 0 {
			port = sPort
		}
		if token == "" && port == sPort {
			token = sTok
		}
	}

	cfg := sandbox.Config{
		Workspace:      absWS,
		ProxyPort:      port,
		ProxyToken:     token,
		Inspect:        *inspect,
		CACertPath:     strings.TrimSpace(*caCert),
		HomeDir:        sandbox.DefaultHome(),
		ExtraWriteDirs: allowWrite,
	}

	if *useSandbox || *printProfile {
		if cfg.ProxyPort <= 0 {
			fmt.Fprintln(stderr, "run: proxy port is required for --sandbox/--print-profile (pass --proxy-port or ensure agent-env.sh exists); refusing to run unsandboxed")
			return 1
		}
		profile, err := sandbox.SeatbeltProfile(cfg)
		if err != nil {
			fmt.Fprintf(stderr, "run: invalid sandbox configuration: %v\n", err)
			return 1
		}
		if *printProfile {
			fmt.Fprint(stdout, profile)
			return 0
		}
		env := sandbox.Env(os.Environ(), cfg)
		return execSandboxed(cfg, profile, cmdArgs, env, stdin, stdout, stderr)
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Dir = absWS
	if cfg.ProxyPort > 0 {
		cmd.Env = sandbox.Env(os.Environ(), cfg)
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return exitCodeOf(err, stderr)
	}
	return 0
}

func exitCodeOf(err error, stderr io.Writer) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if code := exitErr.ExitCode(); code != -1 {
			return code
		}
		return 1
	}
	fmt.Fprintf(stderr, "run: %v\n", err)
	return 1
}
