package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cavi-ai/secure-agent/internal/mirrorchain"
)

func defaultMirrorPath() string {
	if p := strings.TrimSpace(os.Getenv("SECURE_AGENT_JSONL_PATH")); p != "" {
		return expandHomePath(p)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "events.jsonl"
	}
	return filepath.Join(home, ".local", "state", "secure-agent", "events.jsonl")
}

func expandHomePath(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if path == "~" {
				return home
			}
			return filepath.Join(home, path[2:])
		}
	}
	return path
}

func handleVerifyMirror(args []string) {
	os.Exit(runVerifyMirror(os.Stdout, os.Stderr, args))
}

func runVerifyMirror(stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("verify-mirror", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pathFlag := fs.String("path", "", "path to forensic JSONL mirror file")
	jsonOut := fs.Bool("json", false, "emit JSON result")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	path := strings.TrimSpace(*pathFlag)
	if path == "" && fs.NArg() > 0 {
		if fs.NArg() > 1 {
			fmt.Fprintln(stderr, "Usage: secure-agent verify-mirror [--path <file>] [--json]")
			return 1
		}
		path = strings.TrimSpace(fs.Arg(0))
	} else if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: secure-agent verify-mirror [--path <file>] [--json]")
		return 1
	}
	if path == "" {
		path = defaultMirrorPath()
	} else {
		path = expandHomePath(path)
	}

	res, err := mirrorchain.VerifyFile(path)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		if err != nil {
			return 1
		}
		return 0
	}

	if err != nil {
		if res.FailedLine > 0 {
			fmt.Fprintf(stderr, "FAIL: %s (line %d): %s\n", path, res.FailedLine, res.Error)
		} else {
			fmt.Fprintf(stderr, "FAIL: %s: %s\n", path, res.Error)
		}
		return 1
	}
	fmt.Fprintf(stdout, "OK: %s (%d entries, head %s)\n", res.Path, res.Entries, res.HeadSHA256)
	return 0
}
