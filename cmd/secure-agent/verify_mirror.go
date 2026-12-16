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
	expectedHead := fs.String("expected-head", "", "compare against a previously recorded SHA-256 head")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	path := strings.TrimSpace(*pathFlag)
	if path == "" && fs.NArg() > 0 {
		if fs.NArg() > 1 {
			fs.Usage()
			return 1
		}
		path = strings.TrimSpace(fs.Arg(0))
	} else if fs.NArg() > 0 {
		fs.Usage()
		return 1
	}
	if path == "" {
		path = defaultMirrorPath()
	} else {
		path = expandHomePath(path)
	}

	res, err := mirrorchain.VerifyFile(path)
	if err == nil && *expectedHead != "" && res.HeadSHA256 != *expectedHead {
		err = fmt.Errorf("head SHA-256 differs from the expected checkpoint")
		res.Valid = false
		res.Error = err.Error()
	}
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
