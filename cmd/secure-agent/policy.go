package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cavi-ai/secure-agent/internal/policypack"
)

func defaultPolicyConfigPath() string {
	return fleetEnrollConfigPath()
}

func handlePolicy(args []string) {
	os.Exit(runPolicy(os.Stdout, os.Stderr, args))
}

func runPolicy(stdout, stderr io.Writer, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: secure-agent policy <export|import> [flags]")
		return 1
	}
	switch args[0] {
	case "export":
		return runPolicyExport(stdout, stderr, args[1:])
	case "import":
		return runPolicyImport(stdout, stderr, args[1:])
	default:
		fmt.Fprintf(stderr, "Unknown policy subcommand %q (want export or import)\n", args[0])
		return 1
	}
}

func runPolicyExport(stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("policy export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outFlag := fs.String("output", "", "write checksummed YAML pack to path (0600); empty writes to stdout")
	stateDir := fs.String("state-dir", "", "policy state directory (default follows firewall.registry.salt_ref)")
	cfgPath := fs.String("config", defaultPolicyConfigPath(), "optional config overlay YAML containing firewall.patterns")
	name := fs.String("name", "", "optional team policy pack name")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: secure-agent policy export [--output <path>] [--name <name>] [--state-dir <dir>] [--config <path>]")
		return 1
	}

	pack, err := policypack.ExportFromPaths(policypack.ExportOptions{
		Name:       strings.TrimSpace(*name),
		StateDir:   expandHomePath(strings.TrimSpace(*stateDir)),
		ConfigPath: expandHomePath(strings.TrimSpace(*cfgPath)),
	})
	if err != nil {
		fmt.Fprintf(stderr, "policy export: %v\n", err)
		return 1
	}
	yamlBytes, err := policypack.MarshalYAML(pack)
	if err != nil {
		fmt.Fprintf(stderr, "policy export: %v\n", err)
		return 1
	}

	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		if _, err := stdout.Write(yamlBytes); err != nil {
			fmt.Fprintf(stderr, "policy export: %v\n", err)
			return 1
		}
		return 0
	}
	outPath = expandHomePath(outPath)
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		fmt.Fprintf(stderr, "policy export: %v\n", err)
		return 1
	}
	if err := writePolicyExport(outPath, yamlBytes); err != nil {
		fmt.Fprintf(stderr, "policy export: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Exported policy pack %s (sha256: %s)\n", outPath, pack.SHA256)
	return 0
}

func writePolicyExport(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".policy-pack-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func runPolicyImport(stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("policy import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dryRun := fs.Bool("dry-run", false, "validate pack and preview changes without modifying disk (required)")
	stateDir := fs.String("state-dir", "", "policy state directory (default follows firewall.registry.salt_ref)")
	cfgPath := fs.String("config", defaultPolicyConfigPath(), "optional config overlay YAML containing firewall.patterns")
	jsonOut := fs.Bool("json", false, "emit JSON dry-run summary")
	fileFlag := fs.String("file", "", "YAML policy pack file to validate")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if !*dryRun {
		fmt.Fprintln(stderr, "policy import: --dry-run is required (pass --dry-run to validate and preview changes)")
		return 1
	}

	packPath := strings.TrimSpace(*fileFlag)
	if packPath == "" && fs.NArg() == 1 {
		packPath = strings.TrimSpace(fs.Arg(0))
	} else if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "Usage: secure-agent policy import --dry-run [--json] [--state-dir <dir>] [--config <path>] <file>")
		return 1
	}
	if packPath == "" {
		fmt.Fprintln(stderr, "policy import: policy pack file path is required")
		return 1
	}

	data, err := os.ReadFile(expandHomePath(packPath))
	if err != nil {
		fmt.Fprintf(stderr, "policy import: %v\n", err)
		return 1
	}
	pack, err := policypack.ParseYAML(data)
	if err != nil {
		fmt.Fprintf(stderr, "policy import: %v\n", err)
		return 1
	}

	current, err := policypack.ReadFromPaths(policypack.ExportOptions{
		StateDir:   expandHomePath(strings.TrimSpace(*stateDir)),
		ConfigPath: expandHomePath(strings.TrimSpace(*cfgPath)),
	})
	if err != nil {
		fmt.Fprintf(stderr, "policy import: inspect current policy: %v\n", err)
		return 1
	}

	sum := policypack.DryRunImport(pack, current)
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sum); err != nil {
			fmt.Fprintf(stderr, "policy import: %v\n", err)
			return 1
		}
		return 0
	}

	fmt.Fprintf(stdout, "OK (dry-run): sha256=%s allowlist+%d expected+%d modes+%d/%d~ patterns+%d/%d~ unchanged=%d\n",
		sum.SHA256, sum.AllowlistAdded, sum.ExpectedAdded, sum.ModesAdded, sum.ModesUpdated, sum.PatternsAdded, sum.PatternsUpdated, sum.Unchanged)
	return 0
}
