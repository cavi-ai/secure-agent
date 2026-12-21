package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func getSocketPath() string {
	// Same override the hooks honor; required for multi-node testing and
	// pointing the CLI at a remote tunneled socket.
	if p := os.Getenv("SECURE_AGENT_SOCK"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "secure-agent", "daemon.sock")
}

func unixClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.Dial("unix", socketPath)
			},
		},
		Timeout: 5 * time.Second,
	}
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(0)
	}

	cmd := os.Args[1]
	sockPath := getSocketPath()
	client := unixClient(sockPath)

	switch cmd {
	case "status":
		handleStatus(client)
	case "flags":
		handleFlags(client)
	case "incidents":
		handleIncidents(client)
	case "kill":
		handleKill(client)
	case "fleet":
		if len(os.Args) > 2 && os.Args[2] == "enroll" {
			handleFleetEnroll(client, os.Args[3:])
		} else {
			handleFleet(client)
		}
	case "fingerprint":
		handleFingerprint(client)
	case "canary":
		handleCanary(client, os.Args[2:])
	case "events":
		handleEvents(client)
	case "audit":
		handleAudit(client)
	case "cost":
		handleCost(client)
	case "sessions":
		handleSessions(client)
	case "session":
		handleSession(client)
	case "integrity":
		if err := runIntegrity(client, os.Args[2:], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, terminalSafe(err.Error()))
			os.Exit(1)
		}
	case "hooks":
		handleHooks()
	case "doctor":
		handleDoctor(client)
	case "local-services":
		handleLocalServices(client, os.Args[2:])
	case "local-inference":
		handleLocalInference(client, os.Args[2:])
	case "model-runtime":
		handleModelRuntime(os.Args[2:])
	case "worktrees":
		handleWorktrees(client)
	case "cleanup":
		handleCleanup(client)
	case "guard":
		handleGuard(client, os.Args[2:])
	case "firewall":
		handleFirewall(client, os.Args[2:])
	case "service":
		handleService(os.Args[2:])
	case "stop":
		handleStop(sockPath, os.Args[2:])
	case "telemetry":
		handleTelemetry(client, os.Args[2:])
	case "verify-mirror":
		handleVerifyMirror(os.Args[2:])
	case "policy":
		handlePolicy(os.Args[2:])
	case "run":
		handleRun(os.Args[2:])
	case "mcp-proxy":
		handleMCPProxy(os.Args[2:])
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Printf("Unknown command: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("secure-agent — CLI for secure-agent daemon")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  secure-agent status                      Show daemon running status and active agents")
	fmt.Println("  secure-agent flags                       List recent security correlation alerts")
	fmt.Println("  secure-agent incidents                   Display incident reports and remediation checklists")
	fmt.Println("  secure-agent events [--limit N]          List recent raw system events")
	fmt.Println("  secure-agent audit [--limit N]           List the policy audit trail")
	fmt.Println("  secure-agent cost [--since D] [--by G] [--tz M]   Model-call spend by repo|branch|harness|session|model|provider|day (--json for the raw body)")
	fmt.Println("                                           --by provider: recorded provider, else the model's vendor; --by day: local days, oldest first")
	fmt.Println("                                           --tz: minutes east of UTC for --by day (default: this machine's offset)")
	fmt.Println("  secure-agent sessions [--harness H] [--repo R] [--branch B] [--since D] [--status S] [--limit N]  List sessions (--json for the raw body)")
	fmt.Println("  secure-agent session <id-or-prefix> [--follow-up [--inspect-permissions]] [--json]  Print report, follow-up, or linked saved permissions")
	fmt.Println("  secure-agent integrity [--base ref] [--history N] [--enroll] [--json]  Review this checkout and its CI evidence")
	fmt.Println("  secure-agent integrity patterns [--limit N] [--json]  Compare reported and signed results across ended sessions")
	fmt.Println("  secure-agent integrity --github OWNER/REPO --pr N --check NAME [--json]  Compare GitHub jobs on the base and pull request head")
	fmt.Println("  secure-agent integrity verify --policy PATH --worktree ID --session ID --head SHA [--min-revision N] [--github OWNER/REPO --pr N]  Verify a handoff against archived receipts")
	fmt.Println("  secure-agent hooks record --format codex|openclaw|hermes|opencode|record [--output path] [--durable]  Record forwarded hook completions from stdin as metadata")
	fmt.Println("  secure-agent hooks wrap --harness codex [--script NAME] [--output path] -- COMMAND [ARGS...]  Run a configured hook unchanged and record its completion")
	fmt.Println("  secure-agent doctor [--json]             Self-check: hooks, file telemetry, collectors, traces, sessions, pairing, pricing, retention, egress; exit 1 on any failure")
	fmt.Println("  secure-agent local-services [--endpoint <loopback-url>] [--runtime <runtime>] [--json]  Review local model listeners and hardening profiles")
	fmt.Println("  secure-agent local-inference [--json]  Show local model servers, clients and observed requests")
	fmt.Println("  secure-agent local-services create-key <absolute-path>  Create an owner-only model API key without overwriting files")
	fmt.Println("  secure-agent model-runtime install  Install the pinned private model runtime without changing global tools")
	fmt.Println("  secure-agent local-services remediate --service-file <path>  Preview hardening of an owned launchd model service")
	fmt.Println("  secure-agent local-services remediate --confirm --preview-id <id> --preview-hash <hash>  Apply and verify the reviewed change")
	fmt.Println("  secure-agent local-services rollback --label <label>  Restore original settings and leave the service stopped")
	fmt.Println("  secure-agent local-services receipt --label <label>  Read the last remediation result")
	fmt.Println("  secure-agent worktrees [--state S] [--repo R] [--stale] [--refresh] [--json]  Find every git worktree and say whether it can be removed (remove|review|keep|prune) and why")
	fmt.Println("  secure-agent worktrees add|hide <path>   Put a repository on the worktree hunter's saved list, or hide it from reports")
	fmt.Println("  secure-agent worktrees remove <path>     Remove a worktree whose fresh verdict is remove (git worktree remove, never --force; the branch stays)")
	fmt.Println("  secure-agent worktrees prune <repo>      Drop git's entries for worktrees whose directory is gone")
	fmt.Println("  secure-agent worktrees advise <path>     Ask the local advisor for a note on one worktree (advisory; never changes the verdict)")
	fmt.Println("  secure-agent worktrees ask <path>        Resume the Claude Code or Codex session that worked in a keep/review worktree: open a PR for its work, or say it can go")
	fmt.Println("  secure-agent cleanup [--kind K] [--project P] [--refresh] [--json]  .tmp and .quarantine folders, build output, tool and app caches: size, last touched, project, how to clear")
	fmt.Println("  secure-agent cleanup trash <path>        Move one inventory item to the Trash on its volume")
	fmt.Println("  secure-agent cleanup clean <tool>        Run a tool cache's own clean command (npm, go build, Homebrew, ...)")
	fmt.Println("  secure-agent cleanup advise <repo|machine>  Ask the local advisor for a cleanup plan for one project (advisory)")
	fmt.Println("  secure-agent cleanup log [--limit N] [--json]  What cleanups removed and the disk space each gave back")
	fmt.Println("  secure-agent kill <PID>                  Terminate an agent process tree by PID")
	fmt.Println("  secure-agent fleet                       Show THIS node's fleet identity (node_id, hostname, version) — remote rollups live at the collector's /fleet")
	fmt.Println("  secure-agent fleet enroll <url>          Enroll this node into a collector: generate the secret, write fleet.webhooks, print the collector line")
	fmt.Println("  secure-agent guard list                  List cached guard decisions")
	fmt.Println("  secure-agent guard revoke <agent> <rule> Revoke a cached guard decision (forces a new prompt)")
	fmt.Println("  secure-agent firewall mode <rule> <mode> Set a firewall rule mode (monitor|block)")
	fmt.Println("  secure-agent firewall sources            List fingerprint ingest sources")
	fmt.Println("  secure-agent fingerprint                 Scan configured sources and register secret fingerprints (HMAC only)")
	fmt.Println("  secure-agent canary plant <file>         Write decoy credentials to a new file and register them as fingerprints")
	fmt.Println("  secure-agent service install [daemon]    Install a headless launchd service (no menu bar app required)")
	fmt.Println("  secure-agent service uninstall           Remove the headless service")
	fmt.Println("  secure-agent service status              Show the headless service state")
	fmt.Println("  secure-agent stop [--run-record path]    Record an owner stop intent, then SIGTERM the run record's daemon once the socket's kernel peer is that pid (macOS; refused while the app runs it)")
	fmt.Println("  secure-agent telemetry repair            Ask the menu bar app to re-register its file-telemetry helper; exit 1 unless it runs within 60 s")
	fmt.Println("  secure-agent verify-mirror [--path <file>] [--json] [--expected-head <sha256>]  Verify a forensic flag mirror chain and optionally compare its head with a recorded checkpoint")
	fmt.Println("  secure-agent policy export [--output <path>] [--name <name>] [--state-dir <dir>] [--config <path>]  Export allowlist, expected egress, and firewall pattern modes as checksummed YAML")
	fmt.Println("  secure-agent policy import --dry-run [--json] [--state-dir <dir>] [--config <path>] <file>  Validate a YAML policy pack and preview rule changes without modifying disk")
	fmt.Println("  secure-agent run [--sandbox] [--workspace DIR] [--proxy-port N] -- CMD [ARGS...]  Run a command routed through the local proxy inside an OS sandbox isolating writes and network egress")
	fmt.Println("  secure-agent mcp-proxy [--server NAME] [--pin-dir DIR] [--no-pin] [--trust-update] [--block-injections] -- CMD [ARGS...]  Pin tools/list catalogs and inspect stdio JSON-RPC MCP calls and responses")
}

// queryFlag parses a "--name value" pair from args; returns def when absent.
func queryFlag(args []string, name string, def string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return def
}

// request is the shared HTTP doer: every subcommand funnels through here so
// error reporting and non-200 handling stay uniform.
func request(client *http.Client, method, path, body string) (int, string) {
	var (
		resp *http.Response
		err  error
	)
	if body == "" {
		resp, err = client.Do(mustRequest(method, path))
	} else {
		resp, err = client.Post(path, "application/json", strings.NewReader(body))
		if err == nil && method != http.MethodPost {
			resp.Body.Close()
			return 0, "method mismatch"
		}
	}
	if err != nil {
		fmt.Printf("Error connecting to secure-agentd: %v\nIs secure-agentd running?\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func mustRequest(method, path string) *http.Request {
	req, err := http.NewRequest(method, path, nil)
	if err != nil {
		fmt.Printf("bad request: %v\n", err)
		os.Exit(1)
	}
	return req
}

func handleEvents(client *http.Client) {
	args := os.Args[2:]
	limit := queryFlag(args, "--limit", "50")
	code, body := request(client, http.MethodGet, "http://unix/events?limit="+limit, "")
	if code != 200 {
		fmt.Printf("events failed (%d): %s\n", code, strings.TrimSpace(body))
		os.Exit(1)
	}
	fmt.Println(body)
}

func handleAudit(client *http.Client) {
	args := os.Args[2:]
	limit := queryFlag(args, "--limit", "100")
	code, body := request(client, http.MethodGet, "http://unix/audit?limit="+limit, "")
	if code != 200 {
		fmt.Printf("audit failed (%d): %s\n", code, strings.TrimSpace(body))
		os.Exit(1)
	}
	fmt.Println(body)
}

func handleGuard(client *http.Client, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: secure-agent guard list | guard revoke <agent> <rule_id>")
		os.Exit(1)
	}
	switch args[0] {
	case "list":
		code, body := request(client, http.MethodGet, "http://unix/guard/rules", "")
		if code != 200 {
			fmt.Printf("guard list failed (%d): %s\n", code, strings.TrimSpace(body))
			os.Exit(1)
		}
		fmt.Println(body)
	case "revoke":
		if len(args) < 3 {
			fmt.Println("Usage: secure-agent guard revoke <agent> <rule_id>")
			os.Exit(1)
		}
		path := fmt.Sprintf("http://unix/guard/rules?agent=%s&rule_id=%s", args[1], args[2])
		req, err := http.NewRequest(http.MethodDelete, path, nil)
		if err != nil {
			fmt.Printf("bad request: %v\n", err)
			os.Exit(1)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Printf("Error connecting to secure-agentd: %v\n", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			fmt.Printf("revoke failed (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(b)))
			os.Exit(1)
		}
		fmt.Println(string(b))
	default:
		fmt.Printf("Unknown guard subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func handleFirewall(client *http.Client, args []string) {
	if len(args) == 0 {
		fmt.Println("Usage: secure-agent firewall mode <rule> <monitor|block> | firewall sources")
		os.Exit(1)
	}
	switch args[0] {
	case "mode":
		if len(args) < 3 || (args[2] != "monitor" && args[2] != "block") {
			fmt.Println("Usage: secure-agent firewall mode <rule> <monitor|block>")
			os.Exit(1)
		}
		payload, _ := json.Marshal(map[string]string{"rule": args[1], "mode": args[2]})
		code, body := request(client, http.MethodPost, "http://unix/firewall/mode", string(payload))
		if code != 200 {
			fmt.Printf("firewall mode failed (%d): %s\n", code, strings.TrimSpace(body))
			os.Exit(1)
		}
		fmt.Println(string(body))
	case "sources":
		code, body := request(client, http.MethodGet, "http://unix/firewall/sources", "")
		if code != 200 {
			fmt.Printf("firewall sources failed (%d): %s\n", code, strings.TrimSpace(body))
			os.Exit(1)
		}
		fmt.Println(body)
	default:
		fmt.Printf("Unknown firewall subcommand: %s\n", args[0])
		os.Exit(1)
	}
}

func handleFingerprint(client *http.Client) {
	resp, err := client.Post("http://unix/firewall/fingerprints/ingest", "application/json", nil)
	if err != nil {
		fmt.Printf("Error connecting to secure-agentd: %v\nIs secure-agentd running?\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		fmt.Printf("Fingerprint scan failed (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		os.Exit(1)
	}

	var out struct {
		Registered []string `json:"registered"`
	}
	if json.Unmarshal(body, &out) != nil || len(out.Registered) == 0 {
		fmt.Println("No secrets found in the configured ingest sources.")
		fmt.Println("Add paths under firewall.registry.ingest_sources in ~/.config/secure-agent/config.yaml, then re-run.")
		return
	}

	fmt.Printf("Registered %d secret fingerprint(s) — HMAC only, no plaintext stored:\n", len(out.Registered))
	for _, label := range out.Registered {
		fmt.Printf("  • %s\n", label)
	}
	fmt.Println("Applied to the running daemon.")
}

func handleStatus(client *http.Client) {
	resp, err := client.Get("http://unix/status")
	if err != nil {
		fmt.Printf("Error connecting to secure-agentd: %v\nIs secure-agentd running?\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func handleFlags(client *http.Client) {
	resp, err := client.Get("http://unix/flags?limit=20")
	if err != nil {
		fmt.Printf("Error fetching flags: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func handleIncidents(client *http.Client) {
	resp, err := client.Get("http://unix/incidents?limit=10")
	if err != nil {
		fmt.Printf("Error fetching incidents: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func handleKill(client *http.Client) {
	if len(os.Args) < 3 {
		fmt.Println("Error: PID required. Usage: secure-agent kill <PID>")
		os.Exit(1)
	}

	pid, err := strconv.Atoi(os.Args[2])
	if err != nil || pid <= 0 {
		fmt.Printf("Invalid PID: %s\n", os.Args[2])
		os.Exit(1)
	}

	payload := map[string]int{"pid": pid}
	data, _ := json.Marshal(payload)

	resp, err := client.Post("http://unix/kill", "application/json", bytes.NewReader(data))
	if err != nil {
		fmt.Printf("Error killing PID %d: %v\n", pid, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func handleFleet(client *http.Client) {
	resp, err := client.Get("http://unix/fleet")
	if err != nil {
		fmt.Printf("Error fetching fleet node telemetry: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(strings.TrimSpace(string(body)))
}
