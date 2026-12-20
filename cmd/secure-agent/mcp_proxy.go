package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/cavi-ai/secure-agent/internal/mcpproxy"
)

type daemonMCPInspector struct {
	client *http.Client
}

func (d *daemonMCPInspector) Inspect(ctx context.Context, req mcpproxy.InspectRequest) (mcpproxy.InspectResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return mcpproxy.InspectResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix/mcp/inspect", bytes.NewReader(body))
	if err != nil {
		return mcpproxy.InspectResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(httpReq)
	if err != nil {
		return mcpproxy.InspectResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return mcpproxy.InspectResponse{}, fmt.Errorf("daemon /mcp/inspect failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var out mcpproxy.InspectResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return mcpproxy.InspectResponse{}, fmt.Errorf("decode /mcp/inspect response: %w", err)
	}
	switch out.Action {
	case "allow", "monitor", "block":
	default:
		return mcpproxy.InspectResponse{}, fmt.Errorf("invalid /mcp/inspect verdict")
	}
	return out, nil
}

func handleMCPProxy(args []string) {
	input, writer := io.Pipe()
	go func() {
		// Closing an inherited stdin descriptor may leave a blocked read in progress.
		// The relay can close this pipe and exit independently of the terminal.
		_, err := io.Copy(writer, os.Stdin)
		_ = writer.CloseWithError(err)
	}()
	os.Exit(runMCPProxy(os.Stdout, os.Stderr, input, args))
}

// Keep launcher arguments (which may include credentials) out of filenames,
// audit labels and pin records. An explicit server name is already a stable key.
func mcpPinDirectory(dir, server string, argv []string) string {
	if strings.TrimSpace(server) != "" {
		return dir
	}
	key := sha256.Sum256([]byte(strings.Join(argv, "\x00")))
	return filepath.Join(dir, fmt.Sprintf("%x", key))
}

func runMCPProxy(stdout, stderr io.Writer, stdin io.ReadCloser, args []string) int {
	fs := flag.NewFlagSet("mcp-proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverName := fs.String("server", "", "logical MCP server name for audit/policy context")
	sessionID := fs.String("session", "", "optional client session id")
	sockFlag := fs.String("socket", getSocketPath(), "path to secure-agent daemon Unix socket")
	pinDirFlag := fs.String("pin-dir", "", "directory storing per-server MCP tool pins (defaults to mcp-pins beside socket)")
	noPin := fs.Bool("no-pin", false, "disable TOFU SHA-256 pinning of tools/list catalogs")
	trustUpdate := fs.Bool("trust-update", false, "update stored MCP tool pins after the first complete clean tools/list catalog")
	blockInjections := fs.Bool("block-injections", false, "block server responses matching prompt injection rules instead of monitoring")
	failOpen := fs.Bool("fail-open", false, "forward tools/call frames when daemon inspection is unavailable")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "Usage: secure-agent mcp-proxy [--server NAME] [--session ID] [--pin-dir DIR] [--no-pin] [--trust-update] [--block-injections] [--fail-open] -- <command> [args...]")
		return 1
	}

	name := strings.TrimSpace(*serverName)
	if name == "" {
		name = filepath.Base(cmdArgs[0])
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...)
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintf(stderr, "mcp-proxy: stdin pipe: %v\n", err)
		return 1
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(stderr, "mcp-proxy: stdout pipe: %v\n", err)
		return 1
	}
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "mcp-proxy: start %s: %v\n", cmdArgs[0], err)
		return 1
	}

	var pinStore mcpproxy.PinStore
	if !*noPin {
		pinDir := strings.TrimSpace(*pinDirFlag)
		if pinDir == "" {
			pinDir = filepath.Join(filepath.Dir(*sockFlag), "mcp-pins")
		}
		pinStore = mcpproxy.NewFilePinStore(mcpPinDirectory(pinDir, *serverName, cmdArgs))
	}

	p := mcpproxy.New(mcpproxy.Config{
		Server:          name,
		SessionID:       strings.TrimSpace(*sessionID),
		Inspector:       &daemonMCPInspector{client: unixClient(*sockFlag)},
		BlockInjections: *blockInjections,
		FailClosed:      !*failOpen,
		PinStore:        pinStore,
		DisablePinning:  *noPin,
		TrustUpdate:     *trustUpdate,
		ErrLog:          stderr,
	})
	proxyErr := p.Run(ctx, stdin, stdout, serverIn, serverOut)
	if proxyErr != nil {
		cancel()
	}
	waitErr := cmd.Wait()
	if proxyErr != nil {
		fmt.Fprintf(stderr, "mcp-proxy: %v\n", proxyErr)
		return 1
	}
	if waitErr != nil {
		return exitCodeOf(waitErr, stderr)
	}
	return 0
}
