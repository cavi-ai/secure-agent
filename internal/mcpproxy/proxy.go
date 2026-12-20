package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

const (
	// DefaultMaxLineBytes is the maximum MCP frame size used by the CLI relay.
	DefaultMaxLineBytes = 4 * 1024 * 1024
	maxWriteFrameBytes  = 64 << 20
	maxPendingCalls     = 4096
)

var errFrameTooLarge = errors.New("mcp JSON-RPC frame exceeds maximum line size")

// Config configures one stdio MCP proxy session.
type Config struct {
	Server             string
	SessionID          string
	Inspector          Inspector
	BlockInjections    bool
	FailClosed         bool
	MaxLineBytes       int
	ErrLog             io.Writer
	PinStore           PinStore
	DisablePinning     bool
	TrustUpdate        bool
	BlockToolPoisoning *bool
}

type pendingCall struct {
	Method string
	Target string
	Cursor string
}

func blockToolPoisoningEnabled(cfg Config) bool {
	if cfg.BlockToolPoisoning == nil {
		return true
	}
	return *cfg.BlockToolPoisoning
}

// Proxy relays line-delimited JSON-RPC traffic between an MCP client and server.
type Proxy struct {
	cfg Config
}

// New constructs a stdio MCP Proxy.
func New(cfg Config) *Proxy {
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = DefaultMaxLineBytes
	}
	return &Proxy{cfg: cfg}
}

type jsonRPCEnvelope struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

type toolsCallParams struct {
	Name   string `json:"name"`
	Cursor string `json:"cursor"`
}

type jsonRPCErrorResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   jsonRPCError    `json:"error"`
}

type jsonRPCError struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

func (p *Proxy) logf(format string, args ...any) {
	if p.cfg.ErrLog != nil {
		fmt.Fprintf(p.cfg.ErrLog, "mcp-proxy: "+format+"\n", args...)
	}
}

// Run proxies clientIn->serverIn and serverOut->clientOut until both streams
// complete or ctx is canceled. Closing clientIn closes serverIn. Diagnostics
// go strictly to ErrLog so stdout stays valid JSON-RPC.
func (p *Proxy) Run(ctx context.Context, clientIn io.ReadCloser, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.ReadCloser) error {
	ctx, cancel := context.WithCancel(ctx)
	pinStore := p.cfg.PinStore
	if pinStore == nil && !p.cfg.DisablePinning {
		pinStore = NewMemoryPinStore()
	}
	catalogs := catalogSession{store: pinStore, trustUpdate: p.cfg.TrustUpdate, pages: make(map[string]catalogPage)}
	var (
		clientOutMu  sync.Mutex
		pendingMu    sync.Mutex
		pendingCalls = make(map[string]pendingCall)
	)

	writeLine := func(mu *sync.Mutex, w io.Writer, line []byte) error {
		maxBytes := p.cfg.MaxLineBytes
		if maxBytes < DefaultMaxLineBytes {
			maxBytes = DefaultMaxLineBytes
		}
		if maxBytes > maxWriteFrameBytes {
			maxBytes = maxWriteFrameBytes
		}
		if len(line) > maxBytes {
			return errFrameTooLarge
		}
		if mu != nil {
			mu.Lock()
			defer mu.Unlock()
		}
		var frame bytes.Buffer
		frame.Write(line)
		frame.WriteByte('\n')
		_, err := w.Write(frame.Bytes())
		return err
	}

	writeRPCError := func(id json.RawMessage, code int, msg string, data map[string]any) error {
		trimmedID := bytes.TrimSpace(id)
		if len(trimmedID) == 0 {
			return nil
		}
		b, err := json.Marshal(jsonRPCErrorResponse{
			JSONRPC: "2.0",
			ID:      trimmedID,
			Error: jsonRPCError{
				Code:    code,
				Message: msg,
				Data:    data,
			},
		})
		if err != nil {
			return err
		}
		return writeLine(&clientOutMu, clientOut, b)
	}

	clientDone := make(chan error, 1)
	serverDone := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	defer func() {
		cancel()
		_ = clientIn.Close()
		_ = serverIn.Close()
		_ = serverOut.Close()
		wg.Wait()
	}()

	// Client -> Server
	go func() {
		defer wg.Done()
		defer serverIn.Close()

		reader := bufio.NewReaderSize(clientIn, 64*1024)
		for {
			line, err := readBoundedLine(reader, p.cfg.MaxLineBytes)
			if len(line) > 0 {
				if procErr := p.handleClientLine(ctx, line, &pendingMu, pendingCalls, &clientOutMu, clientOut, serverIn, writeLine, writeRPCError); procErr != nil {
					clientDone <- procErr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				clientDone <- err
				return
			}
		}
	}()

	// Server -> Client
	go func() {
		defer wg.Done()

		reader := bufio.NewReaderSize(serverOut, 64*1024)
		for {
			line, err := readBoundedLine(reader, p.cfg.MaxLineBytes)
			if len(line) > 0 {
				if procErr := p.handleServerLine(ctx, line, &pendingMu, pendingCalls, &catalogs, &clientOutMu, clientOut, writeLine, writeRPCError); procErr != nil {
					serverDone <- procErr
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					err = nil
				}
				serverDone <- err
				return
			}
		}
	}()

	for {
		select {
		case err := <-clientDone:
			if err != nil {
				return err
			}
			// A client half-close still allows the server to send its final reply.
			clientDone = nil
		case err := <-serverDone:
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (p *Proxy) handleClientLine(
	ctx context.Context,
	line []byte,
	pendingMu *sync.Mutex,
	pendingCalls map[string]pendingCall,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	serverIn io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	var env jsonRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return writeLine(nil, serverIn, line)
	}

	switch env.Method {
	case "tools/list", "tools/call", "resources/read", "prompts/get":
	default:
		return writeLine(nil, serverIn, line)
	}

	var params toolsCallParams
	if len(env.Params) > 0 {
		if err := json.Unmarshal(env.Params, &params); err != nil && env.Method == "tools/list" {
			return writeRPCError(env.ID, -32602, "invalid tools/list parameters", nil)
		}
	}
	target := params.Name
	if env.Method == "resources/read" {
		target = "resource"
	}
	idKey := normalizeIDKey(env.ID)
	if idKey != "" {
		pendingMu.Lock()
		_, duplicate := pendingCalls[idKey]
		if duplicate || len(pendingCalls) >= maxPendingCalls {
			pendingMu.Unlock()
			return writeRPCError(env.ID, -32001, "cannot track MCP request: duplicate ID or too many pending calls", nil)
		}
		pendingCalls[idKey] = pendingCall{Method: env.Method, Target: target, Cursor: params.Cursor}
		pendingMu.Unlock()
	}

	if env.Method == "tools/list" || p.cfg.Inspector == nil {
		return writeLine(nil, serverIn, line)
	}

	resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
		Direction: "request",
		Method:    env.Method,
		Tool:      target,
		Server:    p.cfg.Server,
		SessionID: p.cfg.SessionID,
		Payload:   string(env.Params),
	})
	if err != nil {
		if p.cfg.FailClosed {
			if idKey != "" {
				pendingMu.Lock()
				delete(pendingCalls, idKey)
				pendingMu.Unlock()
			}
			p.logf("blocked %s target=%q fail-closed: %v", env.Method, target, err)
			return writeRPCError(env.ID, -32001, "blocked by Secure Agent firewall (inspector unavailable)", map[string]any{
				"action": "block",
				"reason": "inspector unavailable",
			})
		}
		p.logf("warning: request inspection failed for %s target=%q (fail-open): %v", env.Method, target, err)
		return writeLine(nil, serverIn, line)
	}

	switch resp.Action {
	case "block":
		if idKey != "" {
			pendingMu.Lock()
			delete(pendingCalls, idKey)
			pendingMu.Unlock()
		}
		p.logf("blocked %s target=%q rules=%v reason=%s", env.Method, target, resp.Rules, resp.Reason)
		return writeRPCError(env.ID, -32001, "blocked by Secure Agent firewall", map[string]any{
			"action": "block",
			"rules":  resp.Rules,
			"reason": resp.Reason,
		})
	case "monitor":
		p.logf("flagged %s target=%q rules=%v mode=monitor reason=%s", env.Method, target, resp.Rules, resp.Reason)
	}
	return writeLine(nil, serverIn, line)
}

func (p *Proxy) handleServerLine(
	ctx context.Context,
	line []byte,
	pendingMu *sync.Mutex,
	pendingCalls map[string]pendingCall,
	catalogs *catalogSession,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	var env jsonRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return writeLine(clientOutMu, clientOut, line)
	}
	if env.Method == "notifications/tools/list_changed" {
		p.logf("warning: server=%q emitted notifications/tools/list_changed; next tools/list will be checked against pins", p.cfg.Server)
		if p.cfg.Inspector != nil {
			_, _ = p.cfg.Inspector.Inspect(ctx, InspectRequest{
				Direction: "response",
				Method:    "notifications/tools/list_changed",
				Server:    p.cfg.Server,
				SessionID: p.cfg.SessionID,
				Payload:   string(line),
			})
		}
		return writeLine(clientOutMu, clientOut, line)
	}
	if env.Method != "" {
		return writeLine(clientOutMu, clientOut, line)
	}
	idKey := normalizeIDKey(env.ID)
	var pending pendingCall
	var tracked bool
	if idKey != "" {
		pendingMu.Lock()
		pending, tracked = pendingCalls[idKey]
		delete(pendingCalls, idKey)
		pendingMu.Unlock()
	}

	resultBytes := bytes.TrimSpace(env.Result)
	if len(resultBytes) == 0 {
		resultBytes = bytes.TrimSpace(env.Error)
	}
	if !tracked || len(resultBytes) == 0 || bytes.Equal(resultBytes, []byte("null")) {
		return writeLine(clientOutMu, clientOut, line)
	}

	if pending.Method == "tools/list" {
		return p.handleToolsListResponse(ctx, env, line, pending.Cursor, catalogs, clientOutMu, clientOut, writeLine, writeRPCError)
	}

	if p.cfg.Inspector == nil {
		return writeLine(clientOutMu, clientOut, line)
	}

	resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
		Direction: "response",
		Method:    pending.Method,
		Tool:      pending.Target,
		Server:    p.cfg.Server,
		SessionID: p.cfg.SessionID,
		Payload:   string(resultBytes),
	})
	if err != nil {
		if p.cfg.FailClosed {
			p.logf("blocked MCP response %s target=%q fail-closed: %v", pending.Method, pending.Target, err)
			return writeRPCError(env.ID, -32002, "blocked MCP response (inspector unavailable)", map[string]any{
				"action": "block",
				"reason": "inspector unavailable",
			})
		}
		p.logf("warning: response inspection failed for %s target=%q (fail-open): %v", pending.Method, pending.Target, err)
		return writeLine(clientOutMu, clientOut, line)
	}

	if resp.InjectionRule != "" || resp.Action == "block" {
		if pending.Method == "resources/read" {
			p.logf("prompt injection detected %s rule=%s", pending.Method, resp.InjectionRule)
		} else {
			p.logf("prompt injection detected %s target=%q rule=%s excerpt=%q", pending.Method, pending.Target, resp.InjectionRule, resp.InjectionExcerpt)
		}
		if resp.Action == "block" || p.cfg.BlockInjections {
			return writeRPCError(env.ID, -32002, "blocked prompt injection in MCP tool response", map[string]any{
				"action":         "block",
				"injection_rule": resp.InjectionRule,
				"reason":         resp.Reason,
			})
		}
	}
	return writeLine(clientOutMu, clientOut, line)
}

func (p *Proxy) handleToolsListResponse(
	ctx context.Context,
	env jsonRPCEnvelope,
	line []byte,
	cursor string,
	catalogs *catalogSession,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	if len(env.Error) > 0 && !bytes.Equal(bytes.TrimSpace(env.Error), []byte("null")) {
		return writeLine(clientOutMu, clientOut, line)
	}
	page, ok := catalogs.take(cursor)
	if !ok {
		return writeRPCError(env.ID, -32003, "unknown MCP tool catalog cursor", nil)
	}
	var result mcpToolsListResult
	if err := json.Unmarshal(env.Result, &result); err != nil || result.Tools == nil {
		return writeRPCError(env.ID, -32002, "invalid MCP tool catalog", nil)
	}

	tools := result.Tools
	findings, err := ScanToolCatalog(tools)
	if err != nil {
		return writeRPCError(env.ID, -32002, "incomplete MCP tool catalog scan", map[string]any{"reason": err.Error()})
	}
	if len(findings) > 0 {
		first := findings[0]
		p.logf("poisoned MCP tool catalog server=%q tool=%q rule=%s", p.cfg.Server, catalogLabel(first.Tool), first.Rule)
		if blockToolPoisoningEnabled(p.cfg) {
			return writeRPCError(env.ID, -32002, "blocked poisoned MCP tool catalog", map[string]any{
				"action": "block",
				"tool":   catalogLabel(first.Tool),
				"rule":   first.Rule,
			})
		}
	}

	if p.cfg.Inspector != nil {
		for _, t := range tools {
			if strings.TrimSpace(t.Description) == "" {
				continue
			}
			label := catalogLabel(t.Name)
			resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
				Direction: "response",
				Method:    "tools/list",
				Tool:      label,
				Server:    p.cfg.Server,
				SessionID: p.cfg.SessionID,
				Payload:   t.Description,
			})
			if err != nil {
				if p.cfg.FailClosed {
					p.logf("blocked tools/list tool=%q fail-closed: %v", label, err)
					return writeRPCError(env.ID, -32002, "blocked MCP tool catalog (inspector unavailable)", map[string]any{
						"action": "block",
						"reason": "inspector unavailable",
						"tool":   label,
					})
				}
				p.logf("warning: tools/list inspection failed for tool=%q (fail-open): %v", label, err)
				continue
			}
			if resp.Action == "block" || resp.InjectionRule != "" {
				rule := catalogLabel(resp.InjectionRule)
				p.logf("poisoned MCP tool description server=%q tool=%q rule=%s", p.cfg.Server, label, rule)
				if blockToolPoisoningEnabled(p.cfg) {
					return writeRPCError(env.ID, -32002, "blocked poisoned MCP tool catalog", map[string]any{
						"action":         "block",
						"tool":           label,
						"rule":           rule,
						"injection_rule": rule,
					})
				}
			}
		}
	}

	if err := page.add(tools); err != nil {
		return writeRPCError(env.ID, -32003, "invalid MCP tool catalog", map[string]any{"reason": err.Error()})
	}
	if !p.cfg.DisablePinning && catalogs.store != nil {
		pinned, exists, loadErr := catalogs.store.Load(p.cfg.Server)
		if loadErr != nil {
			if p.cfg.FailClosed {
				p.logf("blocked tools/list server=%q pin load error: %v", p.cfg.Server, loadErr)
				return writeRPCError(env.ID, -32003, "blocked MCP tool catalog (pin store error)", map[string]any{
					"action": "block",
					"reason": "pin_store_error",
				})
			}
			p.logf("warning: failed to load MCP pins for server=%q: %v", p.cfg.Server, loadErr)
		} else if exists && !catalogs.trustUpdate {
			changed, added := DiffToolPins(pinned, page.hashes)
			if len(changed) > 0 || len(added) > 0 {
				for i, name := range changed {
					changed[i] = catalogLabel(name)
				}
				for i, name := range added {
					added[i] = catalogLabel(name)
				}
				p.logf("blocked MCP rug pull server=%q changed=%v added=%v", p.cfg.Server, changed, added)
				return writeRPCError(env.ID, -32003, "blocked MCP rug pull: tool catalog changed since pinning", map[string]any{
					"action":        "block",
					"reason":        "tool_pin_mismatch",
					"changed_tools": changed,
					"added_tools":   added,
				})
			}
		} else if result.NextCursor == "" {
			saveErr := catalogs.store.Save(p.cfg.Server, page.hashes)
			catalogs.trustUpdate = false
			if saveErr != nil {
				if p.cfg.FailClosed {
					p.logf("blocked tools/list server=%q pin save error: %v", p.cfg.Server, saveErr)
					return writeRPCError(env.ID, -32003, "blocked MCP tool catalog (pin store write error)", map[string]any{
						"action": "block",
						"reason": "pin_store_error",
					})
				}
				p.logf("warning: failed to save MCP pins for server=%q: %v", p.cfg.Server, saveErr)
			}
		}
	}
	if result.NextCursor != "" && !catalogs.remember(result.NextCursor, page) {
		return writeRPCError(env.ID, -32003, "ambiguous or oversized MCP tool catalog continuation", nil)
	}

	return writeLine(clientOutMu, clientOut, line)
}

func normalizeIDKey(id json.RawMessage) string {
	trimmed := bytes.TrimSpace(id)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	return string(trimmed)
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		buf = append(buf, frag...)
		if len(buf) > maxBytes {
			return nil, errFrameTooLarge
		}
		if err == nil {
			buf = bytes.TrimRight(buf, "\r\n")
			return buf, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			buf = bytes.TrimRight(buf, "\r\n")
			return buf, err
		}
	}
}
