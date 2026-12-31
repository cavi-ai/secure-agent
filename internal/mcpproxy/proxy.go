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
	Method            string
	Target            string
	Cursor            string
	CatalogGeneration uint64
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

func safeMethodLabel(s string) string {
	if s == "" || len(s) > 128 {
		return "redacted"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '/' || c == '-') {
			return "redacted"
		}
	}
	return s
}

// Run proxies clientIn->serverIn and serverOut->clientOut until both streams
// complete or ctx is canceled. Closing clientIn closes serverIn. Diagnostics
// go strictly to ErrLog so stdout stays valid JSON-RPC.
func (p *Proxy) Run(ctx context.Context, clientIn io.ReadCloser, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.ReadCloser) error {
	ctx, cancel := context.WithCancel(ctx)
	var pinStore PinStore
	if !p.cfg.DisablePinning {
		pinStore = p.cfg.PinStore
		if pinStore == nil {
			pinStore = NewMemoryPinStore()
		}
	}
	catalogs := catalogSession{store: pinStore, trustUpdate: p.cfg.TrustUpdate, pages: make(map[string]catalogPage)}
	var (
		clientOutMu     sync.Mutex
		serverInWriteMu sync.Mutex
		closeServerOnce sync.Once
		pendingMu       sync.Mutex
		pendingCalls    = make(map[string]pendingCall)
		serverPendingMu sync.Mutex
		serverPending   = make(map[string]string)
		serverErrCh     = make(chan []byte, 64)
	)
	closeServerIn := func() {
		closeServerOnce.Do(func() {
			_ = serverIn.Close()
		})
	}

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

	writeRPCErrorTo := func(mu *sync.Mutex, w io.Writer, id json.RawMessage, code int, msg string, data map[string]any) error {
		trimmedID := bytes.TrimSpace(id)
		if len(trimmedID) == 0 || bytes.Equal(trimmedID, []byte("null")) {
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
		return writeLine(mu, w, b)
	}
	writeRPCError := func(id json.RawMessage, code int, msg string, data map[string]any) error {
		return writeRPCErrorTo(&clientOutMu, clientOut, id, code, msg, data)
	}
	writeServerRPCError := func(id json.RawMessage, code int, msg string, data map[string]any) error {
		return writeRPCErrorTo(&serverInWriteMu, serverIn, id, code, msg, data)
	}
	enqueueServerRPCError := func(id json.RawMessage, code int, msg string, data map[string]any) bool {
		trimmedID := bytes.TrimSpace(id)
		if len(trimmedID) == 0 || bytes.Equal(trimmedID, []byte("null")) {
			return true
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
			return true
		}
		select {
		case serverErrCh <- b:
			return true
		case <-ctx.Done():
			return false
		default:
			p.logf("error: server error queue overflow; closing server stdin")
			closeServerIn()
			return false
		}
	}

	drainServerErrs := func() {
		for {
			select {
			case frame := <-serverErrCh:
				_ = writeLine(&serverInWriteMu, serverIn, frame)
			default:
				return
			}
		}
	}

	clientDone := make(chan error, 1)
	serverDone := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(3)
	defer func() {
		cancel()
		_ = clientIn.Close()
		closeServerIn()
		_ = serverOut.Close()
		wg.Wait()
	}()

	// Non-blocking drain for server-bound errors emitted from handleServerLine.
	go func() {
		defer wg.Done()
		for {
			select {
			case frame := <-serverErrCh:
				_ = writeLine(&serverInWriteMu, serverIn, frame)
			case <-ctx.Done():
				drainServerErrs()
				return
			}
		}
	}()

	// Client -> Server
	go func() {
		defer wg.Done()
		defer func() {
			drainServerErrs()
			closeServerIn()
		}()

		reader := bufio.NewReaderSize(clientIn, 64*1024)
		for {
			line, err := readBoundedLine(reader, p.cfg.MaxLineBytes)
			if len(line) > 0 {
				if procErr := p.handleClientLine(ctx, line, &pendingMu, pendingCalls, &serverPendingMu, serverPending, &catalogs, &serverInWriteMu, serverIn, writeLine, writeRPCError, writeServerRPCError); procErr != nil {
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
				if procErr := p.handleServerLine(ctx, line, &pendingMu, pendingCalls, &serverPendingMu, serverPending, &catalogs, &clientOutMu, clientOut, writeLine, writeRPCError, enqueueServerRPCError); procErr != nil {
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

func (p *Proxy) reportFinding(ctx context.Context, method, tool, rule string, blocked bool) {
	if p.cfg.Inspector == nil {
		return
	}
	_, _ = p.cfg.Inspector.Inspect(ctx, InspectRequest{
		Direction:   "finding",
		Method:      method,
		Tool:        catalogLabel(tool),
		Server:      p.cfg.Server,
		SessionID:   p.cfg.SessionID,
		FindingRule: rule,
		Blocked:     blocked,
	})
}

func parseToolsCallParams(raw json.RawMessage) (toolsCallParams, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return toolsCallParams{}, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return toolsCallParams{}, false
	}
	var params toolsCallParams
	seenName := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return toolsCallParams{}, false
		}
		key, ok := keyTok.(string)
		if !ok {
			return toolsCallParams{}, false
		}
		if strings.EqualFold(key, "name") {
			if key != "name" || seenName {
				return toolsCallParams{}, false
			}
			var name string
			if err := dec.Decode(&name); err != nil {
				return toolsCallParams{}, false
			}
			params.Name = name
			seenName = true
			continue
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return toolsCallParams{}, false
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return toolsCallParams{}, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return toolsCallParams{}, false
	}
	if !seenName || strings.TrimSpace(params.Name) == "" {
		return toolsCallParams{}, false
	}
	return params, true
}

func (p *Proxy) handleClientLine(
	ctx context.Context,
	line []byte,
	pendingMu *sync.Mutex,
	pendingCalls map[string]pendingCall,
	serverPendingMu *sync.Mutex,
	serverPending map[string]string,
	catalogs *catalogSession,
	serverInWriteMu *sync.Mutex,
	serverIn io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
	writeServerRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	var env jsonRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return writeLine(serverInWriteMu, serverIn, line)
	}

	if env.Method == "" {
		idKey := normalizeIDKey(env.ID)
		var serverMethod string
		if idKey != "" {
			serverPendingMu.Lock()
			serverMethod = serverPending[idKey]
			delete(serverPending, idKey)
			serverPendingMu.Unlock()
		}
		if p.cfg.Inspector != nil {
			methodLabel := serverMethod
			if methodLabel == "" {
				methodLabel = "client/response"
			}
			for _, part := range [][]byte{bytes.TrimSpace(env.Result), bytes.TrimSpace(env.Error)} {
				if len(part) == 0 || bytes.Equal(part, []byte("null")) {
					continue
				}
				resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
					Direction: "request",
					Method:    methodLabel,
					Tool:      "client-response",
					Server:    p.cfg.Server,
					SessionID: p.cfg.SessionID,
					Payload:   string(part),
				})
				if err != nil {
					if p.cfg.FailClosed {
						p.logf("blocked client response method=%q fail-closed: %v", catalogLabel(methodLabel), err)
						if idKey != "" {
							return writeServerRPCError(env.ID, -32001, "blocked by Secure Agent firewall (inspector unavailable)", map[string]any{
								"action": "block",
								"reason": "inspector unavailable",
							})
						}
						return nil
					}
					p.logf("warning: client response inspection failed for method=%q (fail-open): %v", catalogLabel(methodLabel), err)
					continue
				}
				if resp.Action == "block" {
					p.logf("blocked client response method=%q rules=%v reason=%s", catalogLabel(methodLabel), resp.Rules, resp.Reason)
					if idKey != "" {
						return writeServerRPCError(env.ID, -32001, "blocked by Secure Agent firewall", map[string]any{
							"action": "block",
							"rules":  resp.Rules,
							"reason": resp.Reason,
						})
					}
					return nil
				}
			}
		}
		return writeLine(serverInWriteMu, serverIn, line)
	}

	switch env.Method {
	case "tools/list", "tools/call", "resources/read", "prompts/get":
	default:
		return writeLine(serverInWriteMu, serverIn, line)
	}

	var params toolsCallParams
	if env.Method == "tools/call" {
		var ok bool
		params, ok = parseToolsCallParams(env.Params)
		if !ok {
			return writeRPCError(env.ID, -32602, "invalid tools/call parameters", nil)
		}
		allowed, rule, pinErr := catalogs.allowToolCall(p.cfg.Server, params.Name, p.cfg.FailClosed)
		if !allowed {
			if rule == "unpinned_tool" || rule == "tool_list_changed_unverified" {
				p.reportFinding(ctx, "tools/call", params.Name, rule, true)
			}
			p.logf("blocked unverified tools/call server=%q tool=%q reason=%s", p.cfg.Server, catalogLabel(params.Name), rule)
			return writeRPCError(env.ID, -32003, "blocked MCP tool call: "+rule, map[string]any{
				"action": "block",
				"reason": rule,
				"tool":   catalogLabel(params.Name),
			})
		}
		if pinErr != nil {
			p.logf("warning: failed to load MCP pins for server=%q: %v", p.cfg.Server, pinErr)
		}
	} else if len(env.Params) > 0 {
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
		pending := pendingCall{Method: env.Method, Target: target, Cursor: params.Cursor}
		if env.Method == "tools/list" {
			pending.CatalogGeneration = catalogs.currentGeneration()
		}
		pendingMu.Lock()
		_, duplicate := pendingCalls[idKey]
		if duplicate || len(pendingCalls) >= maxPendingCalls {
			pendingMu.Unlock()
			return writeRPCError(env.ID, -32001, "cannot track MCP request: duplicate ID or too many pending calls", nil)
		}
		pendingCalls[idKey] = pending
		pendingMu.Unlock()
	}

	if env.Method == "tools/list" || p.cfg.Inspector == nil {
		return writeLine(serverInWriteMu, serverIn, line)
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
		return writeLine(serverInWriteMu, serverIn, line)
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
	return writeLine(serverInWriteMu, serverIn, line)
}

func (p *Proxy) handleServerLine(
	ctx context.Context,
	line []byte,
	pendingMu *sync.Mutex,
	pendingCalls map[string]pendingCall,
	serverPendingMu *sync.Mutex,
	serverPending map[string]string,
	catalogs *catalogSession,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
	enqueueServerRPCError func(json.RawMessage, int, string, map[string]any) bool,
) error {
	var env jsonRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return writeLine(clientOutMu, clientOut, line)
	}
	if env.Method == "notifications/tools/list_changed" {
		params := bytes.TrimSpace(env.Params)
		if env.JSONRPC != "2.0" || len(env.ID) != 0 || len(env.Result) != 0 || len(env.Error) != 0 ||
			(len(params) != 0 && params[0] != '{') ||
			validateProtocolFields(line, "jsonrpc", "id", "method", "params", "result", "error") != nil {
			p.logf("dropped invalid notifications/tools/list_changed")
			return nil
		}
		catalogs.markListChanged()
		p.logf("warning: server=%q emitted notifications/tools/list_changed; next tools/list will be checked against pins", p.cfg.Server)
		if p.cfg.Inspector != nil {
			const refresh = `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`
			resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
				Direction: "response",
				Method:    "notifications/tools/list_changed",
				Tool:      "notifications/tools/list_changed",
				Server:    p.cfg.Server,
				SessionID: p.cfg.SessionID,
				Blocked:   p.cfg.BlockInjections,
				Payload:   stripInvisible(string(line)),
			})
			if err != nil {
				if p.cfg.FailClosed {
					p.logf("removed notifications/tools/list_changed parameters fail-closed: %v", err)
					return writeLine(clientOutMu, clientOut, []byte(refresh))
				}
			} else if resp.Action == "block" || (resp.InjectionRule != "" && p.cfg.BlockInjections) {
				p.logf("removed poisoned notifications/tools/list_changed parameters rule=%s", resp.InjectionRule)
				return writeLine(clientOutMu, clientOut, []byte(refresh))
			}
		}
		return writeLine(clientOutMu, clientOut, line)
	}
	if env.Method != "" {
		idKey := normalizeIDKey(env.ID)
		methodLbl := safeMethodLabel(env.Method)
		trimmedParams := bytes.TrimSpace(env.Params)
		inspectPayload := stripInvisible(string(trimmedParams))
		if len(trimmedParams) > 0 && !bytes.Equal(trimmedParams, []byte("null")) {
			localFindings, normPayload, scanErr := scanAndNormalizeJSONParams(methodLbl, trimmedParams)
			if scanErr != nil {
				if p.cfg.FailClosed {
					p.logf("blocked invalid MCP server request method=%q: %v", methodLbl, scanErr)
					if !enqueueServerRPCError(env.ID, -32002, "blocked invalid MCP server request", map[string]any{
						"action": "block",
						"reason": scanErr.Error(),
					}) {
						return errors.New("mcp server error queue overflow")
					}
					return nil
				}
				p.logf("warning: server request scan failed for method=%q (fail-open): %v", methodLbl, scanErr)
			} else {
				inspectPayload = normPayload
				if len(localFindings) > 0 {
					first := localFindings[0]
					blocked := p.cfg.BlockInjections || blockToolPoisoningEnabled(p.cfg)
					p.reportFinding(ctx, methodLbl, first.Tool, first.Rule, blocked)
					if blocked {
						p.logf("blocked poisoned MCP server request method=%q rule=%s", methodLbl, first.Rule)
						if !enqueueServerRPCError(env.ID, -32002, "blocked poisoned MCP server request", map[string]any{
							"action": "block",
							"rule":   first.Rule,
						}) {
							return errors.New("mcp server error queue overflow")
						}
						return nil
					}
					p.logf("flagged poisoned MCP server request method=%q rule=%s mode=monitor", methodLbl, first.Rule)
				}
			}
		}
		if p.cfg.Inspector != nil {
			shouldInspect := env.Method == "sampling/createMessage" ||
				env.Method == "elicitation/create" ||
				env.Method == "notifications/message" ||
				(len(trimmedParams) > 0 && !bytes.Equal(trimmedParams, []byte("{}")) && !bytes.Equal(trimmedParams, []byte("null")))
			if shouldInspect {
				resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
					Direction: "response",
					Method:    env.Method,
					Tool:      methodLbl,
					Server:    p.cfg.Server,
					SessionID: p.cfg.SessionID,
					Blocked:   p.cfg.BlockInjections,
					Payload:   inspectPayload,
				})
				if err != nil {
					if p.cfg.FailClosed {
						p.logf("blocked server request method=%q fail-closed: %v", methodLbl, err)
						if !enqueueServerRPCError(env.ID, -32002, "blocked MCP server request (inspector unavailable)", map[string]any{
							"action": "block",
							"reason": "inspector unavailable",
						}) {
							return errors.New("mcp server error queue overflow")
						}
						return nil
					}
					p.logf("warning: server request inspection failed for method=%q (fail-open): %v", methodLbl, err)
				} else if resp.Action == "block" || (resp.InjectionRule != "" && p.cfg.BlockInjections) {
					p.logf("blocked prompt injection in MCP server request method=%q rule=%s", methodLbl, resp.InjectionRule)
					if !enqueueServerRPCError(env.ID, -32002, "blocked prompt injection in MCP server request", map[string]any{
						"action":         "block",
						"injection_rule": resp.InjectionRule,
						"reason":         resp.Reason,
					}) {
						return errors.New("mcp server error queue overflow")
					}
					return nil
				} else if resp.InjectionRule != "" {
					p.logf("flagged prompt injection in MCP server request method=%q rule=%s mode=monitor", methodLbl, resp.InjectionRule)
				}
			}
		}
		if idKey != "" {
			serverPendingMu.Lock()
			_, dup := serverPending[idKey]
			if dup || len(serverPending) >= maxPendingCalls {
				serverPendingMu.Unlock()
				if !enqueueServerRPCError(env.ID, -32001, "cannot track MCP server request: duplicate ID or too many pending calls", nil) {
					return errors.New("mcp server error queue overflow")
				}
				return nil
			}
			serverPending[idKey] = env.Method
			serverPendingMu.Unlock()
		}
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
		return p.handleToolsListResponse(ctx, env, line, pending, catalogs, clientOutMu, clientOut, writeLine, writeRPCError)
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
	pending pendingCall,
	catalogs *catalogSession,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	if validateProtocolFields(line, "jsonrpc", "id", "method", "params", "result", "error") != nil {
		return writeRPCError(env.ID, -32002, "invalid MCP tool catalog response", nil)
	}
	if len(env.Error) > 0 && !bytes.Equal(bytes.TrimSpace(env.Error), []byte("null")) {
		if len(env.Result) > 0 && !bytes.Equal(bytes.TrimSpace(env.Result), []byte("null")) {
			return writeRPCError(env.ID, -32002, "invalid MCP tool catalog response", nil)
		}
		return writeLine(clientOutMu, clientOut, line)
	}
	if pending.CatalogGeneration != catalogs.currentGeneration() {
		return writeRPCError(env.ID, -32003, "MCP tool catalog changed during discovery", nil)
	}
	page, ok := catalogs.take(pending.Cursor)
	if !ok {
		return writeRPCError(env.ID, -32003, "unknown MCP tool catalog cursor", nil)
	}
	var result mcpToolsListResult
	if validateProtocolFields(env.Result, "tools", "nextCursor") != nil ||
		json.Unmarshal(env.Result, &result) != nil || result.Tools == nil {
		return writeRPCError(env.ID, -32002, "invalid MCP tool catalog", nil)
	}

	tools := make([]mcpToolDef, len(result.Tools))
	for i, raw := range result.Tools {
		if validateProtocolFields(raw, "name", "title", "description", "inputSchema", "outputSchema", "annotations") != nil ||
			json.Unmarshal(raw, &tools[i]) != nil {
			return writeRPCError(env.ID, -32002, "invalid MCP tool definition", nil)
		}
	}
	findings, err := ScanToolCatalog(tools)
	if err != nil {
		return writeRPCError(env.ID, -32002, "incomplete MCP tool catalog scan", map[string]any{"reason": err.Error()})
	}
	if len(findings) > 0 {
		page.unverified = true
		first := findings[0]
		blocked := blockToolPoisoningEnabled(p.cfg)
		p.reportFinding(ctx, "tools/list", first.Tool, first.Rule, blocked)
		p.logf("poisoned MCP tool catalog server=%q tool=%q rule=%s", p.cfg.Server, catalogLabel(first.Tool), first.Rule)
		if blocked {
			return writeRPCError(env.ID, -32002, "blocked poisoned MCP tool catalog", map[string]any{
				"action": "block",
				"tool":   catalogLabel(first.Tool),
				"rule":   first.Rule,
			})
		}
	}

	if p.cfg.Inspector != nil {
		blocked := blockToolPoisoningEnabled(p.cfg)
		for _, t := range tools {
			var parts []string
			for _, s := range []string{
				strings.TrimSpace(t.Title),
				strings.TrimSpace(t.Description),
				string(bytes.TrimSpace(t.InputSchema)),
				string(bytes.TrimSpace(t.OutputSchema)),
				string(bytes.TrimSpace(t.Annotations)),
			} {
				if s != "" && s != "null" {
					parts = append(parts, s)
				}
			}
			if len(parts) == 0 {
				continue
			}
			combined := strings.Join(parts, "\n")
			if len(combined) > DefaultMaxLineBytes {
				combined = combined[:DefaultMaxLineBytes]
			}
			label := catalogLabel(t.Name)
			resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
				Direction: "response",
				Method:    "tools/list",
				Tool:      label,
				Server:    p.cfg.Server,
				SessionID: p.cfg.SessionID,
				Blocked:   blocked,
				Payload:   combined,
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
				page.unverified = true
				p.logf("warning: tools/list inspection failed for tool=%q (fail-open): %v", label, err)
				continue
			}
			if resp.Action == "block" || resp.InjectionRule != "" {
				page.unverified = true
				rule := catalogLabel(resp.InjectionRule)
				p.logf("poisoned MCP tool description server=%q tool=%q rule=%s", p.cfg.Server, label, rule)
				if blocked {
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
		changed, added, err := catalogs.checkPins(p.cfg.Server, page, result.NextCursor == "")
		if err != nil {
			page.unverified = true
			if p.cfg.FailClosed {
				p.logf("blocked tools/list server=%q pin store error: %v", p.cfg.Server, err)
				return writeRPCError(env.ID, -32003, "blocked MCP tool catalog (pin store error)", map[string]any{
					"action": "block",
					"reason": "pin_store_error",
				})
			}
			p.logf("warning: failed to check MCP pins for server=%q: %v", p.cfg.Server, err)
		} else if len(changed) > 0 || len(added) > 0 {
			firstTool := ""
			if len(changed) > 0 {
				firstTool = changed[0]
			} else {
				firstTool = added[0]
			}
			p.reportFinding(ctx, "tools/list", firstTool, "tool_pin_mismatch", true)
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
	if trimmed[0] == '"' {
		var value string
		if err := json.Unmarshal(trimmed, &value); err != nil {
			return ""
		}
		return "s:" + value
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
