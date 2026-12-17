package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

const defaultMaxLineBytes = 4 * 1024 * 1024

var errFrameTooLarge = errors.New("mcp JSON-RPC frame exceeds maximum line size")

// Config configures one stdio MCP proxy session.
type Config struct {
	Server          string
	SessionID       string
	Inspector       Inspector
	BlockInjections bool
	FailClosed      bool
	MaxLineBytes    int
	ErrLog          io.Writer
}

// Proxy relays line-delimited JSON-RPC traffic between an MCP client and server.
type Proxy struct {
	cfg Config
}

// New constructs a stdio MCP Proxy.
func New(cfg Config) *Proxy {
	if cfg.MaxLineBytes <= 0 {
		cfg.MaxLineBytes = defaultMaxLineBytes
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
	Name string `json:"name"`
}

type jsonRPCErrorResponse struct {
	JSONRPC string       `json:"jsonrpc"`
	ID      any          `json:"id"`
	Error   jsonRPCError `json:"error"`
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
func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	var (
		clientOutMu  sync.Mutex
		pendingMu    sync.Mutex
		pendingCalls = make(map[string]string)
	)

	writeLine := func(mu *sync.Mutex, w io.Writer, line []byte) error {
		if mu != nil {
			mu.Lock()
			defer mu.Unlock()
		}
		frame := make([]byte, len(line)+1)
		copy(frame, line)
		frame[len(line)] = '\n'
		_, err := w.Write(frame)
		return err
	}

	writeRPCError := func(id json.RawMessage, code int, msg string, data map[string]any) error {
		trimmedID := bytes.TrimSpace(id)
		if len(trimmedID) == 0 {
			return nil
		}
		var parsedID any
		if err := json.Unmarshal(trimmedID, &parsedID); err != nil {
			parsedID = string(trimmedID)
		}
		b, err := json.Marshal(jsonRPCErrorResponse{
			JSONRPC: "2.0",
			ID:      parsedID,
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

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	// Client -> Server
	go func() {
		defer wg.Done()
		defer func() {
			if serverIn != nil {
				_ = serverIn.Close()
			}
		}()

		reader := bufio.NewReaderSize(clientIn, 64*1024)
		for {
			line, err := readBoundedLine(reader, p.cfg.MaxLineBytes)
			if len(line) > 0 {
				if procErr := p.handleClientLine(ctx, line, &pendingMu, pendingCalls, &clientOutMu, clientOut, serverIn, writeLine, writeRPCError); procErr != nil {
					errCh <- procErr
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && ctx.Err() == nil {
					errCh <- err
				}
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
				if procErr := p.handleServerLine(ctx, line, &pendingMu, pendingCalls, &clientOutMu, clientOut, writeLine, writeRPCError); procErr != nil {
					errCh <- procErr
					return
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && ctx.Err() == nil {
					errCh <- err
				}
				return
			}
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *Proxy) handleClientLine(
	ctx context.Context,
	line []byte,
	pendingMu *sync.Mutex,
	pendingCalls map[string]string,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	serverIn io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	var env jsonRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil || env.Method != "tools/call" || p.cfg.Inspector == nil {
		return writeLine(nil, serverIn, line)
	}

	var params toolsCallParams
	if len(env.Params) > 0 {
		_ = json.Unmarshal(env.Params, &params)
	}
	idKey := normalizeIDKey(env.ID)
	if idKey != "" {
		pendingMu.Lock()
		pendingCalls[idKey] = params.Name
		pendingMu.Unlock()
	}

	resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
		Direction: "request",
		Method:    env.Method,
		Tool:      params.Name,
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
			p.logf("blocked tools/call tool=%q fail-closed: %v", params.Name, err)
			return writeRPCError(env.ID, -32001, "blocked by Secure Agent firewall (inspector unavailable)", map[string]any{
				"action": "block",
				"reason": "inspector unavailable",
			})
		}
		p.logf("warning: request inspection failed for tool=%q (fail-open): %v", params.Name, err)
		return writeLine(nil, serverIn, line)
	}

	switch resp.Action {
	case "block":
		if idKey != "" {
			pendingMu.Lock()
			delete(pendingCalls, idKey)
			pendingMu.Unlock()
		}
		p.logf("blocked tools/call tool=%q rules=%v reason=%s", params.Name, resp.Rules, resp.Reason)
		return writeRPCError(env.ID, -32001, "blocked by Secure Agent firewall", map[string]any{
			"action": "block",
			"rules":  resp.Rules,
			"reason": resp.Reason,
		})
	case "monitor":
		p.logf("flagged tools/call tool=%q rules=%v mode=monitor reason=%s", params.Name, resp.Rules, resp.Reason)
	}
	return writeLine(nil, serverIn, line)
}

func (p *Proxy) handleServerLine(
	ctx context.Context,
	line []byte,
	pendingMu *sync.Mutex,
	pendingCalls map[string]string,
	clientOutMu *sync.Mutex,
	clientOut io.Writer,
	writeLine func(*sync.Mutex, io.Writer, []byte) error,
	writeRPCError func(json.RawMessage, int, string, map[string]any) error,
) error {
	var env jsonRPCEnvelope
	if err := json.Unmarshal(line, &env); err != nil {
		return writeLine(clientOutMu, clientOut, line)
	}
	idKey := normalizeIDKey(env.ID)
	toolName := ""
	if idKey != "" {
		pendingMu.Lock()
		toolName = pendingCalls[idKey]
		delete(pendingCalls, idKey)
		pendingMu.Unlock()
	}

	resultBytes := bytes.TrimSpace(env.Result)
	if len(resultBytes) == 0 || bytes.Equal(resultBytes, []byte("null")) || p.cfg.Inspector == nil {
		return writeLine(clientOutMu, clientOut, line)
	}

	resp, err := p.cfg.Inspector.Inspect(ctx, InspectRequest{
		Direction: "response",
		Method:    "tools/call",
		Tool:      toolName,
		Server:    p.cfg.Server,
		SessionID: p.cfg.SessionID,
		Payload:   string(resultBytes),
	})
	if err != nil {
		if p.cfg.FailClosed {
			p.logf("blocked MCP response tool=%q fail-closed: %v", toolName, err)
			return writeRPCError(env.ID, -32002, "blocked MCP response (inspector unavailable)", map[string]any{
				"action": "block",
				"reason": "inspector unavailable",
			})
		}
		p.logf("warning: response inspection failed for tool=%q (fail-open): %v", toolName, err)
		return writeLine(clientOutMu, clientOut, line)
	}

	if resp.InjectionRule != "" || resp.Action == "block" {
		p.logf("prompt injection detected tool=%q rule=%s excerpt=%q", toolName, resp.InjectionRule, resp.InjectionExcerpt)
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
