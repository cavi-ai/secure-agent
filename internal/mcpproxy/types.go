// Package mcpproxy implements a line-delimited stdio JSON-RPC proxy that
// inspects MCP tools/call requests and responses through the daemon firewall
// and prompt-injection scanner.
package mcpproxy

import "context"

// InspectRequest describes one MCP JSON-RPC payload for daemon inspection.
type InspectRequest struct {
	Direction   string `json:"direction"` // "request" | "response" | "finding"
	Method      string `json:"method,omitempty"`
	Tool        string `json:"tool,omitempty"`
	Server      string `json:"server,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	FindingRule string `json:"finding_rule,omitempty"`
	Blocked     bool   `json:"blocked,omitempty"`
	Payload     string `json:"payload"`
}

// InspectResponse reports the daemon verdict for one inspected MCP payload.
type InspectResponse struct {
	Action           string   `json:"action"` // "allow" | "monitor" | "block"
	Rules            []string `json:"rules,omitempty"`
	InjectionRule    string   `json:"injection_rule,omitempty"`
	InjectionExcerpt string   `json:"injection_excerpt,omitempty"`
	Reason           string   `json:"reason,omitempty"`
}

// Inspector evaluates an MCP request or response payload.
type Inspector interface {
	Inspect(ctx context.Context, req InspectRequest) (InspectResponse, error)
}
