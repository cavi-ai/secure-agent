package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/cavi-ai/secure-agent/daemon/internal/firewall"
	"github.com/cavi-ai/secure-agent/daemon/internal/injection"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
	"github.com/cavi-ai/secure-agent/internal/mcpproxy"
)

func (a *API) handleMCPInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limitBody(w, r)

	var req mcpproxy.InspectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid inspect payload", http.StatusBadRequest)
		return
	}

	var resp mcpproxy.InspectResponse
	switch req.Direction {
	case "request":
		resp = mcpproxy.InspectResponse{Action: "allow"}
		if a.fwEngine != nil && req.Payload != "" {
			agentName := "mcp"
			if req.Server != "" {
				agentName = "mcp:" + req.Server
			}
			host := "mcp://" + req.Server
			if req.Tool != "" {
				host += "/" + req.Tool
			}
			dec := a.fwEngine.Inspect(firewall.Request{
				Agent: agentName,
				Host:  host,
				Body:  []byte(req.Payload),
			})
			var rules []string
			for _, f := range dec.Findings {
				if f.Verdict.Action == firewall.ActionBlock || f.Verdict.Action == firewall.ActionWouldBlock {
					if f.Hit.RuleID != "" && !slices.Contains(rules, f.Hit.RuleID) {
						rules = append(rules, f.Hit.RuleID)
					}
				}
			}
			switch dec.Action {
			case firewall.ActionBlock:
				resp.Action = "block"
				resp.Rules = rules
				resp.Reason = fmt.Sprintf("matched firewall rule(s): %s", strings.Join(rules, ", "))
			case firewall.ActionWouldBlock:
				resp.Action = "monitor"
				resp.Rules = rules
				resp.Reason = fmt.Sprintf("monitored firewall match: %s", strings.Join(rules, ", "))
			}
			if resp.Action != "allow" && a.store != nil {
				a.store.PutAudit(store.AuditEntry{
					Action: "mcp-inspect",
					Rule:   strings.Join(rules, ","),
					ToMode: resp.Action,
					Detail: fmt.Sprintf("server=%s tool=%s", req.Server, req.Tool),
				})
			}
		}
	case "response":
		resp = mcpproxy.InspectResponse{Action: "allow"}
		if rule, excerpt, ok := injection.DetectWithSnippet(req.Payload); ok {
			if a.fwEngine != nil {
				if masked, clean := a.fwEngine.Mask(excerpt); clean {
					excerpt = masked
				} else {
					excerpt = "[REDACTED]"
				}
			}
			resp.Action = "monitor"
			resp.InjectionRule = rule
			resp.InjectionExcerpt = excerpt
			resp.Reason = fmt.Sprintf("prompt injection pattern %q detected in MCP response", rule)
			if a.store != nil {
				a.store.PutAudit(store.AuditEntry{
					Action: "mcp-injection",
					Rule:   rule,
					ToMode: "monitor",
					Detail: fmt.Sprintf("server=%s tool=%s excerpt=%s", req.Server, req.Tool, excerpt),
				})
			}
		}
	default:
		http.Error(w, `direction must be "request" or "response"`, http.StatusBadRequest)
		return
	}

	writeJSON(w, resp)
}
