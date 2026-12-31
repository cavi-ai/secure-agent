package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/firewall"
	"github.com/cavi-ai/secure-agent/daemon/internal/injection"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
	"github.com/cavi-ai/secure-agent/internal/mcpproxy"
)

// Payload and tool name can come from separate relay frames. JSON string
// escaping can expand either by up to six times. Reserve space for the
// CLI's server and session arguments and the fixed fields in the envelope.
const (
	maxMCPInspectBodyBytes = 6*2*mcpproxy.DefaultMaxLineBytes + (2 << 20)
	maxMCPMetaLen          = 128
	maxMCPFindingPerMin    = 6
	maxMCPBucketsPerPID    = 32
	maxMCPFindingBuckets   = 1024
)

var (
	mcpSafeIDRE     = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
	mcpSafeMethodRE = regexp.MustCompile(`^[a-zA-Z0-9_./-]{1,128}$`)
	mcpSafeHostRE   = regexp.MustCompile(`[^a-z0-9-]`)
)

type mcpFindingKey struct {
	pid    int32
	server string
	rule   string
}

var mcpFindingRate = struct {
	mu      sync.Mutex
	buckets map[mcpFindingKey][]time.Time
}{buckets: make(map[mcpFindingKey][]time.Time)}

func resetMCPRateLimiter() {
	mcpFindingRate.mu.Lock()
	mcpFindingRate.buckets = make(map[mcpFindingKey][]time.Time)
	mcpFindingRate.mu.Unlock()
}

func allowMCPFinding(key mcpFindingKey, now time.Time) bool {
	cutoff := now.Add(-time.Minute)
	mcpFindingRate.mu.Lock()
	defer mcpFindingRate.mu.Unlock()

	if times, ok := mcpFindingRate.buckets[key]; ok {
		kept := pruneTimes(times, cutoff)
		if len(kept) >= maxMCPFindingPerMin {
			mcpFindingRate.buckets[key] = kept
			return false
		}
		mcpFindingRate.buckets[key] = append(kept, now)
		return true
	}

	// Prune expired buckets and enforce per-PID bucket isolation so one rogue
	// PID rotating server names cannot starve other agents.
	pidCount := 0
	var oldestKey mcpFindingKey
	var oldestTime time.Time
	hasOldest := false
	for k, times := range mcpFindingRate.buckets {
		kept := pruneTimes(times, cutoff)
		if len(kept) == 0 {
			delete(mcpFindingRate.buckets, k)
			continue
		}
		mcpFindingRate.buckets[k] = kept
		if k.pid == key.pid {
			pidCount++
		}
		last := kept[len(kept)-1]
		if !hasOldest || last.Before(oldestTime) {
			oldestKey = k
			oldestTime = last
			hasOldest = true
		}
	}
	if pidCount >= maxMCPBucketsPerPID {
		return false
	}
	if len(mcpFindingRate.buckets) >= maxMCPFindingBuckets && hasOldest {
		delete(mcpFindingRate.buckets, oldestKey)
	}
	mcpFindingRate.buckets[key] = []time.Time{now}
	return true
}

func pruneTimes(times []time.Time, cutoff time.Time) []time.Time {
	kept := times[:0]
	for _, t := range times {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	return kept
}

func safeMCPIdentifier(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxMCPMetaLen || !mcpSafeIDRE.MatchString(s) {
		return fallback
	}
	return s
}

func safeMCPMethod(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if len(s) > maxMCPMetaLen || !mcpSafeMethodRE.MatchString(s) {
		return "", false
	}
	return s, true
}

func safeMCPRemoteHost(server string) string {
	norm := strings.ToLower(strings.TrimSpace(server))
	norm = mcpSafeHostRE.ReplaceAllString(norm, "-")
	norm = strings.Trim(norm, "-")
	if len(norm) > 63 {
		norm = strings.Trim(norm[:63], "-")
	}
	if norm == "" {
		return "mcp.local"
	}
	return "mcp." + norm
}

func isMCPRelayPeer(cred PeerCred, executable string) bool {
	if cred.PID <= 0 || cred.UID != os.Getuid() {
		return false
	}
	expected, err := os.Stat(executable)
	if err != nil || !expected.Mode().IsRegular() {
		return false
	}
	actual, err := os.Stat(peerExecutablePath(cred))
	return err == nil && os.SameFile(actual, expected)
}

func (a *API) canReportMCPFinding(cred PeerCred) bool {
	if a.peerChk == nil {
		return true // Peer gating is disabled for this API instance.
	}
	daemon, err := os.Executable()
	if err != nil {
		return false
	}
	daemon, err = filepath.EvalSymlinks(daemon)
	return err == nil && isMCPRelayPeer(cred, filepath.Join(filepath.Dir(daemon), "secure-agent"))
}

func (a *API) handleMCPInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxMCPInspectBodyBytes)

	var req mcpproxy.InspectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "inspect envelope exceeds the size limit", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid inspect payload", http.StatusBadRequest)
		return
	}
	if len(req.Payload) > mcpproxy.DefaultMaxLineBytes || len(req.Tool) > mcpproxy.DefaultMaxLineBytes {
		http.Error(w, "inspect payload or tool name exceeds the frame limit", http.StatusRequestEntityTooLarge)
		return
	}

	safeMethod, ok := safeMCPMethod(req.Method)
	if !ok {
		http.Error(w, "invalid MCP method", http.StatusBadRequest)
		return
	}
	safeServer := safeMCPIdentifier(req.Server, "unknown")
	safeSessionID := safeMCPIdentifier(req.SessionID, "")
	safeTool := safeMCPIdentifier(req.Tool, "redacted")
	if safeMethod == "resources/read" {
		// Older relays may supply the entire signed URI as the tool label.
		req.Tool = "resource"
		safeTool = "resource"
	}

	var peer PeerCred
	if a.peerChk != nil {
		if c := connOf(r); c != nil {
			if cred, err := a.peerChk.PeerCred(c); err == nil && cred.PID > 0 {
				peer = cred
			}
		}
	}
	peerPID := peer.PID
	remoteHost := safeMCPRemoteHost(safeServer)
	publishHit := func(rateRule, detail string, payload *model.PayloadEvidence) bool {
		if !allowMCPFinding(mcpFindingKey{pid: peerPID, server: safeServer, rule: rateRule}, time.Now()) {
			return false
		}
		if a.publishEvent != nil {
			a.publishEvent(event.Event{
				Kind:       event.KindProxyHit,
				TS:         time.Now(),
				PID:        peerPID,
				SessionID:  safeSessionID,
				RemoteHost: remoteHost,
				Detail:     detail,
				Payload:    payload,
			})
		}
		return true
	}

	var resp mcpproxy.InspectResponse
	switch req.Direction {
	case "request":
		resp = mcpproxy.InspectResponse{Action: "allow"}
		if a.fwEngine != nil && req.Payload != "" {
			agentName := "mcp"
			if safeServer != "" {
				agentName = "mcp:" + safeServer
			}
			host := "mcp://" + safeServer
			if safeTool != "" {
				host += "/" + safeTool
			}
			dec := a.fwEngine.Inspect(firewall.Request{
				Agent: agentName,
				Host:  host,
				Body:  []byte(req.Payload),
			})
			layers := map[firewall.Layer]string{firewall.LayerFingerprint: "fingerprint", firewall.LayerPattern: "pattern", firewall.LayerEntropy: "entropy"}
			actions := map[firewall.Action]string{firewall.ActionAllow: "allow", firewall.ActionWouldBlock: "would-block", firewall.ActionBlock: "block"}
			var rules []string
			emittedAny := false
			for _, f := range dec.Findings {
				if f.Verdict.Action == firewall.ActionBlock || f.Verdict.Action == firewall.ActionWouldBlock {
					if f.Hit.RuleID != "" && !slices.Contains(rules, f.Hit.RuleID) {
						rules = append(rules, f.Hit.RuleID)
					}
				}
				if f.Verdict.Kind == firewall.VerdictLeak {
					if publishHit("leak:"+f.Hit.RuleID, "proxy-secret-leak:"+f.Hit.RuleID, &model.PayloadEvidence{
						Layer:         layers[f.Hit.Layer],
						Field:         "body",
						Verdict:       "leak",
						FindingAction: actions[f.Verdict.Action],
						RequestAction: actions[dec.Action],
					}) {
						emittedAny = true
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
			if resp.Action != "allow" && a.store != nil && (emittedAny || len(dec.Findings) > 0) {
				if emittedAny || allowMCPFinding(mcpFindingKey{pid: peerPID, server: safeServer, rule: "audit:" + resp.Action}, time.Now()) {
					a.store.PutAudit(store.AuditEntry{
						Action: "mcp-inspect",
						Rule:   strings.Join(rules, ","),
						ToMode: resp.Action,
						Detail: fmt.Sprintf("server=%s tool=%s", safeServer, safeTool),
					})
				}
			}
		}
	case "response":
		resp = mcpproxy.InspectResponse{Action: "allow"}
		if rule, excerpt, ok := injection.DetectWithSnippet(req.Payload); ok {
			if safeMethod == "resources/read" || safeMethod == "tools/list" {
				// A snippet can include a signed URI or a rejected tool instruction.
				excerpt = ""
			} else if a.fwEngine != nil {
				if masked, clean := a.fwEngine.Mask(excerpt); clean {
					excerpt = masked
				} else {
					excerpt = "[REDACTED]"
				}
			}
			action := "monitor"
			if req.Blocked {
				action = "block"
			}
			resp.Action = action
			resp.InjectionRule = rule
			resp.InjectionExcerpt = excerpt
			resp.Reason = fmt.Sprintf("prompt injection pattern %q detected in MCP response", rule)
			isCatalog := safeMethod == "tools/list" && req.Tool != "tools/list"
			detail := "proxy-prompt-injection:" + rule
			if isCatalog {
				if req.Blocked {
					detail = "mcp-tool-poisoning:" + rule
				} else {
					detail = "mcp-tool-poisoning-monitored:" + rule
				}
			}
			if a.canReportMCPFinding(peer) && publishHit("inj:"+rule, detail, nil) && a.store != nil {
				a.store.PutAudit(store.AuditEntry{
					Action: "mcp-injection",
					Rule:   rule,
					ToMode: action,
					Detail: fmt.Sprintf("server=%s tool=%s excerpt=%s", safeServer, safeTool, excerpt),
				})
			}
		}
	case "finding":
		if !a.canReportMCPFinding(peer) {
			http.Error(w, "finding requires the installed MCP relay", http.StatusForbidden)
			return
		}
		if req.Payload != "" {
			http.Error(w, "finding payload must be empty", http.StatusBadRequest)
			return
		}
		var action, detail string
		switch req.FindingRule {
		case "tool_pin_mismatch", "unpinned_tool", "tool_list_changed_unverified":
			action = "block"
			detail = "mcp-rug-pull:" + req.FindingRule
		case "tool-poisoning", "cross-server-shadowing", "unicode-tag-smuggling", "bidi-override", "hidden-zero-width":
			if req.Blocked {
				action = "block"
				detail = "mcp-tool-poisoning:" + req.FindingRule
			} else {
				action = "monitor"
				detail = "mcp-tool-poisoning-monitored:" + req.FindingRule
			}
		default:
			http.Error(w, "unsupported finding rule", http.StatusBadRequest)
			return
		}
		if publishHit(req.FindingRule, detail, nil) && a.store != nil {
			a.store.PutAudit(store.AuditEntry{
				Action: "mcp-finding",
				Rule:   req.FindingRule,
				ToMode: action,
				Detail: fmt.Sprintf("server=%s method=%s tool=%s", safeServer, safeMethod, safeTool),
			})
		}
		resp = mcpproxy.InspectResponse{Action: action, Reason: detail}
	default:
		http.Error(w, `direction must be "request", "response", or "finding"`, http.StatusBadRequest)
		return
	}

	writeJSON(w, resp)
}
