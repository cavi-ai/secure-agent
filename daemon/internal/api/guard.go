package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/guard"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
)

// guardTokenRE bounds "agent" and "rule_id" wherever a client supplies them:
// alphanumerics plus the separators these ids actually use. Both values flow
// into the store and are echoed back in JSON, so this closes off control
// characters, path-traversal segments, and shell metacharacters at the
// boundary rather than trusting every caller downstream.
var guardTokenRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

type guardDecisionRequest struct {
	ProbeID   string `json:"probe_id,omitempty"`
	Agent     string `json:"agent"`
	SessionID string `json:"session_id,omitempty"`
	Tool      string `json:"tool"`
	Path      string `json:"path"`
	RuleID    string `json:"rule_id"`
	// Workspace is the hook's cwd, passed to the advisor so it can judge the
	// access in context. Optional (older hooks omit it).
	Workspace string `json:"workspace,omitempty"`
	// Detail is the reason line the prompt shows. Optional.
	Detail string `json:"detail,omitempty"`
	// Categories are an untrusted-egress request's send kinds, one per kind
	// of sink in Path; CategoryMode "session" asks once per session for them.
	Categories   []string `json:"categories,omitempty"`
	CategoryMode string   `json:"category_mode,omitempty"`
}

// maxGuardCategories bounds the send kinds one request names.
const maxGuardCategories = 8

// validCategories reports whether an untrusted-egress request names distinct,
// known send kinds; any other rule names none.
func validCategories(req guardDecisionRequest) bool {
	if req.CategoryMode != "" && req.CategoryMode != "session" {
		return false
	}
	if req.RuleID != model.EgressRule {
		return len(req.Categories) == 0 && req.CategoryMode == ""
	}
	if len(req.Categories) > maxGuardCategories || (req.CategoryMode != "" && len(req.Categories) == 0) {
		return false
	}
	seen := map[string]bool{}
	for _, c := range req.Categories {
		if !model.EgressCategory(c) || seen[c] {
			return false
		}
		seen[c] = true
	}
	return true
}

// guardRepeats counts prompts per session and send kind, so a prompt can say
// this session already asked about the same kind of send. In memory only.
type guardRepeats struct {
	mu     sync.Mutex
	counts map[string]int
}

const guardRepeatsMax = 4096

// note records one prompt and returns how many earlier prompts in the session
// named any of the same send kinds.
func (g *guardRepeats) note(sessionID string, categories []string) int {
	if sessionID == "" || len(categories) == 0 {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.counts == nil || len(g.counts) > guardRepeatsMax {
		g.counts = map[string]int{}
	}
	seen := 0
	for _, c := range categories {
		key := sessionID + "\x00" + c
		seen = max(seen, g.counts[key])
		g.counts[key]++
	}
	return seen
}

// categoryScopes are the requests a category permission must cover: one per
// send kind, all of which must match.
func categoryScopes(identity model.DecisionScope, categories []string) []model.DecisionScope {
	out := make([]model.DecisionScope, 0, len(categories))
	for _, c := range categories {
		q := identity
		q.ResourcePath = ""
		q.Category = c
		out = append(out, q)
	}
	return out
}

// promptDetailMax bounds the hook-supplied reason line.
const promptDetailMax = 600

// promptDetail is the reason line with control characters dropped, cut to
// promptDetailMax runes.
func promptDetail(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ' ' }), " ")
	if r := []rune(s); len(r) > promptDetailMax {
		s = string(r[:promptDetailMax])
	}
	return s
}

// guardHandlers serves the guard routes and the guard decision path, and holds
// only what those handlers use.
type guardHandlers struct {
	guardBroker   *guard.Broker
	guardIdentity func(int32, string) (model.DecisionScope, bool)
	guardAdvisor  func(model.GuardAssessmentRequest)
	guardSeq      uint64
	guardRepeats  guardRepeats

	store      store.PolicyStore
	peerChk    PeerChecker
	fleetSinks GuardEventSink

	emitEvent  func(event.Kind, string)
	saveLabel  func(model.OperatorLabel)
	replyProbe func(http.ResponseWriter, guardDecisionRequest)
	serverDone func() bool
}

// handleGuardDecision answers a hook's prompt-mode query: a cached (agent,rule)
// decision is returned instantly; otherwise it enqueues a pending prompt and
// blocks until the menubar resolves it, the broker times out (deny), or the
// hook disconnects (prompt withdrawn, deny).
func (g *guardHandlers) handleGuardDecision(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limitBody(w, r)
	var req guardDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Agent == "" || req.RuleID == "" ||
		!guardTokenRE.MatchString(req.Agent) || !guardTokenRE.MatchString(req.RuleID) {
		http.Error(w, `Invalid payload: {"agent","tool","path","rule_id"} (agent/rule_id must match ^[A-Za-z0-9_.-]+$)`, http.StatusBadRequest)
		return
	}
	if !validCategories(req) {
		http.Error(w, `Invalid payload: "categories" are distinct untrusted-egress send kinds (git-push, gh-write, network-send, mcp:<server>); "category_mode" is "session" or absent`, http.StatusBadRequest)
		return
	}
	if req.ProbeID != "" {
		g.replyProbe(w, req)
		return
	}
	if g.guardBroker == nil {
		http.Error(w, "guard not enabled", http.StatusServiceUnavailable)
		return
	}
	peerPID := int32(-1)
	if g.peerChk != nil {
		if cred, err := g.peerChk.PeerCred(connOf(r)); err == nil {
			peerPID = cred.PID
		}
	}
	d, err := g.decideGuard(r.Context(), req, peerPID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, d)
}

// ProxyEgressDecision asks the guard about one proxied connection to host from
// pid (0 when unattributed) in sessionID, as the hook asks about a network
// send; "session" mode asks once per session for the kind.
func (g *guardHandlers) ProxyEgressDecision(ctx context.Context, pid int32, sessionID, host, detail, mode string) guard.Decision {
	refused := guard.Decision{Verdict: "deny", Scope: "once", Reason: "unavailable"}
	if g.guardBroker == nil {
		return refused
	}
	agent := "proxy"
	if pid > 0 && g.guardIdentity != nil {
		if g, ok := g.guardIdentity(pid, sessionID); ok && guardTokenRE.MatchString(g.Agent) {
			agent = g.Agent
		}
	}
	req := guardDecisionRequest{Agent: agent, SessionID: sessionID, Tool: "proxy", Path: host, RuleID: model.EgressRule,
		Detail: "Proxy connection: " + detail, Categories: []string{"network-send"}}
	if mode == "session" {
		req.CategoryMode = "session"
	}
	if pid <= 0 {
		pid = -1
	}
	d, err := g.decideGuard(ctx, req, pid)
	if err != nil {
		return refused
	}
	return d
}

// errSessionUnavailable: the request's session could not be read.
var errSessionUnavailable = fmt.Errorf("session data unavailable")

// errDaemonShuttingDown: the daemon is shutting down while a prompt waited.
var errDaemonShuttingDown = fmt.Errorf("daemon shutting down")

// decideGuard answers one guard query from peerPID (-1 when unknown): a saved
// permission or rule answers at once, otherwise the request is prompted and
// blocks until answered, timed out (deny) or withdrawn with ctx (deny).
func (g *guardHandlers) decideGuard(ctx context.Context, req guardDecisionRequest, peerPID int32) (guard.Decision, error) {
	id := fmt.Sprintf("%d-%d", time.Now().UnixNano(), atomic.AddUint64(&g.guardSeq, 1))
	var identity model.DecisionScope
	pid := peerPID
	peerPID = 0
	if pid > 0 && g.guardIdentity != nil {
		if got, ok := g.guardIdentity(pid, req.SessionID); ok && config.CanonicalAgentName(got.Agent) == config.CanonicalAgentName(req.Agent) {
			identity = got
			peerPID = pid
			req.SessionID = identity.SessionID
		}
	}
	// A supplied identity is only attributable if the durable session exists.
	// Never guess from the agent, workspace, or request time.
	if req.SessionID != "" {
		_, ok, err := g.store.GetSessionBounded(req.SessionID)
		if err != nil {
			return guard.Decision{}, errSessionUnavailable
		}
		if !ok {
			req.SessionID = ""
		}
	}
	record := func(d guard.Decision) {
		g.store.PutGuardDecision(store.GuardDecision{
			ID: id, SessionID: req.SessionID, RuleID: req.RuleID,
			Verdict: d.Verdict, Scope: d.Scope, At: time.Now().UTC().Format(time.RFC3339Nano),
			ResolutionID: d.ResolutionID, ScopeIDs: d.ScopeIDs, Reason: d.Reason,
		})
	}
	identity.RuleID = req.RuleID
	identity.ResourcePath = req.Path
	identity.Operation = "guard:" + req.Tool
	if d, ok := standingGuardDecision(g.store, identity, req.Categories, req.Agent, req.RuleID, req.Path); ok {
		record(d)
		return d, nil
	}
	// Offer the prompt to the advisor for a recommendation the operator sees
	// while deciding. Advisory only — the broker still blocks for the human.
	if g.guardAdvisor != nil {
		g.guardAdvisor(model.GuardAssessmentRequest{
			Agent: req.Agent, Tool: req.Tool, Path: req.Path, RuleID: req.RuleID,
			Workspace: req.Workspace,
		})
	}
	scopes := []model.ScopeChoice{{Kind: "once"}}
	probe := identity
	model.ScopeChoice{Kind: "session"}.Apply(&probe, time.Now().UTC())
	durations := []model.ScopeChoice{{Kind: "session"}, {Kind: "exact", Expiry: "24h"}, {Kind: "exact", Expiry: "7d"}}
	if req.RuleID == model.EgressRule {
		durations = append(durations, model.ScopeChoice{Kind: "standing"})
	}
	if probe.Validate() == nil {
		scopes = append(scopes, durations...)
		if len(req.Categories) > 0 {
			for _, c := range durations {
				c.Category = true
				scopes = append(scopes, c)
			}
		}
	}
	for i := range scopes {
		scopes[i] = guard.Disclose(req.RuleID, req.Categories, scopes[i])
	}
	repeats := g.guardRepeats.note(req.SessionID, req.Categories)
	var preselect *model.ScopeChoice
	if len(scopes) > 1 && len(req.Categories) > 0 && (req.CategoryMode == "session" || repeats > 0) {
		preselect = &model.ScopeChoice{Kind: "session", Category: true}
	}
	// Disclose the blast radius of "allow always": the cached rule covers
	// every path this rule matches for this agent, not just this file.
	scopeText := g.store.ExplainDecisionScope(identity) + " Once answers this request. Future permissions cover only this file, tool, workspace and observed executable path. Session permission ends with this session; timed permission expires after 24 hours or 7 days. Executable signatures are not verified. File approval does not authorize network access. Revoke under Protection → Rules & permissions."
	if req.RuleID == model.EgressRule {
		scopeText = "Once answers this request. Future permissions cover only the sends named here, or, when you choose their kind, every send of that kind, from this tool, workspace and observed executable path; other kinds still ask. Session permission ends with this session; timed permission expires after 24 hours or 7 days; Always lasts until revoked. Executable signatures are not verified. Revoke under Protection → Rules & permissions."
	}
	// Push, not just poll: notify SSE subscribers only once the prompt is
	// queued in the broker so GET /guard/pending never races ahead of it.
	d := g.guardBroker.RequestWithNotify(ctx, guard.Pending{
		ID: id, SessionID: req.SessionID, Agent: req.Agent, Tool: req.Tool, Path: req.Path, RuleID: req.RuleID,
		Detail:    promptDetail(req.Detail),
		Workspace: identity.Workspace, ReaderExe: identity.ReaderExe, IdentityBasis: identity.IdentityBasis, PeerPID: peerPID, AvailableScopes: scopes,
		Categories: req.Categories, DefaultScope: preselect, Repeats: repeats,
		ScopeText: scopeText,
	}, func() {
		if g.emitEvent != nil {
			g.emitEvent(event.KindGuardPrompt, req.Agent+"/"+req.RuleID)
		}
	})
	if ctx.Err() != nil {
		if g.serverDone != nil && g.serverDone() {
			return guard.Decision{}, errDaemonShuttingDown
		}
		// The hook stopped waiting (its own deadline, or the harness killed
		// it) and denied the call itself: an answer that lands now never
		// reached the agent, so it saves no rule and is recorded as a deny.
		d = guard.Decision{Verdict: "deny", Scope: "once", Reason: "withdrawn"}
	}
	if d.Scope == "always" && d.Reason == "" {
		// Only a saved rule is audited. An unsaved one answers this request
		// once and the failure stays in write health.
		if err := g.store.PutGuardRule(store.GuardRule{Agent: req.Agent, RuleID: req.RuleID, Decision: d.Verdict, Source: "prompt"}); err == nil {
			g.store.PutAudit(store.AuditEntry{Action: "guard-rule", Rule: req.Agent + "/" + req.RuleID, ToMode: d.Verdict})
		} else {
			d.Scope = "once"
		}
	}
	record(d)
	if (d.Reason == "timeout" || d.Reason == "queue-full") && g.emitEvent != nil {
		tool := req.Tool
		if len(tool) > 64 || !guardTokenRE.MatchString(tool) {
			tool = ""
		}
		g.emitEvent(event.KindGuardResolved, d.Reason+":"+req.Agent+":"+tool)
	}
	// Downstream fleet delivery: every resolved decision (cached, prompt, or
	// timeout-deny) is observable. Payload carries no secret material — paths
	// and rule ids only, mirroring what the console already shows.
	if g.fleetSinks != nil {
		g.fleetSinks.PublishGuardDecision(map[string]any{
			"agent": req.Agent, "tool": req.Tool, "path": req.Path,
			"rule_id": req.RuleID, "verdict": d.Verdict, "scope": d.Scope,
			"reason": d.Reason, "ts": time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
	return d, nil
}

// offeredScope reports whether the prompt listed this permission. The
// sentences on a choice are not part of that identity.
func offeredScope(scopes []model.ScopeChoice, choice model.ScopeChoice) bool {
	return slices.ContainsFunc(scopes, func(s model.ScopeChoice) bool {
		return s.Kind == choice.Kind && s.Expiry == choice.Expiry && s.Category == choice.Category
	})
}

func (g *guardHandlers) handleGuardPending(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if g.guardBroker == nil {
		writeJSON(w, []guard.Pending{})
		return
	}
	pending := g.guardBroker.Pending()
	if g.store != nil {
		// Advisory only: the human still resolves the prompt.
		attachGuardAdvice(g.store, pending)
	}
	// Keep the API response oldest-first by timestamp.
	sort.Slice(pending, func(i, j int) bool { return pending[i].TS < pending[j].TS })
	writeJSON(w, pending)
}

type guardResolveRequest struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"` // allow | deny
	Scope   string `json:"scope"`   // once | always | session | exact | standing
	Expiry  string `json:"expiry,omitempty"`
	// Category: the permission covers the request's send kinds, not its sinks.
	Category bool `json:"category,omitempty"`
}

// GuardResolveReceipt confirms broker submission, not tool execution or a
// durable request-history write. Request outcomes are stored independently.
type GuardResolveReceipt struct {
	ID        string   `json:"id"`
	SessionID string   `json:"session_id,omitempty"`
	RuleID    string   `json:"rule_id"`
	Verdict   string   `json:"verdict"`
	Scope     string   `json:"scope"`
	Expiry    string   `json:"expiry,omitempty"`
	Category  bool     `json:"category,omitempty"`
	At        string   `json:"at"`
	ScopeIDs  []string `json:"scope_ids,omitempty"`
}

type GuardResolveResponse struct {
	Status   string               `json:"status"`
	Resolved bool                 `json:"resolved"`
	Receipt  *GuardResolveReceipt `json:"receipt,omitempty"`
}

func (g *guardHandlers) handleGuardResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if g.guardBroker == nil {
		http.Error(w, "guard not enabled", http.StatusServiceUnavailable)
		return
	}
	limitBody(w, r)
	var req guardResolveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" ||
		(req.Verdict != "allow" && req.Verdict != "deny") ||
		(req.Scope != "once" && req.Scope != "always" && req.Scope != "session" && req.Scope != "exact" && req.Scope != "standing") ||
		(req.Scope == "exact" && (req.Expiry != "24h" && req.Expiry != "7d")) || (req.Scope != "exact" && req.Expiry != "") {
		http.Error(w, `Invalid payload: {"id","verdict":"allow|deny","scope":"once|always|session|exact|standing"}`, http.StatusBadRequest)
		return
	}
	scoped := req.Scope == "session" || req.Scope == "exact" || req.Scope == "standing"
	if (scoped && req.Verdict != "allow") || (req.Category && !scoped) {
		http.Error(w, `Invalid payload: session, exact and standing answers allow; "category" needs one of them`, http.StatusBadRequest)
		return
	}
	var pend *guard.Pending
	for _, p := range g.guardBroker.Pending() {
		if p.ID == req.ID {
			pend = &p
			break
		}
	}
	if req.Scope == "always" && req.Verdict == "allow" && pend != nil && pend.RuleID == model.EgressRule {
		http.Error(w, "Invalid payload: this request does not offer that permission", http.StatusBadRequest)
		return
	}
	choice := model.ScopeChoice{Kind: req.Scope, Expiry: req.Expiry, Category: req.Category}
	// One permission per send kind for a category answer, else one for the
	// exact sinks. IDs derive from the request so the receipt names them.
	grantID := func(i int) string {
		if !req.Category {
			return req.ID
		}
		return req.ID + "-" + strconv.Itoa(i+1)
	}
	decision := guard.Decision{Verdict: req.Verdict, Scope: req.Scope, ResolutionID: req.ID}
	var prepare func(context.Context, guard.Pending) (func() error, func(), error)
	if scoped && !req.Category {
		decision.ScopeIDs = []string{grantID(0)}
	}
	if scoped && req.Category && pend != nil {
		for i := range pend.Categories {
			decision.ScopeIDs = append(decision.ScopeIDs, grantID(i))
		}
	}
	if scoped {
		prepare = func(ctx context.Context, p guard.Pending) (func() error, func(), error) {
			if g.guardIdentity == nil || p.PeerPID <= 0 {
				return nil, nil, fmt.Errorf("identity unavailable; choose once")
			}
			// Disclosure text is not part of which permission was offered.
			if !offeredScope(p.AvailableScopes, choice) {
				return nil, nil, fmt.Errorf("this request does not offer that permission")
			}
			got, valid := g.guardIdentity(p.PeerPID, p.SessionID)
			if !valid || config.CanonicalAgentName(got.Agent) != config.CanonicalAgentName(p.Agent) || got.Workspace != p.Workspace || got.ReaderExe != p.ReaderExe {
				return nil, nil, fmt.Errorf("identity changed; choose once")
			}
			got.RuleID = p.RuleID
			got.ResourcePath = p.Path
			got.Operation = "guard:" + p.Tool
			choice.Apply(&got, time.Now().UTC())
			grants := []model.DecisionScope{got}
			if req.Category {
				if len(p.Categories) == 0 || len(p.Categories) != len(decision.ScopeIDs) {
					return nil, nil, fmt.Errorf("this request names no send kind; choose this send")
				}
				grants = categoryScopes(got, p.Categories)
			}
			for i := range grants {
				grants[i].ID = grantID(i)
			}
			return g.store.PrepareDecisionScopes(ctx, grants)
		}
	}
	if req.Scope == "always" && req.Verdict == "allow" {
		// An egress prompt never offers a rule-wide allow: it would cover
		// every sink, workspace and executable for the agent.
		prepare = func(_ context.Context, p guard.Pending) (func() error, func(), error) {
			if p.RuleID == model.EgressRule {
				return nil, nil, fmt.Errorf("this request does not offer that permission")
			}
			return nil, nil, nil
		}
	}
	ok, err := g.guardBroker.ResolveWith(req.ID, decision, prepare)
	if err != nil {
		http.Error(w, "Permission could not be saved. Refresh requests before trying again. "+err.Error(), 503)
		return
	}
	if ok {
		g.emitEvent(event.KindGuardResolved, req.Verdict+"/"+req.Scope)
		if pend != nil {
			label := "ok"
			if req.Verdict == "deny" {
				label = "not_ok"
			}
			g.saveLabel(model.OperatorLabel{Kind: "guard", Rule: pend.RuleID, Agent: pend.Agent, Pattern: pend.Path,
				Label: label, Source: "guard-" + req.Verdict})
		}
	}
	response := GuardResolveResponse{Status: "ok", Resolved: ok}
	if ok && pend != nil {
		response.Receipt = &GuardResolveReceipt{ID: req.ID, SessionID: pend.SessionID, RuleID: pend.RuleID, Verdict: req.Verdict, Scope: req.Scope, Expiry: req.Expiry, Category: req.Category, At: time.Now().UTC().Format(time.RFC3339Nano), ScopeIDs: decision.ScopeIDs}
	}
	writeJSON(w, response)
}

// handleGuardPathAllow manages per-path guard exceptions: list (GET),
// add (POST {"agent","rule_id","path"}), revoke (DELETE ?agent=&rule_id=&path=).
// A path allow is narrower than a rule allow: it approves one file (and its
// descendants) instead of every path the rule matches. Mutations audited.
func (g *guardHandlers) handleGuardPathAllow(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		allows, err := g.store.ListGuardPathAllows(200)
		if err != nil {
			http.Error(w, "File exceptions are unavailable. Refresh before changing policy.", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, allows)
	case http.MethodPost:
		if g.guardBroker == nil {
			http.Error(w, "guard not enabled", http.StatusServiceUnavailable)
			return
		}
		limitBody(w, r)
		var req struct {
			Agent  string `json:"agent"`
			RuleID string `json:"rule_id"`
			Path   string `json:"path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Agent == "" || req.RuleID == "" || req.Path == "" ||
			!guardTokenRE.MatchString(req.Agent) || !guardTokenRE.MatchString(req.RuleID) {
			http.Error(w, `Invalid payload: {"agent","rule_id","path"} (agent/rule_id must match ^[A-Za-z0-9_.-]+$)`, http.StatusBadRequest)
			return
		}
		if !strings.HasPrefix(req.Path, "/") || len(req.Path) > 1024 || strings.Contains(req.Path, "\x00") {
			http.Error(w, "path must be an absolute filesystem path", http.StatusBadRequest)
			return
		}
		if err := g.store.PutGuardPathAllow(store.GuardPathAllow{Agent: req.Agent, RuleID: req.RuleID, Path: req.Path}); err != nil {
			http.Error(w, "could not save the file exception", http.StatusInternalServerError)
			return
		}
		g.saveLabel(model.OperatorLabel{Kind: "file", Rule: req.RuleID, Agent: req.Agent, Pattern: req.Path, Label: "ok", Source: "allow-path"})
		g.store.PutAudit(store.AuditEntry{
			Action: "guard-path-allow", Rule: req.Agent + "/" + req.RuleID,
			Detail: "allowed path " + req.Path,
		})
		g.emitEvent(event.KindGuardResolved, "path-allow")
		writeJSON(w, map[string]any{"status": "ok", "agent": req.Agent, "rule_id": req.RuleID, "path": req.Path})
	case http.MethodDelete:
		agent := r.URL.Query().Get("agent")
		ruleID := r.URL.Query().Get("rule_id")
		path := r.URL.Query().Get("path")
		if agent == "" || ruleID == "" || path == "" ||
			!guardTokenRE.MatchString(agent) || !guardTokenRE.MatchString(ruleID) {
			http.Error(w, "agent, rule_id and path required", http.StatusBadRequest)
			return
		}
		removed, err := g.store.DeleteGuardPathAllow(agent, ruleID, path)
		if err != nil {
			http.Error(w, "Could not revoke the file exception. Refresh before trying again.", http.StatusServiceUnavailable)
			return
		}
		if removed {
			g.store.PutAudit(store.AuditEntry{Action: "guard-path-allow-revoke", Rule: agent + "/" + ruleID, Detail: "revoked path " + path})
		}
		writeJSON(w, map[string]any{"status": "ok", "removed": removed})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleGuardRules lists stored decisions (GET) and revokes one (DELETE ?agent=&rule_id=).
func (g *guardHandlers) handleGuardRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := g.store.ListGuardRules(200)
		if err != nil {
			http.Error(w, "Guard decisions are unavailable. Refresh before changing policy.", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, rules)
	case http.MethodDelete:
		agent := r.URL.Query().Get("agent")
		ruleID := r.URL.Query().Get("rule_id")
		if agent == "" || ruleID == "" || !guardTokenRE.MatchString(agent) || !guardTokenRE.MatchString(ruleID) {
			http.Error(w, "agent and rule_id required, matching ^[A-Za-z0-9_.-]+$", http.StatusBadRequest)
			return
		}
		removed, err := g.store.DeleteGuardRule(agent, ruleID)
		if err != nil {
			http.Error(w, "Could not revoke the guard decision. Refresh before trying again.", http.StatusServiceUnavailable)
			return
		}
		if removed {
			g.store.PutAudit(store.AuditEntry{Action: "guard-rule-revoke", Rule: agent + "/" + ruleID})
		}
		writeJSON(w, map[string]any{"status": "ok", "removed": removed})
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}
