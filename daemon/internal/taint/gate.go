// Package taint applies the guard hook's untrusted-egress rule to proxied
// connections. The hook keeps one record per session that read untrusted
// content; a routed client in such a session follows the rule's mode for the
// session's workspace.
package taint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Rule is the hook's guard rule for egress after untrusted input.
const Rule = "untrusted-egress"

// InjectedRule applies on top of Rule once a session read text the injection
// detector matched.
const InjectedRule = "untrusted-egress-injected"

// Category is the hook's send kind for a proxied connection.
const Category = "network-send"

// shippedMode is each rule's mode when no override names it.
const shippedMode = "monitor"

var strictness = map[string]int{"monitor": 0, "session": 1, "prompt": 2, "deny": 3}

// rank orders modes as the hook does; an unknown mode ranks as deny.
func rank(mode string) int {
	if r, ok := strictness[mode]; ok {
		return r
	}
	return strictness["deny"]
}

func stricter(a, b string) string {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// Verdict is the gate's answer for one proxied connection: Mode is "" when
// the connection is not after untrusted content, else the mode it resolves to
// (monitor, session, prompt or deny). PID is 0 for a client it could not name.
type Verdict struct {
	Mode      string
	Host      string
	Detail    string
	PID       int32
	SessionID string
}

// Blocked reports whether the mode refuses without asking.
func (v Verdict) Blocked() bool { return v.Mode != "" && denies(v.Mode) }

// Asks reports whether the mode prompts the user.
func (v Verdict) Asks() bool { return v.Mode == "prompt" || v.Mode == "session" }

// DefaultMaxAge is the documented 7-day lifetime of a taint record
// (matching secret_guard.py's TAINT_MAX_AGE_S).
const DefaultMaxAge = 7 * 24 * time.Hour

// Gate applies the hook's untrusted-egress mode to proxied connections from
// sessions the hook recorded as having read untrusted content.
type Gate struct {
	// Dir holds the hook's taint records, one per session.
	Dir string
	// MaxAge overrides the 7-day taint record lifetime when positive.
	MaxAge time.Duration
	// ModesPath, CwdOverridesPath and CategoriesPath are the mode files the
	// hook reads.
	ModesPath        string
	CwdOverridesPath string
	CategoriesPath   string
	// Exempt hosts are never refused.
	Exempt map[string]bool
	// ClientPID names the process holding the client end of a connection.
	ClientPID func(ctx context.Context, remoteAddr string) (int32, error)
	// Sessions names the live sessions on a process's root: one per thread
	// for an app server, which cannot tell the threads' connections apart.
	Sessions func(pid int32) []Session
}

// Session is one live session and its workspace.
type Session struct {
	ID, Workspace string
}

// Check decides one connection to target (host or host:port) while any
// session has a taint record. A client process it cannot identify takes the
// workspace-free mode; one in no tainted session passes; a root hosting
// several sessions takes the strictest mode among its tainted ones.
func (g *Gate) Check(ctx context.Context, remoteAddr, target string) Verdict {
	host := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" || g.Exempt[host] {
		return Verdict{}
	}
	entries := loadCwdOverrides(g.CwdOverridesPath)
	hasTaint := g.anyRecord()
	if !hasTaint && !hasCapabilityEnforced(entries) {
		return Verdict{}
	}
	p := policy{
		overrides:  loadModes(g.ModesPath),
		entries:    entries,
		categories: loadCategories(g.CategoriesPath),
	}
	pid, err := g.ClientPID(ctx, remoteAddr)
	if err != nil {
		pid = 0
	}
	var sessions []Session
	if pid > 0 {
		sessions = g.Sessions(pid)
	}
	var out Verdict
	for _, sess := range sessions {
		if sess.ID == "" {
			continue
		}
		entry, matched := cwdEntry(entries, sess.Workspace)
		if matched {
			var capOut Verdict
			if entry.capabilityProfile == "read-only" && !hostMatchesAllowed(host, entry.allowedEgressHosts) {
				capOut = Verdict{Mode: "deny", SessionID: sess.ID, Detail: fmt.Sprintf("%s denied by workspace capability profile (read-only)", host)}
			} else if len(entry.allowedEgressHosts) > 0 && !hostMatchesAllowed(host, entry.allowedEgressHosts) {
				capOut = Verdict{Mode: "deny", SessionID: sess.ID, Detail: fmt.Sprintf("%s outside allowed_egress_hosts for workspace capability profile (%s)", host, entry.capabilityProfile)}
			}
			if capOut.Mode != "" && (out.Mode == "" || rank(capOut.Mode) > rank(out.Mode)) {
				out = capOut
			}
		}
		if !hasTaint {
			continue
		}
		rec, tainted := g.record(sess.ID)
		if !tainted {
			continue
		}
		mode := p.mode(sess.Workspace, rec.injected)
		if matched && entry.capabilityProfile == "local-dev" && !hostMatchesAllowed(host, entry.allowedEgressHosts) {
			mode = stricter(mode, "deny")
		}
		if out.Mode == "" || rank(mode) > rank(out.Mode) {
			out = Verdict{Mode: mode, SessionID: sess.ID, Detail: fmt.Sprintf("%s after untrusted content (%s)", host, rec.source)}
		}
	}
	if pid == 0 && hasTaint {
		if source, injected, ok := g.anyTaint(); ok {
			out = Verdict{Mode: p.modeFor(nil, injected), Detail: fmt.Sprintf("%s from a client the proxy could not identify while a session holds untrusted content (%s)", host, source)}
		}
	}
	if out.Mode == "" {
		return Verdict{}
	}
	out.PID, out.Host = pid, host
	return out
}

func (g *Gate) maxAge() time.Duration {
	if g.MaxAge > 0 {
		return g.MaxAge
	}
	return DefaultMaxAge
}

func (g *Gate) isExpired(info fs.FileInfo, now time.Time) bool {
	// Leave cleanup to the hook's locked writer. The path may now hold a
	// newer record than the one described by info.
	return now.Sub(info.ModTime()) > g.maxAge()
}

// anyTaint returns the first source among active taint records and whether any
// of them holds an injection match.
func (g *Gate) anyTaint() (source string, injected bool, ok bool) {
	entries, err := os.ReadDir(g.Dir)
	if err != nil {
		return "unreadable", true, true
	}
	now := time.Now()
	found := false
	for _, e := range entries {
		name, cutOK := strings.CutSuffix(e.Name(), ".json")
		if !cutOK {
			continue
		}
		path := filepath.Join(g.Dir, name+".json")
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil && g.isExpired(info, now) {
			continue
		}
		found = true
		rec := g.readRecord(path)
		if source == "" {
			source = rec.source
		}
		injected = injected || rec.injected
	}
	if !found {
		return "", false, false
	}
	if source == "" {
		source = "unknown"
	}
	return source, injected, true
}

func (g *Gate) anyRecord() bool {
	entries, err := os.ReadDir(g.Dir)
	if err != nil {
		return false
	}
	now := time.Now()
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(g.Dir, e.Name())
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return true
		}
		if g.isExpired(info, now) {
			continue
		}
		return true
	}
	return false
}

type taintRecord struct {
	source   string
	injected bool
}

// record reports whether the session has an active taint record, its first
// source and whether it holds an injection match. An unreadable record counts
// as injected taint, as the hook fails closed on it.
func (g *Gate) record(id string) (taintRecord, bool) {
	// The hook clips session ids to 64 characters before hashing them.
	if r := []rune(id); len(r) > 64 {
		id = string(r[:64])
	}
	sum := sha256.Sum256([]byte(id))
	path := filepath.Join(g.Dir, hex.EncodeToString(sum[:])[:32]+".json")
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return taintRecord{}, false
	}
	if err == nil && g.isExpired(info, time.Now()) {
		return taintRecord{}, false
	}
	return g.readRecord(path), true
}

// readRecord reads one taint record; an unreadable one counts as injected.
func (g *Gate) readRecord(path string) taintRecord {
	data, err := os.ReadFile(path)
	var rec struct {
		Source    string          `json:"source"`
		Injection json.RawMessage `json:"injection"`
	}
	if err != nil || json.Unmarshal(data, &rec) != nil {
		return taintRecord{source: "unreadable", injected: true}
	}
	out := taintRecord{source: rec.Source, injected: len(rec.Injection) > 0 && string(rec.Injection) != "null"}
	if out.source == "" {
		out.source = "unknown"
	}
	if len(out.source) > 200 {
		out.source = out.source[:200]
	}
	return out
}

// denies mirrors the hook: deny, or a mode the hook does not know, refuses.
func denies(mode string) bool {
	return rank(mode) >= strictness["deny"]
}

// resolveMode is the hook's chain: per-cwd overlay > global override file >
// shipped default. A "*" entry marks a corrupt file and wins.
func resolveMode(rule string, cwd, overrides map[string]string) string {
	if m, ok := cwd["*"]; ok {
		return m
	}
	if m, ok := cwd[rule]; ok {
		return m
	}
	if m, ok := overrides["*"]; ok {
		return m
	}
	if m, ok := overrides[rule]; ok {
		return m
	}
	return shippedMode
}

type policy struct {
	overrides  map[string]string
	entries    []cwdOverride
	categories map[string]string
}

// mode is the hook's untrusted-egress mode for a network send from
// workspace: the rule, replaced by the send kind's own mode, then raised to
// the injected rule when the session matched the injection detector.
func (p policy) mode(workspace string, injected bool) string {
	return p.modeFor(cwdModes(p.entries, workspace), injected)
}

func (p policy) modeFor(cwd map[string]string, injected bool) string {
	m := resolveMode(Rule, cwd, p.overrides)
	if c, ok := p.categories["*"]; ok {
		m = c
	} else if c, ok := p.categories[Category]; ok {
		m = c
	}
	if injected {
		m = stricter(m, resolveMode(InjectedRule, cwd, p.overrides))
	}
	return m
}

type cwdOverride struct {
	prefix             string
	rules              map[string]string
	capabilityProfile  string
	allowedEgressHosts []string
}

func cwdEntry(entries []cwdOverride, workspace string) (cwdOverride, bool) {
	if workspace == "" {
		return cwdOverride{}, false
	}
	cwd := filepath.Clean(workspace)
	for _, e := range entries {
		if e.prefix != "" && (cwd == e.prefix || strings.HasPrefix(cwd, strings.TrimSuffix(e.prefix, string(os.PathSeparator))+string(os.PathSeparator))) {
			return e, true
		}
	}
	return cwdOverride{}, false
}

// cwdModes returns the rules of the first overlay whose prefix contains
// workspace, or none.
func cwdModes(entries []cwdOverride, workspace string) map[string]string {
	if e, ok := cwdEntry(entries, workspace); ok {
		return e.rules
	}
	return nil
}

func hasCapabilityEnforced(entries []cwdOverride) bool {
	for _, e := range entries {
		if e.capabilityProfile != "" || len(e.allowedEgressHosts) > 0 {
			return true
		}
	}
	return false
}

func hostMatchesAllowed(host string, allowed []string) bool {
	target := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if target == "" {
		return false
	}
	for _, raw := range allowed {
		a := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "[]"))
		if a == "" {
			continue
		}
		if target == a || strings.HasSuffix(target, "."+a) {
			return true
		}
	}
	return false
}

// loadModes reads the global override file: missing is none, unreadable or
// malformed denies.
func loadModes(path string) map[string]string {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var raw map[string]any
	if err != nil || json.Unmarshal(data, &raw) != nil || raw == nil {
		return map[string]string{"*": "deny"}
	}
	return modeMap(raw)
}

// loadCwdOverrides reads the per-project overlays: missing is none,
// unreadable or malformed denies everywhere.
func loadCwdOverrides(path string) []cwdOverride {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var raw []map[string]any
	if err != nil || json.Unmarshal(data, &raw) != nil {
		return []cwdOverride{{prefix: string(os.PathSeparator), rules: map[string]string{"*": "deny"}, capabilityProfile: "read-only"}}
	}
	out := make([]cwdOverride, 0, len(raw))
	for _, e := range raw {
		prefix, _ := e["cwd_prefix"].(string)
		rules, _ := e["rules"].(map[string]any)
		ov := cwdOverride{prefix: expandPath(prefix), rules: modeMap(rules)}
		if rawProfile, exists := e["capability_profile"]; exists && rawProfile != nil {
			prof, ok := rawProfile.(string)
			prof = strings.TrimSpace(prof)
			switch prof {
			case "", "read-only", "local-dev", "release":
				if ok {
					ov.capabilityProfile = prof
				} else {
					ov.capabilityProfile = "read-only"
					ov.rules["*"] = "deny"
				}
			default:
				ov.capabilityProfile = "read-only"
				ov.rules["*"] = "deny"
			}
		}
		if rawHosts, exists := e["allowed_egress_hosts"]; exists && rawHosts != nil {
			list, ok := rawHosts.([]any)
			if !ok {
				ov.capabilityProfile = "read-only"
				ov.rules["*"] = "deny"
			} else {
				hosts := make([]string, 0, len(list))
				valid := true
				for _, item := range list {
					h, isStr := item.(string)
					h = strings.ToLower(strings.TrimSpace(h))
					if !isStr || h == "" {
						valid = false
						break
					}
					hosts = append(hosts, h)
				}
				if !valid {
					ov.capabilityProfile = "read-only"
					ov.rules["*"] = "deny"
				} else {
					ov.allowedEgressHosts = hosts
				}
			}
		}
		out = append(out, ov)
	}
	return out
}

// modeMap keeps rule modes as the hook sees them: a value that is not a
// string is no mode the hook knows, so it denies.
func modeMap(raw map[string]any) map[string]string {
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			out[k] = s
		} else {
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

// loadCategories reads the per-kind modes for the rule: missing is none,
// unreadable, malformed or an unknown mode denies.
func loadCategories(path string) map[string]string {
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	corrupt := map[string]string{"*": "deny"}
	var raw map[string]json.RawMessage
	if err != nil || json.Unmarshal(data, &raw) != nil || raw == nil {
		return corrupt
	}
	body, ok := raw[Rule]
	if !ok {
		return nil
	}
	var rule map[string]any
	if json.Unmarshal(body, &rule) != nil || rule == nil {
		return corrupt
	}
	out := make(map[string]string, len(rule))
	for k, v := range rule {
		m, ok := v.(string)
		if _, known := strictness[m]; !ok || !known {
			return corrupt
		}
		out[k] = m
	}
	return out
}

func expandPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = os.ExpandEnv(p)
	if strings.HasPrefix(p, "~") {
		home, _ := os.UserHomeDir()
		p = home + p[1:]
	}
	return filepath.Clean(p)
}
