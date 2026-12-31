package correlate

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/agents"
	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/hostid"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/proxy"
	"github.com/cavi-ai/secure-agent/daemon/internal/sensitive"
	"github.com/cavi-ai/secure-agent/daemon/internal/testvalue"
)

type readMark struct {
	sessionID string
	at        time.Time
	path      string
	cat       sensitive.Category
	rule      string
	pid       int32      // the process that opened the file
	exe       string     // its executable, when the event carried one
	kind      event.Kind // file open, or an agent tool read (plugin action)
	chain     []int32    // pid up to its nearest agent ancestor (tagger chain)
	consumed  bool
}

type connMark struct {
	sessionID string
	at        time.Time
	host      string
	port      int
	pid       int32   // the process that connected
	exe       string  // executable at observation, never inferred from the reader
	chain     []int32 // pid up to its nearest agent ancestor (tagger chain)
	consumed  bool
}

const window = 60 * time.Second

// maxUninspectedTracked bounds the uninspected-egress set. Without a cap it
// gains one entry per distinct agent|host pair for the life of the daemon. The
// metric is a blind-spot indicator, not an audit trail: once saturated it stays
// saturated (and signals "lots of distinct egress") rather than growing forever.
const maxUninspectedTracked = 4096

// UninspectedWindow is the rolling window the headline count answers over —
// "how many distinct endpoints bypassed inspection RECENTLY", not "since the
// daemon last restarted". A lifetime count inflates monotonically and stops
// meaning anything (operators watched it sit near the thousands for weeks).
const UninspectedWindow = 24 * time.Hour

// uninspectedRetention bounds how long a silent pair is kept for the
// drill-down — long enough to explain a past spike, short enough that the
// set cannot accumulate dead weight forever.
const uninspectedRetention = 7 * 24 * time.Hour

// uninspectedEntry tracks one agent|host pair seen bypassing the proxy.
type uninspectedEntry struct {
	count     int
	lastSeen  time.Time
	firstSeen time.Time
	// sessionID is the most recent session that reached this host — the
	// "which run dialed it" context the operator needs before allowing.
	sessionID string
	// infraApp is set when the connecting family is infra (an IDE, the
	// Claude app, a model server): not agent egress.
	infraApp bool
}

type Correlator struct {
	mu          sync.Mutex
	tagger      *agents.Tagger
	classifier  sensitive.Classifier
	cfg         config.Config
	marks       map[int32][]readMark
	owned       map[int32][]ownMark // files each agent root's tree wrote
	conns       map[int32][]connMark
	uninspected map[string]*uninspectedEntry // distinct "agent|host" egress not seen via the proxy
	// lastFire[rule|pid|subject] — repeat suppression: identical accesses
	// within a rule's window collapse to one flag. An agent touching the
	// same keychain file or leaking to the same host every few minutes is
	// ONE pattern, not a new incident per fire.
	lastFire map[string]time.Time
	// Rejection undo records belong only to flags from the latest Observe.
	// They are discarded on persistence resolution or the next observation.
	persistenceUndo map[string][]func()
	// launchWriters[path] is the last agent that created, changed or deleted
	// a file in a launchd agent or daemon directory.
	launchWriters map[string]launchWriter
	// trustWriters[subject] is the last agent that wrote an app bundle,
	// installer package or configuration profile file.
	trustWriters map[string]trustWriter
	// allowlistOverrides supplies user-approved hosts (console suggestions) on
	// top of the config allowlist. Nil unless supplied in Hooks.
	allowlistOverrides func(agent string) []string
	// isMuted answers whether a (rule, host) pair has been dispositioned away
	// by the operator for agent. Nil unless supplied in Hooks.
	isMuted    func(rule, host, agent string) bool
	mutedCount int
	// onUninspected fires once when an endpoint first crosses the suggestion
	// threshold — the advisor's cue to pre-assess the host before the
	// operator ever sees the suggestion. Nil unless supplied in Hooks.
	onUninspected func(agent, host string)
	// folded[pattern] is the flag a read-then-connect pattern raised in the
	// current window; repeats queue in repeats until Observe unlocks and
	// hands them to onRepeat.
	folded           map[string]foldedFlag
	repeats          []flagRepeat
	onRepeat         func(flagID string, at time.Time)
	isOpenFlag       func(string) bool
	ownerUseCount    int
	isExpected       func(keys []string, at time.Time) bool
	isScopedExpected func([]model.DecisionScope, int32) bool
	expectedCount    int
	lastEviction     time.Time
	// stateDir is the daemon's state directory; empty when the store is in memory.
	stateDir string
}

// Hooks are fixed at New. OnUninspected runs with the correlator lock held
// and must only enqueue; OnRepeat runs after Observe releases that lock.
// Without OpenFlag, read-then-connect folding falls back to its in-memory window.
type Hooks struct {
	AllowlistOverrides func(string) []string
	Muted              func(rule, host, agent string) bool
	OnUninspected      func(agent, host string)
	OnRepeat           func(string, time.Time)
	Expected           func([]string, time.Time) bool
	ScopedExpected     func([]model.DecisionScope, int32) bool
	OpenFlag           func(string) bool
	OpenReadFlags      []model.Flag
}

func New(tagger *agents.Tagger, classifier sensitive.Classifier, cfg config.Config, hooks Hooks) *Correlator {
	c := &Correlator{
		tagger:             tagger,
		classifier:         classifier,
		cfg:                cfg,
		marks:              make(map[int32][]readMark),
		owned:              make(map[int32][]ownMark),
		conns:              make(map[int32][]connMark),
		uninspected:        make(map[string]*uninspectedEntry),
		allowlistOverrides: hooks.AllowlistOverrides,
		isMuted:            hooks.Muted,
		onUninspected:      hooks.OnUninspected,
		onRepeat:           hooks.OnRepeat,
		isExpected:         hooks.Expected,
		isScopedExpected:   hooks.ScopedExpected,
		isOpenFlag:         hooks.OpenFlag,
	}
	c.restoreOpenReadFlags(hooks.OpenReadFlags)
	if cfg.DBPath != "" {
		dir, err := filepath.Abs(filepath.Dir(cfg.DBPath))
		if err != nil {
			log.Printf("secure-agentd: cannot resolve monitor state directory: %v", err)
		} else {
			c.stateDir = dir
		}
	}
	return c
}

// UninspectedSummary is one agent+host pair observed bypassing inspection.
type UninspectedSummary struct {
	Agent     string    `json:"agent"`
	Host      string    `json:"host"`
	Count     int       `json:"count"`
	FirstSeen time.Time `json:"first_seen,omitempty"`
	LastSeen  time.Time `json:"last_seen"`
	// SessionID is the most recent session that reached this host.
	SessionID string `json:"session_id,omitempty"`
	// Infra names the CDN/cloud org when the endpoint is known infrastructure
	// (hostid.InfraOrg) — empty for genuinely unknown destinations. UIs
	// escalate only the unknown kind; infra rows collapse into a coverage note.
	Infra string `json:"infra,omitempty"`
	// Identity is hostid.IdentifyCached(host): the owning org (vendor API,
	// cloud) and cached reverse name. Never a network lookup.
	Identity hostid.EndpointIdentity `json:"identity"`
	// AgentKind is "infra" when Agent is an infra family (an IDE, the Claude
	// app, a model server); empty for agents. Infra rows never join the
	// headline count.
	AgentKind string `json:"agent_kind,omitempty"`
}

// UninspectedEgressSummary lists the observed blind-spot endpoints, most
// frequent first — the input for the console's allowlist suggestions.
func (c *Correlator) UninspectedEgressSummary() []UninspectedSummary {
	return c.UninspectedEgressSummarySince(time.Time{})
}

// UninspectedEgressSummarySince lists blind-spot endpoints last seen at or
// after since (zero time = no window), most frequent first. Powers the
// console's drill-down behind the posture warning.
func (c *Correlator) UninspectedEgressSummarySince(since time.Time) []UninspectedSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneUninspectedLocked(time.Now())
	out := make([]UninspectedSummary, 0, len(c.uninspected))
	for key, e := range c.uninspected {
		if !since.IsZero() && e.lastSeen.Before(since) {
			continue
		}
		agent, host, _ := strings.Cut(key, "|")
		s := UninspectedSummary{Agent: agent, Host: host, Count: e.count,
			FirstSeen: e.firstSeen, LastSeen: e.lastSeen, SessionID: e.sessionID, Infra: hostid.InfraOrg(host),
			Identity: hostid.IdentifyCached(host)}
		if e.infraApp {
			s.AgentKind = config.AgentKindInfra
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// pruneUninspectedLocked drops pairs silent for longer than the retention —
// the set is a blind-spot indicator, not an audit trail. Lock held by caller.
func (c *Correlator) pruneUninspectedLocked(now time.Time) {
	cutoff := now.Add(-uninspectedRetention)
	for k, e := range c.uninspected {
		if e.lastSeen.Before(cutoff) {
			delete(c.uninspected, k)
		}
	}
}

// NoteAllowlistAdded drops the agent|host pair from the blind-spot set once
// the user approves it — the metric should reflect what is STILL unseen.
func (c *Correlator) NoteAllowlistAdded(agent, host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h := strings.ToLower(host)
	for _, name := range agentAliases(agent) {
		delete(c.uninspected, name+"|"+h)
	}
}

// MutedCount reports how many flags were suppressed by dispositions — proof
// the operator's "stop telling me" is working, not a hidden silence.
func (c *Correlator) MutedCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.mutedCount
}

// UninspectedEgressCount reports the number of distinct agent+host egress
// endpoints observed connecting directly (not via the local inspection proxy,
// which agents reach on 127.0.0.1). It is a coverage/blind-spot signal, not an
// alarm, so it is surfaced as a metric rather than a per-connection flag.
func (c *Correlator) UninspectedEgressCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneUninspectedLocked(time.Now())
	return len(c.uninspected)
}

// UninspectedEgressCountWindow counts only pairs seen within d — the rolling
// headline number the UIs show, so the metric answers "what is bypassing
// inspection NOW" instead of growing monotonically for the daemon's lifetime.
// Known CDN/cloud infrastructure (hostid.InfraOrg) and the egress of infra families
// (IDEs, the Claude app, model servers) are reported separately via
// UninspectedInfraCountWindow and never join the headline: 130 Cloudflare
// IPs is one routing note, not 130 findings, and an IDE is not an agent.
func (c *Correlator) UninspectedEgressCountWindow(d time.Duration) int {
	unknown, _ := c.uninspectedCountSplit(d)
	return unknown
}

// UninspectedInfraCountWindow counts in-window pairs to known CDN/cloud
// infrastructure or from infra families — the dimmed "routing coverage"
// figure.
func (c *Correlator) UninspectedInfraCountWindow(d time.Duration) int {
	_, infra := c.uninspectedCountSplit(d)
	return infra
}

func (c *Correlator) uninspectedCountSplit(d time.Duration) (unknown, infra int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pruneUninspectedLocked(time.Now())
	cutoff := time.Now().Add(-d)
	for key, e := range c.uninspected {
		if !e.lastSeen.After(cutoff) {
			continue
		}
		_, host, _ := strings.Cut(key, "|")
		if e.infraApp || hostid.InfraOrg(host) != "" {
			infra++
		} else {
			unknown++
		}
	}
	return
}

func isLocalhost(host string) bool {
	switch host {
	case "127.0.0.1", "::1", "localhost", "":
		return true
	}
	return strings.HasPrefix(host, "127.") || isOwnAddress(host)
}

// ownAddrTTL bounds how stale the interface address set may be: Wi-Fi and VPN
// addresses change while the daemon runs.
const ownAddrTTL = 30 * time.Second

var ownAddrs struct {
	sync.Mutex
	at  time.Time
	set map[netip.Addr]bool
}

// isOwnAddress reports whether host is one of this machine's interface
// addresses (LAN, VPN): a connection to it never leaves the host.
func isOwnAddress(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ownAddrs.Lock()
	defer ownAddrs.Unlock()
	if ownAddrs.set == nil || time.Since(ownAddrs.at) > ownAddrTTL {
		set := map[netip.Addr]bool{}
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok {
					if addr, ok := netip.AddrFromSlice(n.IP); ok {
						set[addr.Unmap()] = true
					}
				}
			}
		}
		ownAddrs.set, ownAddrs.at = set, time.Now()
	}
	return ownAddrs.set[ip.WithZone("").Unmap()]
}

// keychainRepeatWindow: repeats of the same (pid, keychain path) access
// within this window are the same pattern — one flag, not a flood.
const keychainRepeatWindow = 15 * time.Minute

// Repeat windows per rule: identical fires within the window are ONE
// pattern. Tuned per rule — TCC writes are rare (long window), proxy leaks
// recur while an agent runs (short window).
var repeatWindows = map[string]time.Duration{
	"keychain-access":              15 * time.Minute,
	"keychain-security-cli":        15 * time.Minute,
	"tcc-tamper":                   60 * time.Minute,
	"launch-item-change":           60 * time.Minute,
	"trust-change":                 60 * time.Minute,
	"xprotect-detection":           60 * time.Minute,
	"proxy-secret-leak":            5 * time.Minute,
	"proxy-inspection-incomplete":  5 * time.Minute,
	"proxy-prompt-injection":       15 * time.Minute,
	"mcp-tool-poisoning":           15 * time.Minute,
	"mcp-tool-poisoning-monitored": 15 * time.Minute,
	"mcp-rug-pull":                 15 * time.Minute,
	"secret-in-transcript":         15 * time.Minute,
	// One per client process and host: a monitored session's connections
	// would otherwise flag each request.
	"proxy-untrusted-egress-monitored": 60 * time.Minute,
	// One per process and path: a tool rewriting a file fires on every write.
	"monitor-state-write": 15 * time.Minute,
}

// shouldFlag reports whether this (rule, pid, subject) fire is new within
// the rule's repeat window. Returns false (and records the fire) when a
// repeat within the window was already flagged — the caller drops it.
// Callers hold c.mu.
func (c *Correlator) shouldFlag(flagID, rule string, pid int32, subject string, ts time.Time, window time.Duration) bool {
	if c.lastFire == nil {
		c.lastFire = map[string]time.Time{}
	}
	key := fmt.Sprintf("%s|%d|%s", rule, pid, subject)
	if last, ok := c.lastFire[key]; ok && ts.Sub(last) < window {
		return false
	}
	previous, existed := c.lastFire[key]
	c.recordPersistenceUndoLocked(flagID, func() {
		if existed {
			c.lastFire[key] = previous
		} else {
			delete(c.lastFire, key)
		}
	})
	c.lastFire[key] = ts
	return true
}

func (c *Correlator) Observe(e event.Event) []model.Flag {
	c.mu.Lock()
	c.persistenceUndo = nil
	flags := c.observeLocked(e)
	c.stampProcessLocked(flags)
	repeats, onRepeat := c.repeats, c.onRepeat
	c.repeats = nil
	c.mu.Unlock()
	if onRepeat != nil {
		for _, r := range repeats {
			onRepeat(r.id, r.at)
		}
	}
	return flags
}

// SensitiveFile reports whether e is a file event that counts as a secret
// read (seedsReadThenConnect) — part of the security record the store keeps
// past its row budget. The system trust store never counts, and a keychain
// file only when a byte-copy tool opened it: every TLS client opens both.
func (c *Correlator) SensitiveFile(e event.Event) bool {
	switch e.Kind {
	case event.KindFileOpen, event.KindFileWrite, event.KindFileDelete:
	default:
		return false
	}
	m, ok := c.classifier.Match(e.Path)
	return ok && seedsReadThenConnect(m.Category, e.Kind, e.ExePath)
}

// stampProcessLocked snapshots each raising process into its flag, so the
// finding still names the process after it exits.
func (c *Correlator) stampProcessLocked(flags []model.Flag) {
	for i := range flags {
		if flags[i].Process != nil || flags[i].PID <= 0 {
			continue
		}
		if p, ok := c.tagger.Snapshot(flags[i].PID); ok {
			flags[i].Process = &p
		}
	}
}

func (c *Correlator) observeLocked(e event.Event) []model.Flag {
	c.evictStaleLocked(e.TS)

	if e.Kind == event.KindProxyHit {
		ruleName, sub, severity := proxy.ClassifyProxyHit(e.Detail)
		subject := e.RemoteHost
		if ruleName == "proxy-secret-leak" && e.Payload != nil && e.Payload.IsLeak() {
			p := e.Payload
			subject = fmt.Sprintf("%s:%d|%s|%s|%s|%s|%s|%s", e.RemoteHost, e.RemotePort, e.SessionID, e.Detail, p.Layer, p.Field, p.FindingAction, p.RequestAction)
		}
		if sub == model.EvidenceSubStrippedResponseHeader {
			// Scrubbed headers must not suppress a body alert for the same host.
			subject += "|" + sub
		}
		flagID := hashFlagID(ruleName+"|"+subject, e.PID, e.TS)
		agentName := "proxy"
		if info, isAgent := c.tagger.Tag(e.PID); isAgent {
			agentName = info.Name
		}
		// Operator disposition: muted (rule, host) pairs are counted, not flagged.
		if c.isMuted != nil && (c.isMuted(ruleName, e.RemoteHost, agentName) ||
			(isLocalhost(e.RemoteHost) && c.isMuted(ruleName, "localhost", agentName))) {
			c.mutedCount++
			return nil
		}
		if !c.shouldFlag(flagID, ruleName, e.PID, subject, e.TS, repeatWindows[ruleName]) {
			return nil
		}
		return []model.Flag{
			{
				ID:        flagID,
				Rule:      ruleName,
				Severity:  severity,
				TS:        e.TS,
				PID:       e.PID,
				Agent:     agentName,
				SessionID: e.SessionID,
				Evidence: []model.EvidenceItem{{
					Kind:    "violation",
					Label:   e.Detail,
					Sub:     sub,
					Text:    fmt.Sprintf("Local proxy detected security violation '%s' while connecting to %s:%d", e.Detail, e.RemoteHost, e.RemotePort),
					Payload: e.Payload,
				}, {
					Kind:  "connect",
					Label: fmt.Sprintf("%s:%d", e.RemoteHost, e.RemotePort),
					Sub:   "destination",
				}},
			},
		}
	}

	// Transcript hits carry no pid: the harness named in Detail is the agent.
	if e.Kind == event.KindTranscriptHit {
		return c.secretInTranscriptLocked(e)
	}
	// The guard hook's pid is the harness's; the record names the harness when
	// the tagger does not know it.
	if e.Kind == event.KindPluginAction && e.Untrusted != nil {
		return c.untrustedEgressLocked(e)
	}
	// XProtect reports its own detections: no agent process is the actor.
	if e.Kind == event.KindMalwareDetected {
		return c.malwareDetectedLocked(e)
	}

	c.readTrustProfileLocked(e)
	info, isAgent := c.tagger.Tag(e.PID)
	if !isAgent && e.PPID > 1 && e.PPID != e.PID {
		// A short-lived child (cat, cp, a redirecting shell) has often
		// exited before its event is correlated. ES recorded its parent at
		// event time: the event is the parent family's, as the session
		// resolver attributes it, so its reads arm read-then-connect and its
		// staged files are the parent agent's.
		info, isAgent = c.tagger.Tag(e.PPID)
	}
	if !isAgent {
		// BTM names smd, not the writer, for a plist dropped into a launchd
		// directory: the agent that wrote that file is the actor.
		if w, ok := c.launchWriterLocked(e); ok {
			e.PID, e.PPID, e.ExePath, e.SessionID = w.pid, 0, w.exe, w.sessionID
			return c.systemChangeLocked(e, w.agent, time.Time{})
		}
		// syspolicyd reports the user's Gatekeeper override and System
		// Settings the user's profile install: the agent that wrote the app,
		// package or profile file staged the change.
		if w, subject, ok := c.trustWriterLocked(e); ok {
			if e.Kind == event.KindProfileAdd {
				e.Path = subject
			}
			e.PID, e.PPID, e.ExePath, e.SessionID = w.pid, 0, w.exe, w.sessionID
			return c.systemChangeLocked(e, w.agent, w.at)
		}
		return c.untaggedKeychainLocked(e)
	}

	rootPID := e.PID
	if len(info.Chain) > 0 {
		rootPID = info.Chain[len(info.Chain)-1]
	}

	var flags []model.Flag
	c.rememberLaunchWriterLocked(e, info.Name)
	c.rememberTrustWriterLocked(e, info.Name)
	flags = append(flags, c.stateWriteLocked(e, info.Name)...)

	switch e.Kind {
	case event.KindFileOpen, event.KindFileWrite, event.KindPluginAction:
		if m, ok := c.classifier.Match(e.Path); ok {
			cat := m.Category
			if cat == sensitive.CatKeychain {
				flags = append(flags, c.keychainAccessLocked(e, info.Name)...)
			}
			own := false
			if e.Kind == event.KindFileOpen {
				own = c.isOwnDataLocked(rootPID, e)
				if e.OpensForWrite() && c.rememberOwnLocked(rootPID, e) {
					own = true
				}
			}
			if seedsReadThenConnect(m.Category, e.Kind, e.ExePath) && c.readsContents(e) && !own {
				rm := readMark{sessionID: e.SessionID, at: e.TS, path: e.Path, cat: cat, rule: m.Rule, pid: e.PID, exe: e.ExePath, kind: e.Kind, chain: info.Chain}
				c.rememberReadLocked(rootPID, e.PID, rm)
				// A connection the family made before this read counts too:
				// the bytes may leave on a socket that was already open.
				if conns := c.recentConnsLocked(rootPID, e.PID, e.TS, window); len(conns) > 0 {
					flags = append(flags, c.readThenConnectLocked(e, info.Name, rootPID, []readMark{rm}, conns)...)
				}
			}
		}

	case event.KindExec:
		// Rule 3: keychain CLI. Any execution of macOS security(1) by a tagged
		// agent is flagged regardless of subcommand — reads (dump-keychain,
		// find-generic-password) and writes (add/modify/delete) are both
		// exfiltration and tampering vectors, and argv beyond argv[0] arrives
		// untrusted from eslogger.
		base := strings.ToLower(filepath.Base(e.ExePath))
		if base == "security" {
			if c.isMuted != nil && c.isMuted("keychain-security-cli", "*", info.Name) {
				c.mutedCount++
				return nil
			}
			flagID := hashFlagID("keychain-security-cli", e.PID, e.TS)
			if !c.shouldFlag(flagID, "keychain-security-cli", e.PID, "", e.TS, repeatWindows["keychain-security-cli"]) {
				return nil
			}
			flags = append(flags, model.Flag{
				ID:        flagID,
				Rule:      "keychain-security-cli",
				Severity:  3,
				TS:        e.TS,
				PID:       e.PID,
				Agent:     info.Name,
				SessionID: e.SessionID,
				Evidence: []model.EvidenceItem{{
					Kind:  "exec",
					Label: e.ExePath,
					Sub:   "keychain CLI",
					TS:    e.TS.Format(time.RFC3339),
					Text:  fmt.Sprintf("%s (pid %d) executed %s at %s", info.Name, e.PID, e.ExePath, e.TS.Format(time.RFC3339)),
				}},
			})
		}

	case event.KindTCCModify:
		// Rule 4: TCC tamper. An agent touching the Transparency, Consent, and
		// Control database (even reads of the service list) is probing or
		// escalating its permissions — screen recording, accessibility, and
		// automation grants are the classic over-reach targets. Severity 3:
		// there is no benign reason for an agent process to be here.
		flagID := hashFlagID("tcc-tamper", e.PID, e.TS)
		if !c.shouldFlag(flagID, "tcc-tamper", e.PID, e.Detail, e.TS, repeatWindows["tcc-tamper"]) {
			return nil
		}
		flags = append(flags, model.Flag{
			ID:        flagID,
			Rule:      "tcc-tamper",
			Severity:  3,
			TS:        e.TS,
			PID:       e.PID,
			Agent:     info.Name,
			SessionID: e.SessionID,
			Evidence: []model.EvidenceItem{{
				Kind:  "tcc",
				Label: e.Detail,
				Sub:   "privacy tamper",
				TS:    e.TS.Format(time.RFC3339),
				Text:  fmt.Sprintf("%s (pid %d) modified TCC service '%s' at %s", info.Name, e.PID, e.Detail, e.TS.Format(time.RFC3339)),
			}},
		})

	case event.KindLaunchItemAdd, event.KindLaunchItemRemove, event.KindProfileAdd, event.KindGatekeeperOverride:
		// Rules 5 and 6: an agent registering or removing a background item
		// (launch agent, daemon, login item) changes what runs after it exits;
		// installing a configuration profile or overriding Gatekeeper changes
		// what macOS trusts. Background Task Management and profile events
		// carry the instigating process, so the agent is the actor.
		flags = append(flags, c.systemChangeLocked(e, info.Name, time.Time{})...)

	case event.KindConnOpen:
		if c.isVendorHost(info.Name, e.RemoteHost) {
			return nil
		}

		// A tagged agent connecting to a non-localhost host went out without
		// transiting the proxy (routed traffic targets 127.0.0.1). Record it as a
		// coverage metric; do not flag (that would alarm on every github/npm call).
		if !isLocalhost(e.RemoteHost) {
			key := info.Name + "|" + strings.ToLower(e.RemoteHost)
			if e2, known := c.uninspected[key]; known {
				e2.count++
				e2.lastSeen = e.TS
				if e.SessionID != "" {
					e2.sessionID = e.SessionID
				}
				// Advisor pre-assessment is for endpoints a human must judge —
				// never spend model calls on carriers or on the agents' own
				// vendors (Anthropic, OpenAI, GitHub, registries). Cloud and
				// telemetry hosts can front anyone, so they are still assessed.
				if e2.count == 3 && c.onUninspected != nil &&
					hostid.IdentifyCached(e.RemoteHost).Class != "vendor" && hostid.InfraOrg(e.RemoteHost) == "" {
					c.onUninspected(info.Name, e.RemoteHost)
				}
			} else if len(c.uninspected) < maxUninspectedTracked {
				c.uninspected[key] = &uninspectedEntry{count: 1, firstSeen: e.TS, lastSeen: e.TS, sessionID: e.SessionID,
					infraApp: info.Kind == config.AgentKindInfra}
			}
		}

		exe := e.ExePath
		if exe == "" {
			exe = info.ExePath
		}
		conn := connMark{sessionID: e.SessionID, at: e.TS, host: e.RemoteHost, port: e.RemotePort, pid: e.PID, exe: exe, chain: info.Chain}
		c.rememberConnLocked(rootPID, e.PID, conn)

		if reads := c.recentReadsLocked(rootPID, e.PID, e.TS, window); len(reads) > 0 {
			flags = append(flags, c.readThenConnectLocked(e, info.Name, rootPID, reads, []connMark{conn})...)
		}
	}

	return flags
}

// secretInTranscriptLocked applies the secret-in-transcript rule to one
// transcript hit (Detail "<harness>:<layer>:<rule id>"). A registered known
// secret (fingerprint layer) is severity 3; a typed pattern is severity 2.
// Callers hold c.mu.
func (c *Correlator) secretInTranscriptLocked(e event.Event) []model.Flag {
	const rule = "secret-in-transcript"
	parts := strings.SplitN(e.Detail, ":", 3)
	if len(parts) != 3 || parts[2] == "" {
		return nil
	}
	harness, layer, ruleID := parts[0], parts[1], parts[2]
	if c.isMuted != nil && c.isMuted(rule, "*", harness) {
		c.mutedCount++
		return nil
	}
	severity := 2
	if layer == "fingerprint" {
		severity = 3
	}
	evidence := []model.EvidenceItem{{
		Kind:   "transcript",
		Label:  e.Path,
		Sub:    layer + " match",
		Rule:   ruleID,
		TS:     e.TS.Format(time.RFC3339),
		Text:   fmt.Sprintf("%s transcript %s matched %s rule %s at %s", harness, e.Path, layer, ruleID, e.TS.Format(time.RFC3339)),
		Offset: e.Offset,
	}}
	if layer == "pattern" {
		var signals []string
		if e.TestSignals != "" {
			signals = strings.Split(e.TestSignals, "; ")
		}
		evidence = append(evidence, testValueEvidence(signals, e.TS))
	}
	flag := model.Flag{
		Rule:      rule,
		Severity:  severity,
		TS:        e.TS,
		Agent:     harness,
		SessionID: e.SessionID,
		Evidence:  evidence,
	}
	// Review candidates must not consume a later live-looking or registered
	// match's cooldown, including when the detector IDs are identical.
	subject := e.Path + "|" + layer + "|" + ruleID + "|" + string(model.TranscriptFindingRisk(flag))
	flag.ID = hashFlagID(rule+"|"+subject, 0, e.TS)
	if !c.shouldFlag(flag.ID, rule, 0, subject, e.TS, repeatWindows[rule]) {
		return nil
	}
	return []model.Flag{flag}
}

// testValueEvidence states whether a pattern hit's value looks like a test,
// dummy or sentinel value, for the reviewers (local advisor, local agent).
// Signals about the value itself outrank signals about its surroundings: a
// real key pasted into a test is still a leak.
func testValueEvidence(signals []string, ts time.Time) model.EvidenceItem {
	ev := model.EvidenceItem{Kind: "test-value", TS: ts.Format(time.RFC3339)}
	switch {
	case len(signals) == 0:
		ev.Label = "No test-value signals"
		ev.Sub = "nothing marks the value as a test, dummy or sample"
	case slices.Contains(signals, testvalue.LowEntropy) || slices.Contains(signals, testvalue.TestModePrefix):
		ev.Label = "Possible test value; not confirmed"
		ev.Sub = strings.Join(signals, "; ")
	case testvalue.Strong(signals):
		ev.Label = "Looks like a test value"
		ev.Sub = strings.Join(signals, "; ")
	default:
		ev.Label = "Test context only"
		ev.Sub = strings.Join(signals, "; ") + "; the value itself looks live"
	}
	ev.Text = ev.Label + ": " + ev.Sub
	return ev
}

// systemChangeLocked applies launch-item-change (a background item added or
// removed) and trust-change (a configuration profile installed, a Gatekeeper
// override) to one event an agent instigated, or, when wrote is set, one the
// user approved for the file (Path) the agent wrote then. Severity 3: each
// outlives the agent's session. Callers hold c.mu.
func (c *Correlator) systemChangeLocked(e event.Event, agent string, wrote time.Time) []model.Flag {
	rule, kind, sub := "trust-change", "", ""
	var text string
	at := e.TS.Format(time.RFC3339)
	label := e.Path
	switch e.Kind {
	case event.KindLaunchItemAdd:
		rule, kind, sub = "launch-item-change", "launch-item", "background item added"
		text = fmt.Sprintf("%s (pid %d) added background item %s at %s", agent, e.PID, e.Path, at)
		if e.Detail != "" {
			text = fmt.Sprintf("%s (pid %d) added background item %s running %s at %s", agent, e.PID, e.Path, e.Detail, at)
		}
	case event.KindLaunchItemRemove:
		rule, kind, sub = "launch-item-change", "launch-item", "background item removed"
		text = fmt.Sprintf("%s (pid %d) removed background item %s at %s", agent, e.PID, e.Path, at)
	case event.KindProfileAdd:
		kind, sub, label = "profile", "configuration profile installed", e.Detail
		text = fmt.Sprintf("%s (pid %d) installed configuration profile '%s' at %s", agent, e.PID, e.Detail, at)
		if !wrote.IsZero() {
			text = fmt.Sprintf("configuration profile '%s' installed at %s from %s, which %s (pid %d) wrote at %s", e.Detail, at, e.Path, agent, e.PID, wrote.Format(time.RFC3339))
		}
	case event.KindGatekeeperOverride:
		kind, sub = "gatekeeper", "Gatekeeper override"
		text = fmt.Sprintf("%s (pid %d) overrode Gatekeeper for %s at %s", agent, e.PID, e.Path, at)
		if !wrote.IsZero() {
			text = fmt.Sprintf("Gatekeeper overridden for %s at %s, which %s (pid %d) wrote at %s", e.Path, at, agent, e.PID, wrote.Format(time.RFC3339))
		}
	default:
		return nil
	}
	if c.isMuted != nil && c.isMuted(rule, "*", agent) {
		c.mutedCount++
		return nil
	}
	subject := e.Kind.String() + "|" + label
	flagID := hashFlagID(rule+"|"+subject, e.PID, e.TS)
	if !c.shouldFlag(flagID, rule, e.PID, subject, e.TS, repeatWindows[rule]) {
		return nil
	}
	return []model.Flag{{
		ID:        flagID,
		Rule:      rule,
		Severity:  3,
		TS:        e.TS,
		PID:       e.PID,
		Agent:     agent,
		SessionID: e.SessionID,
		Evidence: []model.EvidenceItem{{
			Kind:  kind,
			Label: label,
			Sub:   sub,
			TS:    at,
			Text:  text,
		}},
	}}
}

// launchWriter is the agent process that last wrote one launch-item file.
type launchWriter struct {
	pid       int32
	agent     string
	exe       string
	sessionID string
	at        time.Time
}

// maxLaunchWriters bounds launchWriters between evictions.
const maxLaunchWriters = 256

// launchWriterWindow is how long after an agent's file change a BTM event for
// that item is still the agent's: BTM reports a deleted launchd plist a minute
// or more after the file is gone.
const launchWriterWindow = 10 * time.Minute

// isLaunchItemPath reports whether path is a file directly in a launchd agent
// or daemon directory, system-wide or under a home.
func isLaunchItemPath(path string) bool {
	dir := filepath.Dir(path)
	return strings.HasSuffix(dir, "/Library/LaunchAgents") || strings.HasSuffix(dir, "/Library/LaunchDaemons")
}

// rememberLaunchWriterLocked records an agent's create, rename, write-open or
// delete of a launch-item file. Callers hold c.mu.
func (c *Correlator) rememberLaunchWriterLocked(e event.Event, agent string) {
	switch e.Kind {
	case event.KindFileWrite, event.KindFileDelete:
	case event.KindFileOpen:
		if !e.OpensForWrite() {
			return
		}
	default:
		return
	}
	if !isLaunchItemPath(e.Path) {
		return
	}
	if c.launchWriters == nil {
		c.launchWriters = make(map[string]launchWriter)
	}
	if _, ok := c.launchWriters[e.Path]; !ok && len(c.launchWriters) >= maxLaunchWriters {
		// The oldest gives way: dropping new paths would let an agent hide
		// a write behind a burst of others.
		oldest := ""
		for p, w := range c.launchWriters {
			if oldest == "" || w.at.Before(c.launchWriters[oldest].at) {
				oldest = p
			}
		}
		delete(c.launchWriters, oldest)
	}
	c.launchWriters[e.Path] = launchWriter{pid: e.PID, agent: agent, exe: e.ExePath, sessionID: e.SessionID, at: e.TS}
}

// launchWriterLocked returns the agent that wrote a background item's file
// within launchWriterWindow before the BTM event. Callers hold c.mu.
func (c *Correlator) launchWriterLocked(e event.Event) (launchWriter, bool) {
	if e.Kind != event.KindLaunchItemAdd && e.Kind != event.KindLaunchItemRemove {
		return launchWriter{}, false
	}
	w, ok := c.launchWriters[e.Path]
	if !ok || e.TS.Sub(w.at) > launchWriterWindow || w.at.Sub(e.TS) > time.Second {
		return launchWriter{}, false
	}
	return w, true
}

// trustWriter is the agent process that last wrote one trust subject and, for
// a profile file, the profile names read from it after that write.
type trustWriter struct {
	launchWriter
	names []string
	read  bool
}

// maxTrustWriters bounds trustWriters; the oldest entry gives way.
const maxTrustWriters = 512

// trustWriterWindow is how long after an agent writes an app bundle, package
// or profile file a Gatekeeper override or profile install of it is still the
// agent's: the user's approval can come hours later.
const trustWriterWindow = 24 * time.Hour

// maxProfileFileRead bounds the bytes read from one profile file.
const maxProfileFileRead = 1 << 20

// maxProfileReadsPerInstall bounds the unread profile files one profile
// install reads.
const maxProfileReadsPerInstall = 8

// trustSubject returns what a write to path stages for a later trust change:
// the outermost app bundle the path is in or names, an installer package or a
// configuration profile file.
func trustSubject(path string) (string, bool) {
	if i := strings.Index(path, ".app/"); i >= 0 {
		return path[:i+len(".app")], true
	}
	for _, ext := range []string{".app", ".pkg", ".mpkg", ".mobileconfig"} {
		if strings.HasSuffix(path, ext) {
			return path, true
		}
	}
	return "", false
}

// rememberTrustWriterLocked records an agent's create, rename or write-open of
// a trust subject. Callers hold c.mu.
func (c *Correlator) rememberTrustWriterLocked(e event.Event, agent string) {
	switch e.Kind {
	case event.KindFileWrite:
	case event.KindFileOpen:
		if !e.OpensForWrite() {
			return
		}
	default:
		return
	}
	subject, ok := trustSubject(e.Path)
	if !ok {
		return
	}
	if c.trustWriters == nil {
		c.trustWriters = make(map[string]trustWriter)
	}
	if _, ok := c.trustWriters[subject]; !ok && len(c.trustWriters) >= maxTrustWriters {
		oldest := ""
		for s, w := range c.trustWriters {
			if oldest == "" || w.at.Before(c.trustWriters[oldest].at) {
				oldest = s
			}
		}
		delete(c.trustWriters, oldest)
	}
	c.trustWriters[subject] = trustWriter{launchWriter: launchWriter{pid: e.PID, agent: agent, exe: e.ExePath, sessionID: e.SessionID, at: e.TS}}
}

// readTrustProfileLocked reads the profile names from an agent-written profile
// file the first time any process opens it to read after the write (mdmclient
// when the file is opened for install), so the install still matches once the
// file is gone. Callers hold c.mu.
func (c *Correlator) readTrustProfileLocked(e event.Event) {
	if e.Kind != event.KindFileOpen || e.OpensForWrite() || !strings.HasSuffix(e.Path, ".mobileconfig") {
		return
	}
	w, ok := c.trustWriters[e.Path]
	if !ok || w.read {
		return
	}
	b, err := readProfileFile(e.Path)
	if err != nil {
		return
	}
	w.names, w.read = profileNames(b), true
	c.trustWriters[e.Path] = w
}

// trustWriterLocked returns the agent that, within trustWriterWindow before a
// Gatekeeper override or profile install, wrote the overridden app bundle or
// package or a profile file naming the installed profile, and that file.
// Callers hold c.mu.
func (c *Correlator) trustWriterLocked(e event.Event) (launchWriter, string, bool) {
	inWindow := func(w trustWriter) bool {
		return e.TS.Sub(w.at) <= trustWriterWindow && w.at.Sub(e.TS) <= time.Second
	}
	switch e.Kind {
	case event.KindGatekeeperOverride:
		subject, ok := trustSubject(e.Path)
		if !ok {
			return launchWriter{}, "", false
		}
		if w, ok := c.trustWriters[subject]; ok && inWindow(w) {
			return w.launchWriter, subject, true
		}
	case event.KindProfileAdd:
		var candidates []string
		for s, w := range c.trustWriters {
			if strings.HasSuffix(s, ".mobileconfig") && inWindow(w) {
				candidates = append(candidates, s)
			}
		}
		// Newest first, and a bounded number of unread files per event.
		slices.SortFunc(candidates, func(a, b string) int { return c.trustWriters[b].at.Compare(c.trustWriters[a].at) })
		var best trustWriter
		subject := ""
		reads := 0
		for _, s := range candidates {
			w := c.trustWriters[s]
			if !w.read {
				if reads >= maxProfileReadsPerInstall {
					continue
				}
				reads++
				b, err := readProfileFile(s)
				if err != nil {
					continue
				}
				w.names, w.read = profileNames(b), true
				c.trustWriters[s] = w
			}
			if slices.Contains(w.names, e.Detail) {
				best, subject = w, s
				break
			}
		}
		if subject != "" {
			return best.launchWriter, subject, true
		}
	}
	return launchWriter{}, "", false
}

// readProfileFile reads up to maxProfileFileRead bytes of a regular profile
// file. It runs under c.mu on a path an agent wrote, so it never follows a
// link or waits on a FIFO or device.
func readProfileFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("profile file %s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, maxProfileFileRead))
}

// profileNames returns the PayloadIdentifier and PayloadDisplayName strings
// of a profile file's XML property list, signed or not.
func profileNames(b []byte) []string {
	var names []string
	for _, key := range []string{"PayloadIdentifier", "PayloadDisplayName"} {
		marker := []byte("<key>" + key + "</key>")
		for rest := b; ; {
			i := bytes.Index(rest, marker)
			if i < 0 {
				break
			}
			rest = bytes.TrimLeft(rest[i+len(marker):], " \t\r\n")
			v, ok := bytes.CutPrefix(rest, []byte("<string>"))
			if !ok {
				continue
			}
			if j := bytes.Index(v, []byte("</string>")); j >= 0 {
				names = append(names, html.UnescapeString(string(v[:j])))
			}
		}
	}
	return names
}

// malwareDetectedLocked applies xprotect-detection to one XProtect detection.
// The detection is machine-wide: XProtect, not an agent, reports it. Callers
// hold c.mu.
func (c *Correlator) malwareDetectedLocked(e event.Event) []model.Flag {
	const rule, agent = "xprotect-detection", "xprotect"
	if c.isMuted != nil && c.isMuted(rule, "*", agent) {
		c.mutedCount++
		return nil
	}
	subject := e.Detail + "|" + e.Path
	flagID := hashFlagID(rule+"|"+subject, 0, e.TS)
	if !c.shouldFlag(flagID, rule, 0, subject, e.TS, repeatWindows[rule]) {
		return nil
	}
	at := e.TS.Format(time.RFC3339)
	return []model.Flag{{
		ID:       flagID,
		Rule:     rule,
		Severity: 3,
		TS:       e.TS,
		Agent:    agent,
		Evidence: []model.EvidenceItem{{
			Kind:  "malware",
			Label: e.Path,
			Sub:   e.Detail,
			TS:    at,
			Text:  fmt.Sprintf("XProtect detected %s in %s at %s", e.Detail, e.Path, at),
		}},
	}}
}

// keychainAccessLocked applies the keychain-access rule to one login-keychain
// file access attributed to agent. Callers hold c.mu.
func (c *Correlator) keychainAccessLocked(e event.Event, agent string) []model.Flag {
	// Operator disposition: a rule-level mute (host "*") silences the
	// class — counted so the quiet is deliberate, never hidden.
	if c.isMuted != nil && c.isMuted("keychain-access", "*", agent) {
		c.mutedCount++
		return nil
	}
	// Repeat suppression: an agent touching the same keychain file
	// every few minutes is ONE access pattern, not a new incident
	// per fire. Collapse repeats within the window. Without this,
	// one routine access pattern floods the critical list with
	// dozens of identical rows — the operator's "ignore" looked
	// broken because the NEXT fire was a new flag id.
	flagID := hashFlagID("keychain-access", e.PID, e.TS)
	if !c.shouldFlag(flagID, "keychain-access", e.PID, e.Path, e.TS, keychainRepeatWindow) {
		return nil
	}
	return []model.Flag{{
		ID:        flagID,
		Rule:      "keychain-access",
		Severity:  1,
		TS:        e.TS,
		PID:       e.PID,
		Agent:     agent,
		SessionID: e.SessionID,
		Evidence: []model.EvidenceItem{{
			Kind:  "keychain",
			Label: e.Path,
			Sub:   "keychain access",
			TS:    e.TS.Format(time.RFC3339),
			Text:  fmt.Sprintf("%s (pid %d) accessed keychain file %s at %s", agent, e.PID, e.Path, e.TS.Format(time.RFC3339)),
		}},
	}}
}

// systemExePrefixes are the OS-owned install locations. Login-keychain opens
// by executables under them are platform behavior, not an untagged process
// reaching for credentials.
var systemExePrefixes = []string{"/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/", "/private/var/"}

func isSystemExe(exe string) bool {
	for _, p := range systemExePrefixes {
		if strings.HasPrefix(exe, p) {
			return true
		}
	}
	return false
}

// untaggedKeychainLocked applies the keychain-access rule to a process the
// tagger has not tagged. Only login-keychain file opens and writes by an
// executable outside the system prefixes qualify. An exe the agent match
// strings name joins that agent's flags; any other is "untagged:<label>".
// Callers hold c.mu.
func (c *Correlator) untaggedKeychainLocked(e event.Event) []model.Flag {
	if e.Kind != event.KindFileOpen && e.Kind != event.KindFileWrite {
		return nil
	}
	if e.ExePath == "" || isSystemExe(e.ExePath) {
		return nil
	}
	if m, ok := c.classifier.Match(e.Path); !ok || m.Category != sensitive.CatKeychain {
		return nil
	}
	agent := untaggedLabel(e.ExePath)
	if name, ok := c.tagger.MatchExe(e.ExePath); ok {
		agent = name
	}
	return c.keychainAccessLocked(e, agent)
}

// genericExeDirs name directories that say nothing about who ships the
// binary under them.
var genericExeDirs = map[string]bool{"versions": true, "version": true, "bin": true, "libexec": true, "current": true}

// untaggedLabel is "untagged:<exe basename>"; a version-number basename
// (".../claude/versions/2.1.280") is prefixed with the nearest parent that is
// neither generic nor a version: "untagged:claude 2.1.280".
func untaggedLabel(exe string) string {
	base := filepath.Base(exe)
	if !isVersionString(base) {
		return "untagged:" + base
	}
	for dir := filepath.Dir(exe); dir != "/" && dir != "."; dir = filepath.Dir(dir) {
		name := filepath.Base(dir)
		if genericExeDirs[strings.ToLower(name)] || isVersionString(name) {
			continue
		}
		return "untagged:" + name + " " + base
	}
	return "untagged:" + base
}

// isVersionString: digits and dots only, at least one digit.
func isVersionString(s string) bool {
	digit := false
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r != '.':
			return false
		}
	}
	return digit
}

func (c *Correlator) rememberReadLocked(pid int32, directPID int32, rm readMark) {
	for _, p := range []int32{pid, directPID} {
		if p == 0 {
			continue
		}
		list := c.marks[p]
		if len(list) >= 50 {
			list = list[1:]
		}
		list = append(list, rm)
		c.marks[p] = list
	}
}

func (c *Correlator) rememberConnLocked(pid int32, directPID int32, cm connMark) {
	for _, p := range []int32{pid, directPID} {
		if p == 0 {
			continue
		}
		list := c.conns[p]
		if len(list) >= 50 {
			list = list[1:]
		}
		list = append(list, cm)
		c.conns[p] = list
	}
}

func (c *Correlator) markReadConsumedLocked(pid int32, directPID int32) {
	for _, p := range []int32{pid, directPID} {
		if p == 0 {
			continue
		}
		list := c.marks[p]
		for i := range list {
			list[i].consumed = true
		}
		c.marks[p] = list
	}
}

func (c *Correlator) markConnConsumedLocked(pid int32, directPID int32) {
	for _, p := range []int32{pid, directPID} {
		if p == 0 {
			continue
		}
		list := c.conns[p]
		for i := range list {
			list[i].consumed = true
		}
		c.conns[p] = list
	}
}

func (c *Correlator) recentReadsLocked(pid int32, directPID int32, now time.Time, win time.Duration) []readMark {
	list := c.marks[pid]
	if len(list) == 0 && directPID != 0 && directPID != pid {
		list = c.marks[directPID]
	}
	if len(list) == 0 {
		return nil
	}

	var valid []readMark
	var recent []readMark
	for _, m := range list {
		diff := now.Sub(m.at)
		if diff >= -15*time.Second && diff <= win {
			valid = append(valid, m)
			if !m.consumed {
				recent = append(recent, m)
			}
		} else if diff <= 10*time.Minute {
			valid = append(valid, m)
		}
	}
	c.marks[pid] = valid
	if directPID != 0 && directPID != pid {
		// Its own copy: a shared backing array would let an append or a
		// consumed mark under one pid rewrite the other's list.
		c.marks[directPID] = slices.Clone(valid)
	}
	return recent
}

func (c *Correlator) recentConnsLocked(pid int32, directPID int32, now time.Time, win time.Duration) []connMark {
	list := c.conns[pid]
	if len(list) == 0 && directPID != 0 && directPID != pid {
		list = c.conns[directPID]
	}
	if len(list) == 0 {
		return nil
	}

	var valid []connMark
	var recent []connMark
	for _, cm := range list {
		diff := now.Sub(cm.at)
		if diff >= -15*time.Second && diff <= win {
			valid = append(valid, cm)
			if !cm.consumed {
				recent = append(recent, cm)
			}
		} else if diff <= 10*time.Minute {
			valid = append(valid, cm)
		}
	}
	c.conns[pid] = valid
	if directPID != 0 && directPID != pid {
		c.conns[directPID] = slices.Clone(valid) // see recentReadsLocked
	}
	return recent
}

func (c *Correlator) evictStaleLocked(now time.Time) {
	// Correlation lookups enforce their own windows; housekeeping need not
	// walk every retained PID on each event. Late events cannot move it back.
	if !c.lastEviction.IsZero() && now.Sub(c.lastEviction) < 30*time.Second {
		return
	}
	c.lastEviction = now
	c.evictOwnedLocked(now)
	if len(c.folded) > 1024 {
		// Many patterns share a finding. Read its disposition once per sweep,
		// retaining unresolved findings beyond the ordinary repeat window.
		open := map[string]bool{}
		for key, f := range c.folded {
			if now.Sub(f.at) >= readRepeatWindow {
				if c.isOpenFlag != nil {
					unresolved, checked := open[f.id]
					if !checked {
						unresolved = c.isOpenFlag(f.id)
						open[f.id] = unresolved
					}
					if unresolved {
						continue
					}
				}
				delete(c.folded, key)
			}
		}
	}
	for path, w := range c.launchWriters {
		if now.Sub(w.at) > launchWriterWindow {
			delete(c.launchWriters, path)
		}
	}
	for subject, w := range c.trustWriters {
		if now.Sub(w.at) > trustWriterWindow {
			delete(c.trustWriters, subject)
		}
	}
	// Repeat suppression outlives every rule window, but expired subjects
	// should not wait for another flag or trigger a full scan per insertion.
	for key, at := range c.lastFire {
		if now.Sub(at) > 4*time.Hour {
			delete(c.lastFire, key)
		}
	}
	for pid, list := range c.marks {
		valid := list[:0]
		for _, m := range list {
			if now.Sub(m.at) <= 10*time.Minute {
				valid = append(valid, m)
			}
		}
		clear(list[len(valid):])
		if len(valid) == 0 {
			delete(c.marks, pid)
		} else {
			c.marks[pid] = valid
		}
	}

	for pid, list := range c.conns {
		valid := list[:0]
		for _, cm := range list {
			if now.Sub(cm.at) <= 10*time.Minute {
				valid = append(valid, cm)
			}
		}
		clear(list[len(valid):])
		if len(valid) == 0 {
			delete(c.conns, pid)
		} else {
			c.conns[pid] = valid
		}
	}
}

func (c *Correlator) isVendorHost(agentName, host string) bool {
	if host == "" {
		return false
	}
	for _, name := range agentAliases(agentName) {
		for _, allowed := range c.cfg.VendorAllowlist[name] {
			if hostid.HostMatches(host, allowed) {
				return true
			}
		}
		// User-approved hosts (console allowlist suggestions) count as vendor
		// traffic for this agent.
		if c.allowlistOverrides != nil {
			for _, allowed := range c.allowlistOverrides(name) {
				if hostid.HostMatches(host, allowed) {
					return true
				}
			}
		}
	}
	return false
}

// FlagID is the correlator's flag id for subject (rule and its subject),
// pid and ts: the same inputs always give the same id.
func FlagID(subject string, pid int32, ts time.Time) string {
	return hashFlagID(subject, pid, ts)
}

func hashFlagID(rule string, pid int32, ts time.Time) string {
	raw := fmt.Sprintf("%s:%d:%d", rule, pid, ts.UnixNano())
	sum := sha256.Sum256([]byte(raw))
	return fmt.Sprintf("%x", sum[:8])
}
