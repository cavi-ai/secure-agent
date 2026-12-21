package integrity

import (
	"context"
	"encoding/json"
	"log"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

type Projection struct {
	Version int               `json:"schema_version"`
	Partial bool              `json:"partial"`
	Records []IntegrityRecord `json:"records"`
}
type Candidate struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}
type IntegrityRecord struct {
	Assurance  string            `json:"assurance"`
	LocalPaths map[string]string `json:"-"`
	Advisory   string            `json:"advisory,omitempty"`
	Signals    []Signal          `json:"signals,omitempty"`
	Hosted     *Hosted           `json:"hosted,omitempty"`
	ID         string            `json:"id"`
	Revision   int               `json:"revision"`
	Observed   time.Time         `json:"observed_at"`
	Project    string            `json:"project_id"`
	Worktree   string            `json:"worktree_id"`
	Base       string            `json:"base"`
	Candidate  Candidate         `json:"candidate"`
	Policy     string            `json:"policy_id"`
	Decision   string            `json:"decision"`
	Reasons    []string          `json:"reasons"`
	Gaps       []string          `json:"gaps"`
	Checks     []Check           `json:"checks"`
	Checkpoint string            `json:"checkpoint,omitempty"`
	Staged     int               `json:"staged"`
	Unstaged   int               `json:"unstaged"`
	Untracked  int               `json:"untracked"`
}

type State struct {
	Hosted  *Hosted
	Base    Snapshot
	Current Snapshot
	Late    bool
	Closed  bool
	Claims  []Claim
	Record  IntegrityRecord
}

type History interface {
	GetSessionBounded(string) (model.Session, bool, error)
	LoadIntegrity(context.Context, string, string) ([]byte, error)
	SaveIntegrity(context.Context, string, string, int, []byte) error
}

type Notice struct {
	ID       string `json:"id"`
	Session  string `json:"session_id"`
	Revision int    `json:"revision"`
}
type observation struct {
	session model.Session
	claim   *Claim
}
type Monitor struct {
	denied             map[string]string
	classifierSessions map[string]bool
	done               chan struct{}
	reads              chan struct{}
	projects           []Policy
	history            History
	notify             func(Notice)
	pending            chan observation
	mu                 sync.Mutex
	claimSessions      map[string]bool
	broken             bool
}

func Start(ctx context.Context, h History, notify func(Notice)) *Monitor {
	path := PolicyPath()
	if path == "" {
		return nil
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) && os.Getenv("SECURE_AGENT_INTEGRITY_POLICY") == "" {
		return nil
	}
	ps, err := policies(path)
	m := &Monitor{projects: ps, history: h, notify: notify, pending: make(chan observation, 128)}
	if err != nil {
		log.Print("project integrity policy unavailable")
		m.broken = true
		return m
	}
	m.done = make(chan struct{})
	m.denied = make(map[string]string)
	m.claimSessions = make(map[string]bool)
	m.classifierSessions = make(map[string]bool)
	m.reads = make(chan struct{}, 2)
	go m.run(ctx)
	return m
}

func (m *Monitor) Wait() {
	if m != nil && m.done != nil {
		<-m.done
	}
}

func (m *Monitor) policy(workspace string) *Policy {
	if m == nil || workspace == "" {
		return nil
	}
	// The macOS process CWD can use /private while the harness reports
	// /var or /tmp. Do not resolve arbitrary transcript paths under the resolver lock.
	dir := filepath.Clean(workspace)
	if runtime.GOOS == "darwin" && (strings.HasPrefix(dir, "/var/") || strings.HasPrefix(dir, "/tmp/")) {
		dir = "/private" + dir
	}
	for i := range m.projects {
		p := &m.projects[i]
		if dir == p.Root || strings.HasPrefix(dir, p.Root+"/") {
			return p
		}
	}
	return nil
}
func (m *Monitor) Observe(s model.Session) {
	if m == nil || s.ID == "" {
		return
	}
	p := m.policy(s.Workspace)
	m.mu.Lock()
	if p != nil && p.Claims && s.Status != model.SessionEnded && len(m.claimSessions) < 128 {
		m.claimSessions[s.ID] = true
		m.classifierSessions[s.ID] = p.LocalClassifier
	} else if s.Status == model.SessionEnded || p == nil || !p.Claims {
		delete(m.claimSessions, s.ID)
		delete(m.classifierSessions, s.ID)
	}
	m.mu.Unlock()
	if p != nil {
		m.enqueue(observation{session: s})
	}
}
func (m *Monitor) AcceptsClaim(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.claimSessions[id]
}
func (m *Monitor) UsesClassifier(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.classifierSessions[id]
}
func (m *Monitor) Claim(id string, c Claim) {
	if m != nil && id != "" {
		m.enqueue(observation{session: model.Session{ID: id}, claim: &c})
	}
}
func (m *Monitor) ClaimsEnabled() bool {
	return m != nil && slices.ContainsFunc(m.projects, func(p Policy) bool { return p.Claims })
}
func (m *Monitor) enqueue(o observation) {
	select {
	case m.pending <- o:
	default:
		m.fail()
	}
}
func (m *Monitor) fail() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.broken {
		log.Print("project integrity observation incomplete")
	}
	m.broken = true
}
func (m *Monitor) run(ctx context.Context) {
	defer close(m.done)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	active := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case o := <-m.pending:
			s := o.session
			if o.claim != nil || s.StartedAt.IsZero() {
				current, ok, err := m.history.GetSessionBounded(s.ID)
				if err != nil {
					m.fail()
					continue
				}
				if !ok {
					continue
				}
				s = current
			}
			if p := m.policy(s.Workspace); p != nil {
				if len(active) >= 128 && active[s.ID].IsZero() {
					m.fail()
					continue
				}
				if o.claim == nil && s.Status == model.SessionActive && time.Since(active[s.ID]) < 10*time.Second {
					continue
				}
				active[s.ID] = time.Now()
				if err := m.observe(ctx, *p, s, o.claim); err != nil {
					m.fail()
				}
			}
		case <-ticker.C:
			for id, last := range active {
				if ctx.Err() != nil {
					return
				}
				s, ok, err := m.history.GetSessionBounded(id)
				if err != nil {
					m.fail()
					continue
				}
				p := m.policy(s.Workspace)
				if !ok || p == nil || s.Status == model.SessionEnded && time.Since(last) > time.Hour {
					delete(active, id)
					continue
				}
				if err := m.observe(ctx, *p, s, nil); err != nil {
					m.fail()
				}
			}
		}
	}
}

func (m *Monitor) load(ctx context.Context, id string, p Policy) (State, error) {
	var state State
	b, err := m.history.LoadIntegrity(ctx, id, p.Worktree)
	if err != nil || len(b) == 0 {
		return state, err
	}
	err = json.Unmarshal(b, &state)
	return state, err
}

func (m *Monitor) observe(ctx context.Context, p Policy, s model.Session, claim *Claim) error {
	state, err := m.load(ctx, s.ID, p)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	prev := state.Record
	old, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if !state.Closed || s.Status != model.SessionEnded {
		p.base = state.Base.Head
		snap, captureErr := capture(ctx, p)
		if prev.Revision == 0 {
			state.Base = snap
			state.Late = captureErr != nil || s.Status == model.SessionEnded || s.StartedAt.IsZero() || now.Sub(s.StartedAt) > 30*time.Second || s.StartedAt.After(now)
		}
		state.Current = snap
		state.Closed = s.Status == model.SessionEnded
	}
	if ci := p.CI; ci != nil && (!state.Hosted.matches(ci, state.Current) || now.Sub(state.Hosted.Checked) >= time.Minute || state.Hosted.Checked.After(now)) {
		scope := ci.scope()
		if gap := m.denied[scope]; gap != "" && state.Current.clean() {
			state.Hosted = &Hosted{Scope: scope, Provider: ci.Kind, Head: state.Current.Head, Checked: now, Jobs: []Job{}, Gap: gap}
		} else {
			request, cancel := context.WithTimeout(ctx, 6*time.Second)
			state.Hosted = ci.fetch(request, state.Current, now)
			cancel()
			if gap := state.Hosted.Gap; gap == "ci_http_401" || gap == "ci_http_403" {
				m.denied[scope] = gap
			}
		}
	}
	if !p.Claims || prev.Policy != p.ID {
		state.Claims = nil
	}
	if claim != nil && p.Claims && !claim.At.IsZero() && !claim.At.After(now) && !slices.Contains(state.Claims, *claim) {
		if len(state.Claims) >= maxClaims {
			state.Late = true
			state.Claims = state.Claims[1:]
		}
		state.Claims = append(state.Claims, *claim)
	}
	record := evaluate(p, state, s.ID, now)
	record.Revision, record.Observed = prev.Revision, prev.Observed
	state.Record = record
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if string(raw) == string(old) {
		return nil
	}
	state.Record.Revision++
	state.Record.Observed = now
	raw, err = json.Marshal(state)
	if err != nil {
		return err
	}
	if err = m.history.SaveIntegrity(ctx, s.ID, p.Worktree, state.Record.Revision, raw); err != nil {
		return err
	}
	notice := Notice{record.ID, s.ID, state.Record.Revision}
	if m.notify != nil && ValidNotice(notice) {
		m.notify(notice)
	}
	return nil
}

func evaluate(p Policy, state State, id string, now time.Time) IntegrityRecord {
	if state.Record.Revision > 0 && state.Record.Policy != p.ID {
		state.Claims = nil
	}
	s := state.Current
	r := IntegrityRecord{ID: recordID(id, p.Worktree), Assurance: "workspace", Project: p.Project, Worktree: p.Worktree, Base: state.Base.Head, Policy: p.ID,
		Decision: "verified", Reasons: []string{}, Gaps: []string{}, Checks: []Check{}, Candidate: Candidate{"commit", s.Head}, Staged: s.Staged, Unstaged: s.Unstaged, Untracked: s.Untracked}
	if state.Late {
		r.Gaps = append(r.Gaps, "baseline_incomplete")
	}
	if p.Claims {
		var last time.Time
		for _, c := range state.Claims {
			if !c.At.Before(last) {
				r.Advisory = c.Advisory
				last = c.At
			}
		}
	}
	if s.Head == "" {
		r.Gaps = append(r.Gaps, "capture_incomplete")
	} else if !s.clean() {
		r.Candidate = Candidate{"workspace", s.Digest}
		r.Gaps = append(r.Gaps, "local_changes")
	}
	if s.Head != "" && state.Base.Head != "" && !maps.Equal(state.Base.Protected, s.Protected) {
		r.Reasons = append(r.Reasons, "protected_files_changed")
	}
	if s.Limited {
		r.Gaps = append(r.Gaps, "change_scan_limited")
	}
	for _, signal := range s.Signals {
		if !slices.Contains(state.Base.Signals, signal) {
			r.Signals = append(r.Signals, signal)
		}
	}
	if len(r.Signals) > 0 {
		r.Reasons = append(r.Reasons, "review_changes")
	}
	if p.Observe {
		r.observeJobs(p, state, now)
		if r.Hosted != nil && r.Hosted.Gap == "" && len(r.Hosted.Jobs) > 0 && now.Sub(r.Hosted.Checked) < 2*time.Minute {
			r.Assurance = "hosted_jobs"
		}
	} else {
		r.signedChecks(p, state, now)
	}
	if len(r.Gaps) > 0 {
		r.Decision = "unverified"
	}
	if len(r.Reasons) > 0 {
		r.Decision = "review"
	}
	return r
}

func (r *IntegrityRecord) signedChecks(p Policy, state State, now time.Time) {
	s := state.Current
	prior := state.Record.Checkpoint
	if state.Record.Policy != p.ID {
		prior = ""
	}
	runs, checkpoint, err := receipts(p, prior, now)
	r.Checkpoint = checkpoint
	if err != nil && err != errArchive {
		r.Gaps = append(r.Gaps, "journal_unavailable")
	} else {
		r.Assurance = "signed_journal"
	}
	if p.Archive != "" {
		if err != nil {
			r.Gaps = append(r.Gaps, "archive_mismatch")
		} else {
			r.Assurance = "archived_receipts"
		}
	}
	claims := state.Claims
	if !p.Claims {
		claims = nil
	}
	for _, q := range p.Required {
		head := s.Head
		if !s.clean() {
			head = ""
		}
		c, reason := check(q, head, runs, now, claims)
		r.Checks = append(r.Checks, c)
		if c.Claim == "contradicted" {
			r.Reasons = append(r.Reasons, "claim_contradicted")
		}
		switch reason {
		case "":
		case "check_failed", "required_tests_skipped":
			r.Reasons = append(r.Reasons, reason)
		default:
			r.Gaps = append(r.Gaps, reason)
		}
	}
}

func sameObservedRecord(current, saved IntegrityRecord) bool {
	if len(current.Checks) != len(saved.Checks) {
		return false
	}
	current.Checks = slices.Clone(current.Checks)
	for i, stored := range saved.Checks {
		if stored.Source == "trusted_ci" && stored.Finished == nil {
			// Older signed check records predate the attempt history fields.
			check := &current.Checks[i]
			check.Finished, check.Reports, check.Previous, check.Omitted = nil, nil, nil, 0
		}
	}
	a, _ := json.Marshal(current)
	b, _ := json.Marshal(saved)
	return string(a) == string(b)
}

// Read re-checks the external signature chain. A saved local decision alone
// never establishes a pass. Reads must not start jobs or change history.
func (m *Monitor) Read(ctx context.Context, id string) *Projection {
	if m == nil {
		return nil
	}
	partial := &Projection{Version: 1, Partial: true, Records: []IntegrityRecord{}}
	m.mu.Lock()
	broken := m.broken
	m.mu.Unlock()
	if broken && len(m.projects) == 0 {
		return partial
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	s, ok, err := m.history.GetSessionBounded(id)
	if err != nil || !ok {
		return partial
	}
	p := m.policy(s.Workspace)
	if p == nil {
		return nil
	}
	if broken {
		return partial
	}
	select {
	case m.reads <- struct{}{}:
		defer func() { <-m.reads }()
	case <-ctx.Done():
		return partial
	}
	state, err := m.load(ctx, id, *p)
	if err != nil || state.Record.Revision == 0 {
		return partial
	}
	r := evaluate(*p, state, id, time.Now().UTC())
	r.Observed, r.Revision = state.Record.Observed, state.Record.Revision
	changed := false
	if !state.Closed || s.Status != model.SessionEnded {
		current, err := scan(ctx, *p)
		changed = err != nil || current.Digest != state.Current.Digest
	}
	if changed || !sameObservedRecord(r, state.Record) {
		r.Gaps = append(r.Gaps, "refresh_pending")
		if r.Decision == "verified" {
			r.Decision = "unverified"
		}
	}
	return &Projection{Version: 1, Partial: len(r.Gaps) > 0, Records: []IntegrityRecord{r}}
}
