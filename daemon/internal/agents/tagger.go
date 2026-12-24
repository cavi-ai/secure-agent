package agents

import (
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
)

type ProcInfo struct {
	PID  int32
	PPID int32
	// PGID is the process group id, 0 when unread.
	PGID int32
	Comm string
	Exe  string
	// RuntimeProgram is a Node entry point, never its arguments or environment.
	RuntimeProgram string
	CWD            string
	StartTime      time.Time
	RSSBytes       uint64
	CPUTime        time.Duration
}

type AgentInfo struct {
	Name string
	// Kind is "agent" or "infra" (IDEs, local model servers) from the matched
	// AgentDef. Infra is tracked and killable but never counted as an agent.
	Kind       string
	ExePath    string
	CWD        string
	PID        int32
	PPID       int32
	Chain      []int32
	StartedAt  time.Time
	RSSBytes   uint64
	CPUTime    time.Duration
	CPUPercent float64
	RootPID    int32
	IsOrphan   bool

	sampledAt   time.Time
	rootStart   time.Time
	rootReused  bool
	fromLineage bool
}

type ProcSource interface {
	List() []ProcInfo
	Info(pid int32) (ProcInfo, bool)
}

type Tagger struct {
	mu     sync.RWMutex
	cfg    config.Config
	ps     ProcSource
	table  map[int32]ProcInfo
	cache  map[int32]AgentInfo
	tagged map[int32]bool
	// idents names listed processes across refreshes: the process list
	// carries no executable, and an ancestor walk needs one for each parent.
	idents map[int32]procIdent
	// lineage holds the agent family each process joined by fork or exec,
	// as Endpoint Security reported it; it outlives the parents that exited.
	lineage map[int32]lineageRecord
	// rootMu protects firstAgentStarts when authorization holds only a read
	// lock on mu. Always acquire mu before rootMu.
	rootMu sync.Mutex
	// firstAgentStarts retains each enabled coding agent's earliest observed
	// family start, including after its processes exit.
	firstAgentStarts map[string]time.Time
	now              func() time.Time
	// onTagged is told, after Refresh releases mu, about each pid that
	// Refresh tagged which was not tagged before the call.
	onTagged func(pid int32, info AgentInfo)
}

func New(cfg config.Config, ps ProcSource) *Tagger {
	return &Tagger{
		cfg:              cfg,
		ps:               ps,
		table:            make(map[int32]ProcInfo),
		cache:            make(map[int32]AgentInfo),
		tagged:           make(map[int32]bool),
		idents:           make(map[int32]procIdent),
		lineage:          make(map[int32]lineageRecord),
		firstAgentStarts: make(map[string]time.Time),
		now:              time.Now,
	}
}

// procIdent is what the process source said names a process: its executable
// and runtime program. It stands for the pid while the process table lists
// the same start time and name there; exec changes the name.
type procIdent struct {
	start   time.Time
	comm    string
	exe     string
	program string
}

// of reports whether the identity is still p's: p holds the pid with the
// same start time and name.
func (id procIdent) of(p ProcInfo) bool {
	return id.start.Equal(p.StartTime) && id.comm == p.Comm
}

// noteIdentLocked records what a process source read said names pid. A
// process without a start time has nothing that tells it from a later
// holder of its pid.
func (t *Tagger) noteIdentLocked(pid int32, p ProcInfo) {
	if p.StartTime.IsZero() {
		return
	}
	t.idents[pid] = procIdent{start: p.StartTime, comm: p.Comm, exe: p.Exe, program: p.RuntimeProgram}
}

// namedLocked fills a listed process's executable and runtime program from
// the identity recorded for its pid; false when none is recorded for this
// process.
func (t *Tagger) namedLocked(p ProcInfo) (ProcInfo, bool) {
	if p.Exe != "" {
		return p, true
	}
	id, ok := t.idents[p.PID]
	if !ok || !id.of(p) {
		return p, false
	}
	p.Exe, p.RuntimeProgram = id.exe, id.program
	return p, true
}

func (t *Tagger) isCandidateLocked(pid int32) bool {
	curr := pid
	visited := make(map[int32]bool)
	for hops := 0; hops < 32 && curr > 0; hops++ {
		if visited[curr] {
			break
		}
		visited[curr] = true
		pInfo, ok := t.table[curr]
		if !ok {
			break
		}
		pInfo, _ = t.namedLocked(pInfo)
		if _, matched := t.matchLocked(pInfo); matched {
			return true
		}
		curr = pInfo.PPID
	}
	return false
}

// SetAgents replaces the agent definitions (the config's agents minus
// disabled_agents) and re-tags every process at once, under one lock so no
// Tag call sees the cleared cache. The tag cache is cleared: a family root
// depends on the whole definition set, so tags made under the old one are
// not reused. A process that keeps its agent keeps its CPU baseline; the
// SetOnTagged hook hears only about processes whose agent changed or that
// were untagged before.
func (t *Tagger) SetAgents(defs []config.AgentDef) {
	s := t.sample(false)
	t.mu.Lock()
	before := make(map[int32]AgentInfo, len(t.tagged))
	for pid, tagged := range t.tagged {
		if tagged {
			before[pid] = t.cache[pid]
		}
	}
	t.cfg.Agents = defs
	t.retainLineageLocked(defs)
	t.rootMu.Lock()
	for name := range t.firstAgentStarts {
		if !slices.ContainsFunc(defs, func(d config.AgentDef) bool {
			return d.Name == name && d.Kind != config.AgentKindInfra
		}) {
			delete(t.firstAgentStarts, name)
		}
	}
	t.rootMu.Unlock()
	clear(t.cache)
	clear(t.tagged)
	newly := t.applyLocked(s)
	var changed []AgentInfo
	for _, info := range newly {
		old, ok := before[info.PID]
		if !ok || old.Name != info.Name || !old.StartedAt.Equal(info.StartedAt) {
			changed = append(changed, info)
			continue
		}
		cached := t.cache[info.PID]
		cached.CPUTime, cached.CPUPercent, cached.sampledAt = old.CPUTime, old.CPUPercent, old.sampledAt
		t.cache[info.PID] = cached
	}
	fn := t.onTagged
	t.mu.Unlock()
	if fn == nil {
		return
	}
	for _, info := range changed {
		fn(info.PID, info)
	}
}

// SetOnTagged registers fn to hear about pids Refresh newly tags. fn runs
// after Refresh releases the tagger lock, so it may call back into the tagger.
func (t *Tagger) SetOnTagged(fn func(pid int32, info AgentInfo)) {
	t.mu.Lock()
	t.onTagged = fn
	t.mu.Unlock()
}

func (t *Tagger) Refresh() {
	s := t.sample(true)
	t.mu.Lock()
	newly := t.applyLocked(s)
	fn := t.onTagged
	t.mu.Unlock()
	if fn == nil {
		return
	}
	for _, info := range newly {
		fn(info.PID, info)
	}
}

// procSample is one read of the process source, taken without t.mu.
type procSample struct {
	table map[int32]ProcInfo
	// fresh holds the details read for listed processes that were tagged
	// when the read began, and at when they were read.
	fresh map[int32]ProcInfo
	at    time.Time
}

// sample lists the processes and, with counters, reads fresh details of each
// listed process tagged now. Tag calls proceed meanwhile.
func (t *Tagger) sample(counters bool) procSample {
	procs := t.ps.List()
	s := procSample{table: make(map[int32]ProcInfo, len(procs))}
	for _, p := range procs {
		s.table[p.PID] = p
	}
	var pids []int32
	if counters {
		t.mu.RLock()
		for pid, tagged := range t.tagged {
			if _, alive := s.table[pid]; tagged && alive {
				pids = append(pids, pid)
			}
		}
		t.mu.RUnlock()
	}
	s.at = t.now()
	s.fresh = make(map[int32]ProcInfo, len(pids))
	for _, pid := range pids {
		if p, ok := t.ps.Info(pid); ok {
			s.fresh[pid] = p
		}
	}
	return s
}

// applyLocked installs a sample as the process table and tags candidates,
// returning the pids it tagged that were not tagged when it started. Callers
// hold t.mu.
func (t *Tagger) applyLocked(s procSample) []AgentInfo {
	t.table = s.table
	for pid, id := range t.idents {
		if p, ok := t.table[pid]; !ok || !id.of(p) {
			delete(t.idents, pid)
		}
	}
	t.pruneLineageLocked(s.at)

	// Prune cache entries for dead pids. Beyond bounding growth on a
	// long-running daemon with heavy process churn, this is a correctness fix:
	// a recycled pid must never inherit the previous process's agent tag.
	for pid, info := range t.cache {
		p, alive := t.table[pid]
		if !alive || (t.tagged[pid] && !info.StartedAt.IsZero() && !p.StartTime.IsZero() && !sameStart(info.StartedAt, p.StartTime)) {
			delete(t.cache, pid)
			delete(t.tagged, pid)
			continue
		}
		if !info.rootReused && t.rootReusedLocked(info.RootPID, info.rootStart) {
			info.rootReused = true
			t.cache[pid] = info
		}
	}

	// Refresh volatile counters only for processes already attributed to an
	// agent. This keeps idle scans cheap while making the cached resource view
	// current for live sessions.
	for pid, previous := range t.cache {
		if !t.tagged[pid] {
			continue
		}
		fresh, ok := s.fresh[pid]
		// A tag made after the sample began read newer details than it holds.
		if !ok || previous.sampledAt.After(s.at) {
			continue
		}
		fresh = mergeProcInfo(t.table[pid], fresh)
		if !previous.StartedAt.IsZero() && !fresh.StartTime.IsZero() && !previous.StartedAt.Equal(fresh.StartTime) {
			delete(t.cache, pid)
			delete(t.tagged, pid)
			continue
		}

		previous.PPID = fresh.PPID
		if fresh.Exe != "" {
			previous.ExePath = fresh.Exe
		} else if fresh.Comm != "" {
			previous.ExePath = fresh.Comm
		}
		if fresh.CWD != "" {
			previous.CWD = fresh.CWD
		}
		if !fresh.StartTime.IsZero() {
			previous.StartedAt = fresh.StartTime
		}
		if fresh.RSSBytes != 0 || previous.RSSBytes == 0 {
			previous.RSSBytes = fresh.RSSBytes
		}
		if fresh.CPUTime != 0 || previous.CPUTime == 0 {
			previous.CPUPercent = cpuPercent(previous.CPUTime, previous.sampledAt, fresh.CPUTime, s.at)
			previous.CPUTime = fresh.CPUTime
			previous.sampledAt = s.at
		}
		t.cache[pid] = previous
		t.table[pid] = fresh
		t.noteIdentLocked(pid, fresh)
	}

	// Pre-populate tagging for candidate process trees without discarding existing positively tagged agent cache
	var newly []AgentInfo
	for pid := range t.table {
		if t.isCandidateLocked(pid) {
			wasTagged := t.tagged[pid]
			if !wasTagged {
				// A negative entry from a Tag made while the matching
				// ancestor was absent must not hide the match now.
				delete(t.cache, pid)
				delete(t.tagged, pid)
			}
			if info, ok := t.tagLocked(pid); ok && !wasTagged {
				newly = append(newly, t.rootedInfoLocked(info))
			}
		}
	}
	return newly
}

func (t *Tagger) Tag(pid int32) (AgentInfo, bool) {
	t.mu.RLock()
	info, ok := t.cache[pid]
	tagged := t.tagged[pid]
	if tagged {
		info = t.rootedInfoLocked(info)
	}
	t.mu.RUnlock()

	if ok && tagged {
		return info, true
	}
	if ok && !tagged {
		return AgentInfo{}, false
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	info, tagged = t.tagLocked(pid)
	return t.rootedInfoLocked(info), tagged
}

// LiveAgentFamily checks whether pid should be treated as an agent for API
// authorization. A tracked agent stays restricted. Confirming a non-agent
// requires a complete live walk, independent of cached telemetry misses.
// An adopted group member with possible agent ancestry is treated as unknown.
func (t *Tagger) LiveAgentFamily(pid int32) (isAgent, known bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.tagged[pid] {
		return true, true
	}

	seen := make(map[int32]bool)
	for hops := 0; hops < 32 && pid > 0 && !seen[pid]; hops++ {
		seen[pid] = true
		p, ok := t.ps.Info(pid)
		if !ok {
			return false, false
		}
		if def, matched := t.matchLocked(p); matched {
			t.noteAgentStartLocked(def.Name, def.Kind, p.StartTime)
			return true, true
		}
		// A live ancestor's recorded family still applies after adoption.
		if r, held := t.lineage[pid]; held && r.of(p.StartTime) {
			t.noteAgentStartLocked(r.name, r.kind, r.rootStart)
			return true, true
		}
		// An executable can be readable even when the process metadata
		// containing its parent is unavailable.
		if p.StartTime.IsZero() || (p.Exe == "" && p.Comm == "") {
			return false, false
		}
		if p.PPID == 0 {
			return false, true
		}
		if p.PPID == 1 && p.PGID != 0 && p.PGID != p.PID && t.couldFollowAgentStartLocked(p.StartTime) {
			return false, false
		}
		pid = p.PPID
	}
	return false, false
}

func (t *Tagger) noteAgentStartLocked(name, kind string, start time.Time) {
	if kind == config.AgentKindInfra || start.IsZero() {
		return
	}
	t.rootMu.Lock()
	defer t.rootMu.Unlock()
	if first := t.firstAgentStarts[name]; first.IsZero() || start.Before(first) {
		t.firstAgentStarts[name] = start
	}
}

func (t *Tagger) couldFollowAgentStartLocked(start time.Time) bool {
	t.rootMu.Lock()
	defer t.rootMu.Unlock()
	for _, first := range t.firstAgentStarts {
		if !start.Before(first) {
			return true
		}
	}
	return false
}

// ParentPID returns pid's parent from the last process table, falling back to
// the process source for a pid the table does not hold. 0, false when the pid
// is unknown to both.
func (t *Tagger) ParentPID(pid int32) (int32, bool) {
	t.mu.RLock()
	p, ok := t.table[pid]
	t.mu.RUnlock()
	if ok {
		return p.PPID, true
	}
	if p, ok := t.ps.Info(pid); ok {
		return p.PPID, true
	}
	return 0, false
}

// LiveFamily verifies the cached attribution against the process source now.
// A kernel peer PID alone is insufficient: its ancestry and the root's start
// time must still agree, preventing PID reuse from inheriting permission.
func (t *Tagger) LiveFamily(pid int32) (AgentInfo, bool) {
	info, ok := t.Tag(pid)
	if !ok || info.RootPID <= 0 || info.rootReused {
		return AgentInfo{}, false
	}
	root, ok := t.Tag(info.RootPID)
	if !ok || root.fromLineage || root.StartedAt.IsZero() ||
		(!info.rootStart.IsZero() && !sameStart(root.StartedAt, info.rootStart)) {
		return AgentInfo{}, false
	}
	seen := map[int32]bool{}
	for steps := 0; pid > 0 && steps < 64 && !seen[pid]; steps++ {
		seen[pid] = true
		p, live := t.ps.Info(pid)
		if !live {
			return AgentInfo{}, false
		}
		if pid == root.PID {
			if !p.StartTime.Equal(root.StartedAt) || p.Exe == "" || p.CWD == "" {
				return AgentInfo{}, false
			}
			root.ExePath = p.Exe
			root.CWD = p.CWD
			return root, true
		}
		pid = p.PPID
	}
	return AgentInfo{}, false
}

// Alive reports whether pid exists: in the last process table, or, when one
// sample missed it, in the process source. The cache is not touched.
func (t *Tagger) Alive(pid int32) bool {
	t.mu.RLock()
	_, ok := t.table[pid]
	t.mu.RUnlock()
	if ok {
		return true
	}
	_, ok = t.ps.Info(pid)
	return ok
}

// Started reports when the process now holding pid started, read as Alive
// reads liveness; ok is false when pid is gone.
func (t *Tagger) Started(pid int32) (time.Time, bool) {
	t.mu.RLock()
	p, ok := t.table[pid]
	t.mu.RUnlock()
	if !ok {
		p, ok = t.ps.Info(pid)
	}
	return p.StartTime, ok
}

func (t *Tagger) tagLocked(pid int32) (AgentInfo, bool) {
	if info, ok := t.cache[pid]; ok {
		return info, t.tagged[pid]
	}

	chain := make([]int32, 0, 8)
	curr := pid
	visited := make(map[int32]bool)
	var self ProcInfo
	selfOK := false

	for hops := 0; hops < 32 && curr > 0; hops++ {
		if visited[curr] {
			break
		}
		visited[curr] = true
		chain = append(chain, curr)

		// The tag carries the process's own live details; an ancestor
		// needs only what names it.
		read := t.identLocked
		if hops == 0 {
			read = t.procLocked
		}
		pInfo, ok := read(curr)
		if hops == 0 {
			self, selfOK = pInfo, ok
		}
		if !ok {
			break
		}

		if agentDef, matched := t.matchLocked(pInfo); matched {
			targetProc, _ := t.table[pid]
			root := t.familyRootLocked(curr, pInfo, agentDef.Name, visited, 32-hops-1)
			exePath := targetProc.Exe
			if exePath == "" {
				exePath = targetProc.Comm
			}
			res := AgentInfo{
				Name: agentDef.Name,
				// Normalize here too: configs built in-process (tests)
				// skip the loader's normalization pass.
				Kind:      config.NormalizeAgentKind(agentDef.Kind),
				ExePath:   exePath,
				CWD:       targetProc.CWD,
				PID:       pid,
				PPID:      targetProc.PPID,
				Chain:     chain,
				StartedAt: targetProc.StartTime,
				RSSBytes:  targetProc.RSSBytes,
				CPUTime:   targetProc.CPUTime,
				RootPID:   root,
				rootStart: t.table[root].StartTime,
				sampledAt: t.now(),
			}
			t.noteAgentStartLocked(res.Name, res.Kind, res.rootStart)
			t.cache[pid] = res
			t.tagged[pid] = true
			return res, true
		}

		curr = pInfo.PPID
	}

	// No live ancestor matched: the process's own lineage record names the
	// family it joined before its family ancestors exited.
	if selfOK {
		if res, ok := t.lineageTagLocked(pid, self); ok {
			t.noteAgentStartLocked(res.Name, res.Kind, res.rootStart)
			t.cache[pid] = res
			t.tagged[pid] = true
			return res, true
		}
	}

	// No match, and the walk cannot go any further — pid resolved to nothing
	// (never in the table, ps.Info failed), an ancestor's ps.Info
	// failed, or we ran out of hops/parents to match against. Cache the miss
	// unconditionally: applyLocked prunes cache entries for pids missing
	// from its table on every refresh, so a pid that is genuinely dead costs
	// at most one lookup per refresh interval instead of one per event.
	t.tagged[pid] = false
	t.cache[pid] = AgentInfo{}
	return AgentInfo{}, false
}

// procLocked reads pid from the process table, filling a missing entry or a
// missing exe from the process source.
func (t *Tagger) procLocked(pid int32) (ProcInfo, bool) {
	pInfo, ok := t.table[pid]
	if ok && pInfo.Exe != "" {
		return pInfo, true
	}
	dynamicInfo, found := t.ps.Info(pid)
	if !found {
		return pInfo, ok
	}
	if ok {
		dynamicInfo = mergeProcInfo(pInfo, dynamicInfo)
	}
	t.noteIdentLocked(pid, dynamicInfo)
	if dynamicInfo.Exe == "" {
		return pInfo, ok
	}
	t.table[pid] = dynamicInfo
	return dynamicInfo, true
}

// identLocked reads what an ancestor walk needs of pid: its parent, start
// time and what names it. The process source is read only for a process
// not named before.
func (t *Tagger) identLocked(pid int32) (ProcInfo, bool) {
	if p, ok := t.table[pid]; ok {
		if named, known := t.namedLocked(p); known {
			return named, true
		}
	}
	return t.procLocked(pid)
}

// MatchExe names the agent whose match strings hit exe: the test Tag applies
// to a process, for a caller holding only the executable path (a file event
// from a pid the tagger has not cached yet).
func (t *Tagger) MatchExe(exe string) (string, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	def, ok := t.matchLocked(ProcInfo{Exe: exe})
	return def.Name, ok
}

// matchLocked returns the first agent definition matching the process's exe
// (or comm when the exe is unknown).
func (t *Tagger) matchLocked(p ProcInfo) (config.AgentDef, bool) {
	matchTarget := p.Exe
	if matchTarget == "" {
		matchTarget = p.Comm
	}
	if matchTarget == "" {
		return config.AgentDef{}, false
	}
	matchTargetLower := strings.ToLower(matchTarget)
	isNode := nodeExecutable(p.Exe)
	for _, agentDef := range t.cfg.Agents {
		if isNode && agentDef.Name == "grok-build" {
			prog := strings.ToLower(p.RuntimeProgram)
			comm := strings.ToLower(p.Comm)
			for _, matchStr := range agentDef.Match {
				m := strings.ToLower(matchStr)
				if (prog != "" && strings.Contains(prog, m)) || (comm != "" && strings.Contains(comm, m)) {
					return agentDef, true
				}
			}
			continue
		}
		target := matchTargetLower
		if isNode && agentDef.Name == "openclaw" {
			target = strings.ToLower(p.RuntimeProgram)
			if target == "" {
				target = strings.ToLower(p.Comm)
			}
		}
		for _, matchStr := range agentDef.Match {
			if strings.Contains(target, strings.ToLower(matchStr)) {
				return agentDef, true
			}
		}
	}
	return config.AgentDef{}, false
}

// familyRootLocked walks up from the matched process while each parent
// continues the family — cached and tagged with the same Name, or its
// exe/comm matches the same agent definition (the def match covers ancestors
// not yet cached) — and returns the highest such pid, the family root (a
// harness wrapper that execs its native binary is one family). An
// intermediate that does neither (an untagged, non-matching shell, say) is
// walked through transparently instead of stopping the search. A parent that
// IS cached+tagged with a different Name, or that matches a different agent
// definition, is a different harness's process: the walk stops there instead
// of absorbing it, within the same 32-hop/visited bounds as tagLocked.
func (t *Tagger) familyRootLocked(matched int32, p ProcInfo, name string, visited map[int32]bool, budget int) int32 {
	root := matched
	for ; budget > 0; budget-- {
		ppid := p.PPID
		if ppid <= 0 || visited[ppid] {
			break
		}
		visited[ppid] = true
		parent, ok := t.identLocked(ppid)
		if !ok {
			break
		}
		if info, cachedOk := t.cache[ppid]; cachedOk && t.tagged[ppid] {
			if info.Name != name {
				break
			}
			root = ppid
		} else if def, matched := t.matchLocked(parent); matched {
			if def.Name != name {
				break
			}
			root = ppid
		}
		p = parent
	}
	return root
}

// RefreshInterval is how long to wait between kern.proc.all walks.
// Idle (no tagged agents): 5s. Live sessions: 3s — spawn/exit still shows
// up on a glance, without a 1 Hz walk on the multi-harness machine.
func RefreshInterval(anyTagged bool) time.Duration {
	if anyTagged {
		return 3 * time.Second
	}
	return 5 * time.Second
}

func cpuPercent(previousCPU time.Duration, previousAt time.Time, currentCPU time.Duration, currentAt time.Time) float64 {
	if previousAt.IsZero() || !currentAt.After(previousAt) || currentCPU < previousCPU {
		return 0
	}
	return float64(currentCPU-previousCPU) / float64(currentAt.Sub(previousAt)) * 100
}

func (t *Tagger) Any() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, isTagged := range t.tagged {
		if isTagged {
			return true
		}
	}
	return false
}

func (t *Tagger) TaggedPIDs() map[int32]AgentInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	res := make(map[int32]AgentInfo)
	for pid, info := range t.cache {
		if !t.tagged[pid] {
			continue
		}
		info = t.rootedInfoLocked(info)
		r, recorded := t.lineage[pid]
		if !info.fromLineage && !info.rootReused && !(recorded && r.name == info.Name && r.of(info.StartedAt)) {
			info.RootPID = rootPIDLocked(t.cache, t.tagged, info)
		}
		_, parentAlive := t.table[info.PPID]
		info.IsOrphan = info.PPID > 1 && !parentAlive
		res[pid] = info
	}
	return res
}

// mergeProcInfo keeps List()-cheap fields (start time, ppid) when Info()
// only fills the lazy ones (exe, rss, cumulative CPU).
func mergeProcInfo(listed, info ProcInfo) ProcInfo {
	if info.PPID == 0 {
		info.PPID = listed.PPID
	}
	if info.StartTime.IsZero() {
		info.StartTime = listed.StartTime
	}
	if info.RSSBytes == 0 {
		info.RSSBytes = listed.RSSBytes
	}
	if info.CPUTime == 0 {
		info.CPUTime = listed.CPUTime
	}
	if info.CWD == "" {
		info.CWD = listed.CWD
	}
	if info.Comm == "" {
		info.Comm = listed.Comm
	}
	return info
}

// rootPIDLocked walks up same-family tagged parents. The instance root is
// the highest ancestor still tagged with the same agent name.
func rootPIDLocked(cache map[int32]AgentInfo, tagged map[int32]bool, info AgentInfo) int32 {
	cur := info
	seen := map[int32]bool{}
	for hops := 0; hops < 32; hops++ {
		if seen[cur.PID] {
			return cur.PID
		}
		seen[cur.PID] = true
		parent, ok := cache[cur.PPID]
		if !ok || !tagged[cur.PPID] || parent.Name != cur.Name {
			return cur.PID
		}
		cur = parent
	}
	return cur.PID
}
