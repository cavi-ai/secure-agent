package agents

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
)

type fakeProcs map[int32]ProcInfo

func (f fakeProcs) List() []ProcInfo {
	res := make([]ProcInfo, 0, len(f))
	for _, p := range f {
		res = append(res, p)
	}
	return res
}

func (f fakeProcs) Info(pid int32) (ProcInfo, bool) {
	p, ok := f[pid]
	return p, ok
}

func TestTagInheritsFromAgentParent(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"},
		200: {PID: 200, PPID: 100, Exe: "/usr/local/bin/node"},
		999: {PID: 999, PPID: 1, Exe: "/bin/ls"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	info, ok := tg.Tag(200)
	if !ok || info.Name != "claude" {
		t.Fatalf("Tag(200) = %+v, %v; want claude,true", info, ok)
	}
	if info.Kind != "agent" {
		t.Fatalf("Tag(200).Kind = %q, want agent", info.Kind)
	}
	if _, ok := tg.Tag(999); ok {
		t.Fatal("Tag(999) tagged an unrelated process")
	}
	if !tg.Any() {
		t.Fatal("Any() = false with a live agent")
	}
}

func TestLiveAgentFamilyUsesCurrentProcessMetadata(t *testing.T) {
	start := time.Now()
	procs := fakeProcs{
		1:   {PID: 1, Comm: "init", StartTime: start},
		100: {PID: 100, PPID: 1, Exe: "/bin/sh", StartTime: start},
		200: {PID: 200, PPID: 100, Exe: "/bin/sh", StartTime: start},
	}
	cfg := config.Config{Agents: []config.AgentDef{{Name: "harness", Match: []string{"/bin/harness"}}}}
	tg := New(cfg, procs)
	if _, tagged := tg.Tag(200); tagged {
		t.Fatal("ordinary process should have a cached miss")
	}
	if agent, known := tg.LiveAgentFamily(200); agent || !known {
		t.Fatalf("ordinary family = (%v, %v), want (false, true)", agent, known)
	}

	parent := procs[100]
	parent.Exe = "/bin/harness"
	procs[100] = parent
	if agent, known := tg.LiveAgentFamily(200); !agent || !known {
		t.Fatalf("current family = (%v, %v), want (true, true)", agent, known)
	}
	if _, tagged := tg.Tag(200); tagged {
		t.Fatal("live family lookup changed telemetry attribution")
	}
}

func TestLiveAgentFamilyRequiresCompleteAncestry(t *testing.T) {
	start := time.Now()
	procs := fakeProcs{
		100: {PID: 100, PPID: 101, Exe: "/bin/sh", StartTime: start},
		101: {PID: 101, PPID: 100, Exe: "/bin/sh", StartTime: start},
		200: {PID: 200, PPID: 201, Exe: "/bin/sh", StartTime: start},
		300: {PID: 300, Exe: "/bin/sh"},
	}
	tg := New(config.Config{}, procs)
	for _, pid := range []int32{100, 200, 300, 400} {
		if agent, known := tg.LiveAgentFamily(pid); agent || known {
			t.Errorf("incomplete family for %d = (%v, %v), want (false, false)", pid, agent, known)
		}
	}
}

// A launchd-parented process that does not lead its process group and started
// after a matched family root, or any descendant of one, is not known.
func TestLiveAgentFamilyDetachedProcess(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	cfg := config.Config{Agents: []config.AgentDef{{Name: "harness", Match: []string{"/bin/harness"}}}}
	launchd := ProcInfo{PID: 1, PGID: 1, Comm: "launchd", Exe: "/sbin/launchd", StartTime: t0.Add(-time.Hour)}
	root := ProcInfo{PID: 100, PPID: 1, PGID: 100, Exe: "/bin/harness", StartTime: t0}
	detached := ProcInfo{PID: 300, PPID: 1, PGID: 200, Exe: "/bin/sleep", StartTime: t0.Add(time.Second)}
	child := ProcInfo{PID: 301, PPID: 300, PGID: 200, Exe: "/bin/cat", StartTime: t0.Add(2 * time.Second)}
	early := detached
	early.StartTime = t0.Add(-time.Second)
	unread := detached
	unread.PGID = 0
	leader := ProcInfo{PID: 400, PPID: 1, PGID: 400, Exe: "/Applications/Browser.app/Contents/MacOS/Browser", StartTime: t0.Add(time.Second)}
	terminal := ProcInfo{PID: 500, PPID: 1, PGID: 500, Exe: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", StartTime: t0.Add(time.Second)}
	shell := ProcInfo{PID: 501, PPID: 500, PGID: 501, Exe: "/bin/zsh", StartTime: t0.Add(2 * time.Second)}
	command := ProcInfo{PID: 502, PPID: 501, PGID: 502, Exe: "/usr/bin/make", StartTime: t0.Add(3 * time.Second)}

	for _, tc := range []struct {
		name         string
		procs        []ProcInfo
		rootExits    bool
		pid          int32
		agent, known bool
	}{
		{"adopted non-leader started after the root", []ProcInfo{launchd, root, detached}, false, 300, false, false},
		{"child of an adopted non-leader", []ProcInfo{launchd, root, detached, child}, false, 301, false, false},
		{"adopted non-leader after the root exits", []ProcInfo{launchd, root, detached}, true, 300, false, false},
		{"no family root matched", []ProcInfo{launchd, detached}, false, 300, false, true},
		{"adopted non-leader started before the root", []ProcInfo{launchd, root, early}, false, 300, false, true},
		{"adopted group leader started after the root", []ProcInfo{launchd, root, leader}, false, 400, false, true},
		{"command in a terminal shell", []ProcInfo{launchd, root, terminal, shell, command}, false, 502, false, true},
		{"unread process group", []ProcInfo{launchd, root, unread}, false, 300, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			procs := fakeProcs{}
			for _, p := range tc.procs {
				procs[p.PID] = p
			}
			tg := New(cfg, procs)
			tg.Refresh()
			if tc.rootExits {
				delete(procs, root.PID)
				tg.Refresh()
			}
			if agent, known := tg.LiveAgentFamily(tc.pid); agent != tc.agent || known != tc.known {
				t.Fatalf("LiveAgentFamily(%d) = (%v, %v), want (%v, %v)", tc.pid, agent, known, tc.agent, tc.known)
			}
		})
	}
}

func TestDetachedAuthorizationUsesEnabledAgentDefinitions(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	procs := fakeProcs{
		1:   {PID: 1, Exe: "/sbin/init", StartTime: t0.Add(-time.Hour)},
		100: {PID: 100, PPID: 1, PGID: 100, Exe: "/bin/model-server", StartTime: t0},
		200: {PID: 200, PPID: 1, PGID: 200, Exe: "/bin/harness", StartTime: t0},
		300: {PID: 300, PPID: 1, PGID: 250, Exe: "/bin/maintenance", StartTime: t0.Add(time.Second)},
	}
	infra := config.AgentDef{Name: "model-server", Kind: config.AgentKindInfra, Match: []string{"/bin/model-server"}}
	agent := config.AgentDef{Name: "harness", Match: []string{"/bin/harness"}}
	tg := New(config.Config{Agents: []config.AgentDef{infra}}, procs)
	tg.Refresh()

	check := func(stage string, wantKnown bool) {
		t.Helper()
		if isAgent, known := tg.LiveAgentFamily(300); isAgent || known != wantKnown {
			t.Errorf("%s: maintenance job = (%v, %v), want (false, %v)", stage, isAgent, known, wantKnown)
		}
	}
	check("infrastructure only", true)
	if isAgent, known := tg.LiveAgentFamily(100); !isAgent || !known {
		t.Errorf("matched infrastructure = (%v, %v), want (true, true)", isAgent, known)
	}
	tg.SetAgents([]config.AgentDef{infra, agent})
	delete(procs, 200)
	tg.SetAgents([]config.AgentDef{agent})
	check("agent still enabled after it exits", false)
	tg.SetAgents([]config.AgentDef{infra})
	check("agent disabled", true)
	tg.SetAgents([]config.AgentDef{infra, agent})
	check("agent reenabled without a fresh observation", true)
}

func TestDetachedAuthorizationRecordsLiveOnlyMatch(t *testing.T) {
	procs := lineageProcs()
	job := procs[900]
	job.PGID = 700
	procs[900] = job
	tg := New(lineageConfig(), procs)
	if agent, known := tg.LiveAgentFamily(500); !agent || !known {
		t.Fatalf("live root = (%v, %v), want (true, true)", agent, known)
	}
	delete(procs, 500)
	if agent, known := tg.LiveAgentFamily(900); agent || known {
		t.Errorf("detached job after a live root observation = (%v, %v), want (false, false)", agent, known)
	}
}

func TestParentPID(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/codex"},
		200: {PID: 200, PPID: 100, Exe: "/usr/local/bin/codex"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	if ppid, ok := tg.ParentPID(200); !ok || ppid != 100 {
		t.Fatalf("ParentPID(200) = %d, %v; want 100, true", ppid, ok)
	}
	if ppid, ok := tg.ParentPID(999); ok || ppid != 0 {
		t.Fatalf("ParentPID(999) = %d, %v; want 0, false", ppid, ok)
	}
	// A pid spawned after the last refresh is read from the process source.
	fake[300] = ProcInfo{PID: 300, PPID: 200, Exe: "/bin/zsh"}
	if ppid, ok := tg.ParentPID(300); !ok || ppid != 200 {
		t.Fatalf("ParentPID(300) = %d, %v; want 200, true", ppid, ok)
	}
}

// The Grok Build / Cursor IDE and local model servers are shared infrastructure,
// not agents: still tagged (monitored, killable) but marked kind=infra so counts
// and the "reclaimable" headline exclude them.
func TestTagMarksIDEAndModelServersAsInfra(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Cursor.app/Contents/MacOS/Cursor"},
		101: {PID: 101, PPID: 1, Exe: "/usr/local/bin/ollama serve"},
		102: {PID: 102, PPID: 1, Exe: "/usr/local/bin/cursor-agent"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()

	ide, ok := tg.Tag(100)
	if !ok || ide.Name != "grok-build-ide" || ide.Kind != config.AgentKindInfra {
		t.Fatalf("Tag(100) = %+v, %v; want grok-build-ide/infra", ide, ok)
	}
	ollama, ok := tg.Tag(101)
	if !ok || ollama.Name != "ollama" || ollama.Kind != config.AgentKindInfra {
		t.Fatalf("Tag(101) = %+v, %v; want ollama/infra", ollama, ok)
	}
	// The CLI harness stays an agent — only the IDE is infra.
	cli, ok := tg.Tag(102)
	if !ok || cli.Name != "grok-build" || cli.Kind != "agent" {
		t.Fatalf("Tag(102) = %+v, %v; want grok-build/agent", cli, ok)
	}
}

func TestTagGrokBuildNodeRuntimeAndIDE(t *testing.T) {
	now := time.Now()
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node", Comm: "grok-agents", StartTime: now},
		101: {PID: 101, PPID: 1, Exe: "/Applications/Grok Build.app/Contents/Resources/app/resources/helpers/node", Comm: "grok-agents", StartTime: now},
		102: {PID: 102, PPID: 1, Exe: "/Applications/Cursor.app/Contents/Frameworks/Cursor Helper.app/Contents/MacOS/Cursor Helper", Comm: "Cursor Helper", StartTime: now},
		103: {PID: 103, PPID: 100, Exe: "/bin/zsh", Comm: "zsh", StartTime: now},
		104: {PID: 104, PPID: 1, Exe: "/Applications/Cursor.app/Contents/Resources/app/resources/helpers/node", Comm: "node", RuntimeProgram: "/path/to/grok-agents", StartTime: now},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()

	for _, pid := range []int32{100, 101, 104} {
		info, ok := tg.Tag(pid)
		if !ok || info.Name != "grok-build" || info.Kind != "agent" {
			t.Errorf("Tag(%d) = %+v, %v; want grok-build/agent", pid, info, ok)
		}
	}
	helper, ok := tg.Tag(102)
	if !ok || helper.Name != "grok-build-ide" || helper.Kind != config.AgentKindInfra {
		t.Errorf("Tag(102) = %+v, %v; want grok-build-ide/infra", helper, ok)
	}
	child, ok := tg.Tag(103)
	if !ok || child.Name != "grok-build" || child.Kind != "agent" || child.RootPID != 100 {
		t.Errorf("Tag(103) = %+v, %v; want grok-build/agent rooted at 100", child, ok)
	}

	// Verify nodeProgram recognizes grok-agents, grok-build, and grok argv[0] titles.
	for _, title := range []string{"grok-agents", "grok-build", "grok"} {
		if got := nodeProgram([]string{title, "--flag"}, ""); got != title {
			t.Errorf("nodeProgram([%q]) = %q, want %q", title, got, title)
		}
	}
}

// The Claude desktop app, its helpers and its launch wrapper are infra; the
// claude process each Code conversation runs (bundled under Application
// Support) stays an agent and is its own family root.
func TestClaudeDesktopIsInfraAndConversationIsItsOwnRoot(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Claude.app/Contents/MacOS/Claude"},
		101: {PID: 101, PPID: 100, Exe: "/Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer)"},
		102: {PID: 102, PPID: 100, Exe: "/Applications/Claude.app/Contents/Helpers/disclaimer"},
		103: {PID: 103, PPID: 102, Exe: "/Users/x/Library/Application Support/Claude/claude-code/2.1.281/claude.app/Contents/MacOS/claude"},
		104: {PID: 104, PPID: 103, Exe: "/usr/bin/python3"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	for _, pid := range []int32{100, 101, 102} {
		if info, ok := tg.Tag(pid); !ok || info.Name != "claude-desktop" || info.Kind != config.AgentKindInfra {
			t.Fatalf("Tag(%d) = %+v, %v; want claude-desktop/infra", pid, info, ok)
		}
	}
	for _, pid := range []int32{103, 104} {
		if info, ok := tg.Tag(pid); !ok || info.Name != "claude" || info.Kind != "agent" || info.RootPID != 103 {
			t.Fatalf("Tag(%d) = %+v, %v; want claude/agent rooted at 103", pid, info, ok)
		}
	}
}

// A named OpenClaw process remains an agent when it uses bundled Node.
func TestTagOpenClawAsAgent(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Comm: "openclaw-gateway", Exe: "/Volumes/x/.openclaw/node-v24/bin/node"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	info, ok := tg.Tag(100)
	if !ok || info.Name != "openclaw" || info.Kind != "agent" {
		t.Fatalf("Tag(100) = %+v, %v; want openclaw/agent", info, ok)
	}
}

func TestSharedNodeRuntimeInheritsItsHost(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Codex.app/Contents/MacOS/Codex"},
		200: {PID: 200, PPID: 100, Comm: "node", Exe: "/opt/.openclaw/node/bin/node", CWD: "/plugins/creative-production"},
		201: {PID: 201, PPID: 200, Exe: "/usr/bin/python3"},
		300: {PID: 300, PPID: 1, Comm: "node", Exe: "/opt/.openclaw/node/bin/node"},
	}
	c, err := config.Load("/nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	tg := New(c, fake)
	tg.Refresh()
	for _, pid := range []int32{200, 201} {
		if info, ok := tg.Tag(pid); !ok || info.Name != "codex" || info.RootPID != 100 {
			t.Errorf("Tag(%d) = %+v, %v; want codex rooted at 100", pid, info, ok)
		}
	}
	if info, ok := tg.Tag(300); ok {
		t.Errorf("standalone shared runtime tagged without a harness program: %+v", info)
	}
}

func TestOpenClawNodeProgramKeepsItsOwnFamily(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/codex"},
		200: {PID: 200, PPID: 100, Comm: "node", Exe: "/opt/.openclaw/node/bin/node", RuntimeProgram: "/opt/openclaw/dist/index.js"},
		201: {PID: 201, PPID: 200, Comm: "node", Exe: "/opt/.openclaw/node/bin/node", RuntimeProgram: "/plugins/mcp/server.mjs"},
		300: {PID: 300, PPID: 100, Comm: "node", Exe: "/usr/bin/node", RuntimeProgram: "/opt/openclaw/openclaw.mjs"},
	}
	c, err := config.Load("/nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	tg := New(c, fake)
	tg.Refresh()
	for _, pair := range [][2]int32{{200, 200}, {201, 200}, {300, 300}} {
		if info, ok := tg.Tag(pair[0]); !ok || info.Name != "openclaw" || info.RootPID != pair[1] {
			t.Errorf("Tag(%d)=%+v,%v; want openclaw rooted at %d", pair[0], info, ok, pair[1])
		}
	}
	if name, ok := tg.MatchExe("/opt/.openclaw/node/bin/node"); ok {
		t.Errorf("executable-only match=%q; shared Node is not OpenClaw", name)
	}
}

type countingProcSource struct {
	procs     map[int32]ProcInfo
	infoCalls int
}

func (c *countingProcSource) List() []ProcInfo {
	res := make([]ProcInfo, 0, len(c.procs))
	for _, p := range c.procs {
		res = append(res, p)
	}
	return res
}

func (c *countingProcSource) Info(pid int32) (ProcInfo, bool) {
	c.infoCalls++
	p, ok := c.procs[pid]
	return p, ok
}

func TestRefreshZeroSyscallsOnIdleMachine(t *testing.T) {
	src := &countingProcSource{
		procs: map[int32]ProcInfo{
			1:  {PID: 1, PPID: 0, Comm: "launchd"},
			10: {PID: 10, PPID: 1, Comm: "WindowServer"},
			20: {PID: 20, PPID: 1, Comm: "Finder"},
			30: {PID: 30, PPID: 1, Comm: "zsh"},
			40: {PID: 40, PPID: 30, Comm: "ls"},
		},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)

	tg.Refresh()

	if src.infoCalls != 0 {
		t.Fatalf("Refresh executed %d Info syscalls on idle machine with no agents, expected 0", src.infoCalls)
	}
	if tg.Any() {
		t.Fatal("Any() returned true on idle machine")
	}

	// Now add an agent candidate
	src.procs[100] = ProcInfo{PID: 100, PPID: 1, Comm: "Cursor Helper"}
	src.procs[101] = ProcInfo{PID: 101, PPID: 100, Comm: "node"}

	tg.Refresh()
	if !tg.Any() {
		t.Fatal("Any() returned false after agent candidate spawned")
	}
}

func TestTaggedPIDsRootAndOrphan(t *testing.T) {
	start := time.Date(2026, 9, 9, 16, 0, 0, 0, time.UTC)
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", StartTime: start, RSSBytes: 1000},
		200: {PID: 200, PPID: 100, Exe: "/usr/local/bin/node", StartTime: start.Add(time.Minute), RSSBytes: 200},
		300: {PID: 300, PPID: 999, Exe: "/usr/local/bin/claude", StartTime: start.Add(2 * time.Minute), RSSBytes: 50},
		400: {PID: 400, PPID: 1, Exe: "/usr/local/bin/claude", StartTime: start.Add(3 * time.Minute), RSSBytes: 80},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()

	tagged := tg.TaggedPIDs()
	if tagged[100].RootPID != 100 {
		t.Fatalf("pid 100 root=%d, want 100", tagged[100].RootPID)
	}
	if tagged[200].RootPID != 100 {
		t.Fatalf("pid 200 root=%d, want 100 (inherited)", tagged[200].RootPID)
	}
	if tagged[400].RootPID != 400 {
		t.Fatalf("pid 400 root=%d, want 400 (second session)", tagged[400].RootPID)
	}
	if tagged[100].IsOrphan || tagged[200].IsOrphan || tagged[400].IsOrphan {
		t.Fatalf("live tree marked orphan: %+v", tagged)
	}
	if !tagged[300].IsOrphan {
		t.Fatal("pid 300 (parent 999 missing) should be orphan")
	}
	if tagged[300].RootPID != 300 {
		t.Fatalf("orphan root=%d, want 300", tagged[300].RootPID)
	}
}

// Tag reports the family root: the highest ancestor matching the same agent
// definition, and it agrees with TaggedPIDs.
func TestTagReportsFamilyRoot(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex"},
		101: {PID: 101, PPID: 100, Exe: "/bin/zsh"},
		200: {PID: 200, PPID: 1, Exe: "/opt/homebrew/bin/codex"},
		201: {PID: 201, PPID: 200, Exe: "/opt/homebrew/lib/codex/bin/codex"},
		202: {PID: 202, PPID: 201, Exe: "/bin/zsh"},
		300: {PID: 300, PPID: 1, Exe: "/usr/local/bin/claude"},
		301: {PID: 301, PPID: 300, Exe: "/opt/homebrew/bin/codex"},
		302: {PID: 302, PPID: 301, Exe: "/bin/sh"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	// A pid spawned after the refresh is tagged through the process source.
	fake[203] = ProcInfo{PID: 203, PPID: 202, Exe: "/bin/zsh"}

	want := map[int32]int32{100: 100, 101: 100, 200: 200, 201: 200, 202: 200, 203: 200, 301: 301, 302: 301}
	for pid, root := range want {
		info, ok := tg.Tag(pid)
		if !ok || info.RootPID != root {
			t.Fatalf("Tag(%d) = root %d, %v; want %d", pid, info.RootPID, ok, root)
		}
	}
	tagged := tg.TaggedPIDs()
	for _, pid := range []int32{101, 202, 203, 302} {
		info, _ := tg.Tag(pid)
		if tagged[pid].RootPID != info.RootPID {
			t.Fatalf("pid %d: TaggedPIDs root %d, Tag root %d", pid, tagged[pid].RootPID, info.RootPID)
		}
	}
}

// Tag and TaggedPIDs must agree on the family root even when a shell
// between two codex processes is cached with Name "codex" through its
// ancestry rather than by matching the agent definition itself.
func TestFamilyRootAgreesAcrossCachedShell(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex"},
		101: {PID: 101, PPID: 100, Exe: "/bin/zsh"},
		102: {PID: 102, PPID: 101, Exe: "/opt/homebrew/bin/codex"},
	}
	c, _ := config.Load("/nonexistent")

	// Outer, then the shell (which caches as "codex" via ancestry, not its
	// own exe), then the inner codex: familyRootLocked must recognize 101 as
	// same-family through the cache, not just through matchLocked.
	tg := New(c, fake)
	if _, ok := tg.Tag(100); !ok {
		t.Fatal("Tag(100) failed")
	}
	shell, ok := tg.Tag(101)
	if !ok || shell.Name != "codex" {
		t.Fatalf("Tag(101) = %+v, %v; want codex,true", shell, ok)
	}
	inner, ok := tg.Tag(102)
	if !ok || inner.RootPID != 100 {
		t.Fatalf("Tag(102).RootPID = %d, %v; want 100, true", inner.RootPID, ok)
	}
	if got := tg.TaggedPIDs()[102].RootPID; got != 100 {
		t.Fatalf("TaggedPIDs()[102].RootPID = %d, want 100", got)
	}

	// Reverse order: the inner codex is tagged first, so at that moment the
	// shell (101) is neither cached nor a def match. The walk must still
	// pass through it transparently to reach the def-matched outer codex.
	tg2 := New(c, fake)
	inner2, ok := tg2.Tag(102)
	if !ok || inner2.RootPID != 100 {
		t.Fatalf("Tag(102).RootPID (reverse order) = %d, %v; want 100, true", inner2.RootPID, ok)
	}
}

func TestFamilyRootStopsAtDifferentHarness(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex"},
		101: {PID: 101, PPID: 100, Exe: "/bin/zsh"},
		102: {PID: 102, PPID: 101, Exe: "/usr/local/bin/claude"},
		103: {PID: 103, PPID: 102, Exe: "/bin/zsh"},
		104: {PID: 104, PPID: 103, Exe: "/opt/homebrew/bin/codex"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)

	// A claude ancestor (102) sits between the inner codex (104) and the
	// outer codex (100). The walk must stop at 102 (a different agent
	// definition), not pass through it to reach 100.
	inner, ok := tg.Tag(104)
	if !ok || inner.RootPID != 104 {
		t.Fatalf("Tag(104).RootPID = %d, %v; want 104, true", inner.RootPID, ok)
	}

	// Cache the intervening shells so the boundary is also hit through the
	// cached+tagged branch: 101 caches as "codex" (via ancestry to 100), 103
	// caches as "claude" (via ancestry to 102).
	if shell1, ok := tg.Tag(101); !ok || shell1.Name != "codex" {
		t.Fatalf("Tag(101) = %+v, %v; want codex,true", shell1, ok)
	}
	if shell2, ok := tg.Tag(103); !ok || shell2.Name != "claude" {
		t.Fatalf("Tag(103) = %+v, %v; want claude,true", shell2, ok)
	}

	if got := tg.TaggedPIDs()[104].RootPID; got != 104 {
		t.Fatalf("TaggedPIDs()[104].RootPID = %d, want 104", got)
	}
	outer, ok := tg.Tag(100)
	if !ok || outer.RootPID != 100 {
		t.Fatalf("Tag(100).RootPID = %d, %v; want 100, true", outer.RootPID, ok)
	}
}

func TestAlive(t *testing.T) {
	fake := fakeProcs{100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	// 200 is absent from the last process table but known to the source.
	fake[200] = ProcInfo{PID: 200, PPID: 1, Exe: "/usr/local/bin/claude"}
	if !tg.Alive(100) || !tg.Alive(200) {
		t.Fatalf("Alive(100)=%v Alive(200)=%v, want true, true", tg.Alive(100), tg.Alive(200))
	}
	if tg.Alive(300) {
		t.Fatal("Alive(300) = true for a pid unknown to table and source")
	}
	if _, cached := tg.TaggedPIDs()[200]; cached {
		t.Fatal("Alive tagged pid 200")
	}
}

func TestCPUPercent(t *testing.T) {
	previousAt := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	got := cpuPercent(time.Second, previousAt, 2*time.Second, previousAt.Add(2*time.Second))
	if got != 50 {
		t.Fatalf("cpuPercent=%v want 50", got)
	}
	if got := cpuPercent(2*time.Second, previousAt, time.Second, previousAt.Add(time.Second)); got != 0 {
		t.Fatalf("counter regression=%v want 0", got)
	}
	if got := cpuPercent(time.Second, previousAt, 2*time.Second, previousAt); got != 0 {
		t.Fatalf("zero wall delta=%v want 0", got)
	}
}

func TestRefreshUpdatesDynamicResources(t *testing.T) {
	start := time.Date(2026, 9, 15, 11, 0, 0, 0, time.UTC)
	now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	src := &countingProcSource{procs: map[int32]ProcInfo{
		100: {PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: start, RSSBytes: 100, CPUTime: time.Second},
	}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)
	tg.now = func() time.Time { return now }
	tg.Refresh()

	src.procs[100] = ProcInfo{PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: start, RSSBytes: 250, CPUTime: 3 * time.Second}
	now = now.Add(2 * time.Second)
	tg.Refresh()

	info := tg.TaggedPIDs()[100]
	if info.RSSBytes != 250 {
		t.Fatalf("RSSBytes=%d want 250", info.RSSBytes)
	}
	if info.CPUPercent != 100 {
		t.Fatalf("CPUPercent=%v want 100", info.CPUPercent)
	}
	if !info.StartedAt.Equal(start) {
		t.Fatalf("StartedAt=%v want %v", info.StartedAt, start)
	}
}

func TestRefreshDoesNotCarryResourcesAcrossPIDReuse(t *testing.T) {
	firstStart := time.Date(2026, 9, 15, 11, 0, 0, 0, time.UTC)
	now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	src := &countingProcSource{procs: map[int32]ProcInfo{
		100: {PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: firstStart, RSSBytes: 500, CPUTime: 10 * time.Second},
	}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)
	tg.now = func() time.Time { return now }
	tg.Refresh()

	secondStart := firstStart.Add(time.Hour)
	src.procs[100] = ProcInfo{PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: secondStart, RSSBytes: 50, CPUTime: time.Second}
	now = now.Add(time.Second)
	tg.Refresh()

	info := tg.TaggedPIDs()[100]
	if !info.StartedAt.Equal(secondStart) {
		t.Fatalf("StartedAt=%v want replacement start %v", info.StartedAt, secondStart)
	}
	if info.RSSBytes != 50 || info.CPUTime != time.Second || info.CPUPercent != 0 {
		t.Fatalf("replacement inherited resources: %+v", info)
	}
}

// Hermes Agent: the hermes-agent launcher, or anything under the .hermes
// home, is the harness. React Native's hermes engine binaries are not.
func TestTagHermesAsAgent(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Users/x/.hermes/hermes-agent/venv/bin/python3.11"},
		101: {PID: 101, PPID: 1, Exe: "/opt/hermes-agent/bin/hermes-agent"},
		102: {PID: 102, PPID: 1, Exe: "/Users/x/.hermes/bin/hermes"},
		200: {PID: 200, PPID: 1, Exe: "/usr/local/bin/hermesc"},
		201: {PID: 201, PPID: 1, Exe: "/x/node_modules/hermes-engine/bin/hermes"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	for _, pid := range []int32{100, 101, 102} {
		info, ok := tg.Tag(pid)
		if !ok || info.Name != "hermes" || info.Kind != "agent" {
			t.Fatalf("Tag(%d) = %+v, %v; want hermes/agent", pid, info, ok)
		}
	}
	for _, pid := range []int32{200, 201} {
		if info, ok := tg.Tag(pid); ok {
			t.Fatalf("Tag(%d) = %+v; a React Native hermes binary is not the Hermes agent", pid, info)
		}
	}
}

// Buzz runs its native agent from the app bundle under its ACP bridge; the
// agent is its own family root and its tools inherit it. Harnesses without
// collector or hook support are not tagged.
func TestTagBuzzAgentAndDropsUnsupported(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Buzz.app/Contents/MacOS/buzz-desktop"},
		101: {PID: 101, PPID: 100, Exe: "/Applications/Buzz.app/Contents/MacOS/buzz-acp"},
		102: {PID: 102, PPID: 101, Exe: "/Applications/Buzz.app/Contents/MacOS/buzz-agent"},
		103: {PID: 103, PPID: 102, Exe: "/bin/zsh"},
		200: {PID: 200, PPID: 1, Exe: "/Applications/Windsurf.app/Contents/MacOS/Windsurf"},
		201: {PID: 201, PPID: 1, Exe: "/Users/x/.codeium/windsurf/bin/language_server_macos_arm"},
		202: {PID: 202, PPID: 1, Exe: "/opt/homebrew/bin/aider"},
		203: {PID: 203, PPID: 1, Exe: "/Applications/GitHub Copilot.app/Contents/MacOS/GitHub Copilot"},
		204: {PID: 204, PPID: 1, Exe: "/opt/homebrew/bin/qwen"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	tg.Refresh()
	for _, pid := range []int32{100, 101} {
		if info, ok := tg.Tag(pid); ok {
			t.Fatalf("Tag(%d) = %+v; the Buzz app and bridge are not agents", pid, info)
		}
	}
	for _, pid := range []int32{102, 103} {
		if info, ok := tg.Tag(pid); !ok || info.Name != "buzz" || info.Kind != "agent" || info.RootPID != 102 {
			t.Fatalf("Tag(%d) = %+v, %v; want buzz/agent rooted at 102", pid, info, ok)
		}
	}
	for _, pid := range []int32{200, 201, 202, 203, 204} {
		if info, ok := tg.Tag(pid); ok {
			t.Fatalf("Tag(%d) = %+v; want untagged", pid, info)
		}
	}
}

// MatchExe applies the agent match strings to a bare exe path, so a pid the
// tagger has not cached is still named by its binary.
func TestMatchExeNamesAgentBeforeTag(t *testing.T) {
	c, err := config.Load("/nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	tg := New(c, fakeProcs{})
	if name, ok := tg.MatchExe("/Users/x/.local/share/claude/versions/2.1.280"); !ok || name != "claude" {
		t.Fatalf("MatchExe(claude versions) = %q, %v; want claude, true", name, ok)
	}
	if name, ok := tg.MatchExe("/usr/local/bin/hermesc"); ok {
		t.Fatalf("MatchExe(hermesc) = %q, true; want no hit", name)
	}
	if _, ok := tg.MatchExe(""); ok {
		t.Fatal("MatchExe(\"\") hit; want no hit")
	}
}

func TestRefreshReportsNewlyTaggedPIDsOnce(t *testing.T) {
	fake := fakeProcs{
		1:   {PID: 1, PPID: 0, Comm: "launchd"},
		999: {PID: 999, PPID: 1, Exe: "/bin/ls"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	calls := map[int32]int{}
	tg.SetOnTagged(func(pid int32, info AgentInfo) {
		if info.PID != pid || info.Name != "claude" {
			t.Errorf("onTagged(%d, %+v): want claude for the same pid", pid, info)
		}
		calls[pid]++
	})

	tg.Refresh()
	if len(calls) != 0 {
		t.Fatalf("a Refresh that tags nothing reported %v", calls)
	}

	fake[100] = ProcInfo{PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"}
	fake[200] = ProcInfo{PID: 200, PPID: 100, Exe: "/usr/local/bin/node"}
	tg.Refresh()
	tg.Refresh()
	tg.Refresh()
	if len(calls) != 2 || calls[100] != 1 || calls[200] != 1 {
		t.Fatalf("onTagged calls = %v, want pid 100 and 200 once each", calls)
	}
}

func TestOnTaggedRunsOutsideTheLock(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	var got AgentInfo
	tg.SetOnTagged(func(pid int32, _ AgentInfo) {
		got, _ = tg.Tag(pid) // deadlocks if the callback runs under t.mu
	})
	done := make(chan struct{})
	go func() {
		tg.Refresh()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Refresh deadlocked: onTagged ran under the tagger lock")
	}
	if got.Name != "claude" {
		t.Fatalf("Tag from the callback = %+v, want claude", got)
	}
}

// gatedProcs holds Info for one pid until released, after reporting it began.
type gatedProcs struct {
	fakeProcs
	pid     int32
	entered chan struct{}
	release chan struct{}
}

func (g *gatedProcs) Info(pid int32) (ProcInfo, bool) {
	if pid == g.pid && g.entered != nil {
		close(g.entered)
		g.entered = nil
		<-g.release
	}
	return g.fakeProcs.Info(pid)
}

// Refresh reads a tagged process's details without the tagger lock, so
// attribution answers while a slow read is outstanding.
func TestRefreshReadsTaggedDetailsOutsideTheLock(t *testing.T) {
	src := &gatedProcs{fakeProcs: fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"},
	}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)
	tg.Refresh()

	src.pid, src.entered, src.release = 100, make(chan struct{}), make(chan struct{})
	entered := src.entered
	refreshed := make(chan struct{})
	go func() {
		tg.Refresh()
		close(refreshed)
	}()
	<-entered
	tagged := make(chan bool)
	go func() {
		_, cached := tg.Tag(100)
		_, missed := tg.Tag(999)
		tagged <- cached && !missed
	}()
	select {
	case ok := <-tagged:
		if !ok {
			t.Fatal("Tag during Refresh: want 100 tagged and 999 not")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Tag blocked while Refresh read a tagged process's details")
	}
	close(src.release)
	<-refreshed
}

// listedProcs lists processes without executables, as kern.proc.all does,
// and counts the Info reads that name them.
type listedProcs struct {
	procs map[int32]ProcInfo
	reads map[int32]int
}

func (l *listedProcs) List() []ProcInfo {
	res := make([]ProcInfo, 0, len(l.procs))
	for _, p := range l.procs {
		res = append(res, ProcInfo{PID: p.PID, PPID: p.PPID, Comm: p.Comm, StartTime: p.StartTime})
	}
	return res
}

func (l *listedProcs) Info(pid int32) (ProcInfo, bool) {
	l.reads[pid]++
	p, ok := l.procs[pid]
	return p, ok
}

// An agent's new child is tagged without reading the agent's ancestors
// again: what names each listed process is kept while it holds its pid.
func TestRefreshNamesEachAncestorOnce(t *testing.T) {
	start := time.Date(2026, 9, 15, 11, 0, 0, 0, time.UTC)
	proc := func(pid, ppid int32, comm, exe string) ProcInfo {
		return ProcInfo{PID: pid, PPID: ppid, Comm: comm, Exe: exe, StartTime: start}
	}
	src := &listedProcs{reads: map[int32]int{}, procs: map[int32]ProcInfo{
		1:   proc(1, 0, "launchd", "/sbin/launchd"),
		50:  proc(50, 1, "login", "/usr/bin/login"),
		60:  proc(60, 50, "zsh", "/bin/zsh"),
		100: proc(100, 60, "claude", "/usr/local/bin/claude"),
	}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)
	tg.Refresh()
	if src.reads[60] != 1 {
		t.Fatalf("first refresh read the shell %d times, want 1", src.reads[60])
	}

	clear(src.reads)
	src.procs[300] = proc(300, 100, "git", "/usr/bin/git")
	tg.Refresh()
	if info, ok := tg.Tag(300); !ok || info.Name != "claude" || info.RootPID != 100 {
		t.Fatalf("Tag(300) = %+v, %v; want claude rooted at 100", info, ok)
	}
	for _, pid := range []int32{1, 50, 60} {
		if src.reads[pid] != 0 {
			t.Fatalf("tagging a new child read ancestor %d %d times, want 0", pid, src.reads[pid])
		}
	}

	// A new process at the shell's pid is read again.
	clear(src.reads)
	reused := proc(60, 50, "zsh", "/bin/zsh")
	reused.StartTime = start.Add(time.Hour)
	src.procs[60] = reused
	src.procs[400] = proc(400, 100, "git", "/usr/bin/git")
	tg.Refresh()
	if src.reads[60] != 1 {
		t.Fatalf("the process reusing pid 60 was read %d times, want 1", src.reads[60])
	}
}

// A dead pid (never in the table, ps.Info always fails for it) tagged
// repeatedly costs one Info call, not one per Tag call: the miss is cached
// negative until the next Refresh prunes it (the pid is still absent then).
func TestTagCachesNegativeResultForDeadPID(t *testing.T) {
	src := &countingProcSource{procs: map[int32]ProcInfo{
		1: {PID: 1, PPID: 0, Comm: "launchd"},
	}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)
	tg.Refresh()

	for i := 0; i < 100; i++ {
		if _, ok := tg.Tag(9999); ok {
			t.Fatal("Tag(9999) tagged a pid absent from both table and source")
		}
	}
	if src.infoCalls != 1 {
		t.Fatalf("Info called %d times tagging a dead pid 100x, want 1 (cached after the first miss)", src.infoCalls)
	}

	tg.Refresh() // pid still absent from the source: the negative entry is pruned
	if _, ok := tg.Tag(9999); ok {
		t.Fatal("Tag(9999) tagged after refresh pruned the negative cache")
	}
	if src.infoCalls != 2 {
		t.Fatalf("Info called %d times after refresh re-evaluated the still-dead pid, want 2", src.infoCalls)
	}
}

func TestRefreshRetriesPreviouslyUntaggedPID(t *testing.T) {
	fake := fakeProcs{
		200: {PID: 200, PPID: 100, Exe: "/usr/local/bin/node"},
	}
	c, _ := config.Load("/nonexistent")
	tg := New(c, fake)
	calls := map[int32]int{}
	tg.SetOnTagged(func(pid int32, _ AgentInfo) { calls[pid]++ })

	if info, ok := tg.Tag(200); ok {
		t.Fatalf("Tag(200) with its parent absent = %+v, want untagged", info)
	}

	fake[100] = ProcInfo{PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"}
	tg.Refresh()
	tg.Refresh()
	info, ok := tg.Tag(200)
	if !ok || info.Name != "claude" {
		t.Fatalf("Tag(200) after the parent appeared = %+v, %v, want claude", info, ok)
	}
	if calls[200] != 1 {
		t.Fatalf("onTagged calls for 200 = %d, want 1", calls[200])
	}
}

// SetAgents applies a changed definition set at once: a disabled agent's
// processes lose their tag and a re-enabled agent's processes regain it.
func TestSetAgentsRetagsAtOnce(t *testing.T) {
	fake := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"},
		200: {PID: 200, PPID: 100, Exe: "/usr/local/bin/node"},
		300: {PID: 300, PPID: 1, Exe: "/usr/local/bin/codex"},
	}
	all, _ := config.Load("/nonexistent")
	tg := New(all, fake)
	tg.Refresh()
	if info, ok := tg.Tag(200); !ok || info.Name != "claude" {
		t.Fatalf("before: Tag(200) = %+v, %v", info, ok)
	}

	var withoutClaude []config.AgentDef
	for _, d := range all.Agents {
		if d.Name != "claude" {
			withoutClaude = append(withoutClaude, d)
		}
	}
	tg.SetAgents(withoutClaude)
	if info, ok := tg.Tag(200); ok {
		t.Fatalf("claude disabled: Tag(200) = %+v; want untagged", info)
	}
	if _, ok := tg.TaggedPIDs()[100]; ok {
		t.Fatal("claude disabled: pid 100 still listed as tagged")
	}
	if info, ok := tg.Tag(300); !ok || info.Name != "codex" {
		t.Fatalf("claude disabled: Tag(300) = %+v, %v; want codex", info, ok)
	}

	tg.SetAgents(all.Agents)
	if _, ok := tg.TaggedPIDs()[100]; !ok {
		t.Fatal("claude re-enabled: pid 100 not tagged after SetAgents")
	}
}

// Re-enabling an agent reports its processes to the onTagged hook even while
// other goroutines tag them concurrently: no Tag call can slip between the
// definition swap and the re-tag. Run with -race.
func TestSetAgentsReportsReenabledPIDsUnderConcurrentTag(t *testing.T) {
	fake := fakeProcs{100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude"}}
	all, _ := config.Load("/nonexistent")
	var withoutClaude []config.AgentDef
	for _, d := range all.Agents {
		if d.Name != "claude" {
			withoutClaude = append(withoutClaude, d)
		}
	}
	tg := New(all, fake)
	tg.Refresh()
	var reported atomic.Int64
	tg.SetOnTagged(func(pid int32, _ AgentInfo) {
		if pid == 100 {
			reported.Add(1)
		}
	})

	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				tg.Tag(100)
			}
		}()
	}
	const rounds = 1000
	for i := 0; i < rounds; i++ {
		tg.SetAgents(withoutClaude)
		tg.SetAgents(all.Agents)
	}
	stop.Store(true)
	wg.Wait()
	if got := reported.Load(); got != rounds {
		t.Fatalf("onTagged reported pid 100 on %d of %d re-enables", got, rounds)
	}
}

// An unchanged definition set keeps each process's CPU baseline and does not
// report already-tagged processes as new.
func TestSetAgentsKeepsCPUBaselineAndQuietHook(t *testing.T) {
	start := time.Date(2026, 9, 15, 11, 0, 0, 0, time.UTC)
	now := time.Date(2026, 9, 15, 12, 0, 0, 0, time.UTC)
	src := &countingProcSource{procs: map[int32]ProcInfo{
		100: {PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: start, CPUTime: time.Second},
	}}
	c, _ := config.Load("/nonexistent")
	tg := New(c, src)
	tg.now = func() time.Time { return now }
	tg.Refresh()
	src.procs[100] = ProcInfo{PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: start, CPUTime: 3 * time.Second}
	now = now.Add(2 * time.Second)
	tg.Refresh()
	if got := tg.TaggedPIDs()[100].CPUPercent; got != 100 {
		t.Fatalf("before SetAgents: CPUPercent=%v want 100", got)
	}

	hooked := 0
	tg.SetOnTagged(func(int32, AgentInfo) { hooked++ })
	tg.SetAgents(c.Agents)
	if got := tg.TaggedPIDs()[100].CPUPercent; got != 100 {
		t.Fatalf("after SetAgents(same): CPUPercent=%v want 100", got)
	}
	if hooked != 0 {
		t.Fatalf("onTagged ran %d times for unchanged tags", hooked)
	}

	src.procs[100] = ProcInfo{PID: 100, PPID: 1, Comm: "claude", Exe: "/usr/local/bin/claude", StartTime: start, CPUTime: 4 * time.Second}
	now = now.Add(2 * time.Second)
	tg.Refresh()
	if got := tg.TaggedPIDs()[100].CPUPercent; got != 50 {
		t.Fatalf("next refresh: CPUPercent=%v want 50", got)
	}
}
