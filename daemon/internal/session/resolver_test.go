package session

import (
	"bytes"
	"github.com/cavi-ai/secure-agent/daemon/internal/testutil"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/agents"
	"github.com/cavi-ai/secure-agent/daemon/internal/collect"
	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
)

type fakeProcs map[int32]agents.ProcInfo

func (f fakeProcs) List() []agents.ProcInfo {
	out := make([]agents.ProcInfo, 0, len(f))
	for _, p := range f {
		out = append(out, p)
	}
	return out
}

func (f fakeProcs) Info(pid int32) (agents.ProcInfo, bool) {
	p, ok := f[pid]
	return p, ok
}

func testResolver(t *testing.T, procs agents.ProcSource) (*Resolver, *store.Store) {
	t.Helper()
	st, err := store.Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg, _ := config.Load("/nonexistent")
	tg := agents.New(cfg, procs)
	tg.Refresh()
	return NewResolver(st, tg), st
}

func TestResolveProcessTreeTier(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: started},
	})

	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	id := r.Resolve(&e)
	if id == "" || e.SessionID != id {
		t.Fatalf("Resolve did not attribute: %q", id)
	}
	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	s := sessions[0]
	if s.Harness != "claude" || s.Workspace != "/repo" || s.Confidence != model.ConfProcessTree {
		t.Fatalf("session = %+v", s)
	}
	if s.RootPID != 100 || s.RootStartedAt == "" {
		t.Fatalf("root identity missing: %+v", s)
	}
}

func TestPermissionIdentityRequiresLiveResolvedFamily(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	procs := fakeProcs{100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: started}, 200: {PID: 200, PPID: 100, Exe: "/usr/bin/python3", CWD: "/repo", StartTime: started.Add(time.Second)}}
	r, st := testResolver(t, procs)
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	id := r.Resolve(&e)
	if g, ok := r.PermissionIdentity(200, id); !ok || g.ReaderExe != "/usr/local/bin/claude" || g.SessionID != id {
		t.Fatal("live peer was not bound to observed harness", g, ok)
	}
	if _, ok := r.PermissionIdentity(200, "other-existing-id"); ok {
		t.Fatal("supplied session ID overrode resolver")
	}
	p := procs[100]
	p.StartTime = p.StartTime.Add(time.Second)
	procs[100] = p
	if _, ok := r.PermissionIdentity(200, id); ok {
		t.Fatal("PID reuse inherited permission")
	}
	p.StartTime = started
	procs[100] = p
	if err := st.EndSession(id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.PermissionIdentity(200, id); ok {
		t.Fatal("ended session retained permission identity")
	}
}

// An app server (Codex) runs one session per thread under one root whose cwd
// is "/". Each thread's hook peer is bound to the thread it claims, in that
// thread's workspace; a session of another root is never claimed.
func TestPermissionIdentityBindsClaimedThreadOnSharedRoot(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	procs := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/", StartTime: started},
		200: {PID: 200, PPID: 100, Exe: "/usr/bin/python3", CWD: "/work/a", StartTime: started.Add(time.Second)},
		300: {PID: 300, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/", StartTime: started},
	}
	r, st := testResolver(t, procs)
	// The rows a Codex app server leaves: one hook session per thread, all
	// rooted on the app server's pid and start time.
	for _, s := range []struct {
		id, workspace string
		root          int32
	}{{"thread-a", "/work/a", 100}, {"thread-b", "/work/b", 100}, {"other-root", "/work/a", 300}} {
		if err := st.UpsertSession(model.Session{ID: s.id, Harness: "codex", Workspace: s.workspace, RootPID: s.root,
			RootStartedAt: started.UTC().Format(time.RFC3339Nano), StartedAt: started, LastSeenAt: time.Now(),
			Status: model.SessionActive, Confidence: model.ConfHook}); err != nil {
			t.Fatal(err)
		}
	}
	for _, thread := range []struct{ id, workspace string }{{"thread-a", "/work/a"}, {"thread-b", "/work/b"}} {
		g, ok := r.PermissionIdentity(200, thread.id)
		if !ok || g.SessionID != thread.id || g.Workspace != thread.workspace || g.ReaderExe != "/opt/homebrew/bin/codex" || g.Agent != "codex" {
			t.Fatalf("%s: identity %+v %v", thread.id, g, ok)
		}
	}
	if g, ok := r.PermissionIdentity(200, "other-root"); ok {
		t.Fatalf("claimed a session of another root: %+v", g)
	}
	if g, ok := r.PermissionIdentity(200, ""); ok {
		t.Fatalf("unclaimed peer took a thread outside the root's cwd: %+v", g)
	}
	if err := st.EndSession("thread-a", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.PermissionIdentity(200, "thread-a"); ok {
		t.Fatal("ended thread retained permission identity")
	}
}

// The proxy cannot tell an app server's threads apart: every live thread on
// the verified root is a candidate, and no session of another root is.
func TestRootSessionsListsEveryThreadOnTheRoot(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	procs := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/", StartTime: started},
		200: {PID: 200, PPID: 100, Exe: "/usr/bin/curl", CWD: "/work/a", StartTime: started.Add(time.Second)},
		300: {PID: 300, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/", StartTime: started},
	}
	r, st := testResolver(t, procs)
	for _, s := range []struct {
		id, workspace string
		root          int32
	}{{"thread-a", "/work/a", 100}, {"thread-b", "/work/b", 100}, {"other-root", "/work/c", 300}} {
		if err := st.UpsertSession(model.Session{ID: s.id, Harness: "codex", Workspace: s.workspace, RootPID: s.root,
			RootStartedAt: started.UTC().Format(time.RFC3339Nano), StartedAt: started, LastSeenAt: time.Now(),
			Status: model.SessionActive, Confidence: model.ConfHook}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.EndSession("thread-b", time.Now()); err != nil {
		t.Fatal(err)
	}
	got := r.RootSessions(200)
	if len(got) != 1 || got[0].SessionID != "thread-a" || got[0].Workspace != "/work/a" {
		t.Fatalf("root sessions = %+v, want thread-a only", got)
	}
	if got := r.RootSessions(999); got != nil {
		t.Fatalf("unknown pid: %+v", got)
	}
}

// A session that joined its root before the tagger knew the root's start time
// is still on that root; a recorded start of another process is not.
func TestRootSessionsMatchesRootWithoutRecordedStart(t *testing.T) {
	started := time.Now().Add(-time.Minute)
	procs := fakeProcs{100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/work", StartTime: started}}
	r, st := testResolver(t, procs)
	for _, s := range []struct{ id, rootStarted string }{
		{"no-start", ""},
		{"reused-pid", started.Add(-time.Hour).UTC().Format(time.RFC3339Nano)},
	} {
		if err := st.UpsertSession(model.Session{ID: s.id, Harness: "claude", Workspace: "/work", RootPID: 100,
			RootStartedAt: s.rootStarted, StartedAt: started, LastSeenAt: time.Now(),
			Status: model.SessionActive, Confidence: model.ConfHook}); err != nil {
			t.Fatal(err)
		}
	}
	got := r.RootSessions(100)
	if len(got) != 1 || got[0].SessionID != "no-start" {
		t.Fatalf("root sessions = %+v, want no-start only", got)
	}
}

// A tagged child process (a shell the harness spawned, in another cwd) joins
// its harness's session: one row, keyed, rooted and scoped on the harness.
func TestChildProcessJoinsHarnessSession(t *testing.T) {
	rootStart := time.Now().Add(-time.Hour)
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/repo", StartTime: rootStart},
		200: {PID: 200, PPID: 100, Exe: "/bin/zsh", CWD: "/repo/sub", StartTime: rootStart.Add(time.Minute)},
	})
	child := resolvePID(t, r, 200)
	root := resolvePID(t, r, 100)
	want := ProcSessionID(100, rootStart)
	if child != want || root != want {
		t.Fatalf("child=%q root=%q, want both %q", child, root, want)
	}
	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1: %+v", len(sessions), sessions)
	}
	s := sessions[0]
	if s.RootPID != 100 || s.Workspace != "/repo" || s.RootStartedAt != rootStart.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("session = %+v, want root 100 in /repo started %s", s, rootStart)
	}
}

func TestResolveHookStampedEvent(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now()},
	})
	e := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-1", TS: time.Now()}
	if id := r.Resolve(&e); id != "hook-1" {
		t.Fatalf("id = %q, want hook-1", id)
	}
	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 || sessions[0].Confidence != model.ConfHook || sessions[0].Harness != "claude" {
		t.Fatalf("sessions = %+v", sessions)
	}
}

func TestHandshakeRekeysProcessTreeSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now()},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	procID := r.Resolve(&e)

	r.HandleHandshake(Handshake{
		SessionID: "hook-abc", Harness: "claude", Workspace: "/repo",
		Repo: "repo", Branch: "main", PID: 100, TS: time.Now(),
	})

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1 after rekey (%+v)", len(sessions), sessions)
	}
	s := sessions[0]
	if s.ID != "hook-abc" || s.Repo != "repo" || s.Branch != "main" || s.Confidence != model.ConfHook {
		t.Fatalf("session = %+v", s)
	}
	// The old event followed the rekey.
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if ev.SessionID == procID {
			t.Fatalf("event still attributed to rekeyed id %q", procID)
		}
	}
	// New events on the same pid resolve to the hook id.
	e2 := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	if id := r.Resolve(&e2); id != "hook-abc" {
		t.Fatalf("id = %q, want hook-abc", id)
	}
}

func TestSweepEndsSessionsWhoseRootExited(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", StartTime: time.Now().Add(-2 * time.Minute)},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	r.Resolve(&e)

	// Root exits: the tagger's table no longer holds pid 100.
	r.tagger = agents.New(mustConfig(t), fakeProcs{})
	r.tagger.Refresh()
	r.Sweep()

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{Status: model.SessionEnded}))
	if len(sessions) != 1 {
		t.Fatalf("ended = %d, want 1 (%+v)", len(sessions), testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{})))
	}
}

// Conversations that share one root (an app hosting several threads) all end
// in the sweep that finds the root gone.
func TestSweepEndsEverySessionOnAGoneRoot(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	now := time.Now()
	ids := []string{"thread-a", "thread-b", "thread-c", "thread-d"}
	for _, id := range ids {
		st.UpsertSession(model.Session{ID: id, Harness: "codex", RootPID: 300, StartedAt: now, LastSeenAt: now, Status: model.SessionActive, Confidence: model.ConfTranscript})
	}
	r.byRoot[300] = "thread-a"
	r.Sweep()
	for _, id := range ids {
		if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(id)); got.Status != model.SessionEnded {
			t.Errorf("%s: status %q after one sweep, want ended", id, got.Status)
		}
	}
}

// A root pid now held by another process (a different start time) is gone for
// the conversations recorded on it, tracked or not; one recorded on the
// process that holds the pid now stays.
func TestSweepEndsSessionsOnAReusedRoot(t *testing.T) {
	now := time.Now()
	r, st := testResolver(t, fakeProcs{300: {PID: 300, PPID: 1, Exe: "/bin/sleep", StartTime: now}})
	old := now.Add(-2 * time.Hour).UTC().Format(time.RFC3339Nano)
	for id, start := range map[string]string{"tracked": old, "stored": old, "unrecorded-start": "", "current": now.UTC().Format(time.RFC3339Nano)} {
		st.UpsertSession(model.Session{ID: id, Harness: "codex", RootPID: 300, RootStartedAt: start, StartedAt: now.Add(-2 * time.Hour), LastSeenAt: now, Status: model.SessionActive, Confidence: model.ConfTranscript})
	}
	r.byRoot[300] = "tracked"
	r.Sweep()
	for id, want := range map[string]string{"tracked": model.SessionEnded, "stored": model.SessionEnded, "unrecorded-start": model.SessionActive, "current": model.SessionActive} {
		if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(id)); got.Status != want {
			t.Errorf("%s: status %q, want %q", id, got.Status, want)
		}
	}
}

// flakyProcs serves every pid through Info but leaves hidden pids out of
// List: a process-table sample that missed a live process.
type flakyProcs struct {
	procs  fakeProcs
	hidden map[int32]bool
}

func (f *flakyProcs) List() []agents.ProcInfo {
	out := make([]agents.ProcInfo, 0, len(f.procs))
	for pid, p := range f.procs {
		if !f.hidden[pid] {
			out = append(out, p)
		}
	}
	return out
}

func (f *flakyProcs) Info(pid int32) (agents.ProcInfo, bool) {
	return f.procs.Info(pid)
}

func TestSweepEndsSessionOnlyWhenRootConfirmedGone(t *testing.T) {
	src := &flakyProcs{
		procs:  fakeProcs{100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now().Add(-time.Hour)}},
		hidden: map[int32]bool{},
	}
	r, st := testResolver(t, src)
	id := resolvePID(t, r, 100)
	// A restarted daemon knows the session only from the store.
	restarted := NewResolver(st, r.tagger)

	status := func() string {
		got, _ := testutil.Lookup[model.Session](t)(st.GetSession(id))
		return got.Status
	}

	src.hidden[100] = true
	r.tagger.Refresh()
	r.Sweep()
	restarted.Sweep()
	if s := status(); s != model.SessionActive {
		t.Fatalf("status = %q after one missed sample, want active", s)
	}
	if r.byRoot[100] != id {
		t.Fatalf("byRoot[100] = %q, want %q", r.byRoot[100], id)
	}

	delete(src.procs, 100)
	r.tagger.Refresh()
	restarted.Sweep()
	if s := status(); s != model.SessionEnded {
		t.Fatalf("status = %q with root gone (store sweep), want ended", s)
	}
	r.Sweep()
	if _, ok := r.byRoot[100]; ok {
		t.Fatal("byRoot still holds the ended root")
	}
}

// A session stored on a root that now belongs to an infra family (a Claude
// desktop conversation rooted at the app before the app was infra) ends after
// an hour of silence. A recent one, the app's own session, and a session on
// another agent family's root stay open.
func TestSilentSessionOnAnInfraRootEnds(t *testing.T) {
	started := time.Now().Add(-48 * time.Hour)
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Claude.app/Contents/MacOS/Claude", StartTime: started},
		200: {PID: 200, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: started},
	})
	now := time.Now()
	for _, s := range []model.Session{
		{ID: "conv-old", Harness: "claude", RootPID: 100, LastSeenAt: now.Add(-2 * time.Hour)},
		{ID: "conv-recent", Harness: "claude", RootPID: 100, LastSeenAt: now.Add(-30 * time.Minute)},
		{ID: "app", Harness: "claude-desktop", RootPID: 100, LastSeenAt: now.Add(-2 * time.Hour)},
		{ID: "agent-root", Harness: "codex", RootPID: 200, LastSeenAt: now.Add(-2 * time.Hour)},
	} {
		s.StartedAt, s.Status, s.Confidence = started, model.SessionActive, model.ConfHook
		st.UpsertSession(s)
	}
	r.byRoot[100] = "conv-old"

	r.Sweep()
	for id, want := range map[string]string{
		"conv-old": model.SessionEnded, "conv-recent": model.SessionIdle,
		"app": model.SessionIdle, "agent-root": model.SessionIdle,
	} {
		if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(id)); got.Status != want {
			t.Errorf("%s: status %q, want %q", id, got.Status, want)
		}
	}
	if _, held := r.byRoot[100]; held {
		t.Error("byRoot still holds the ended session's root")
	}
}

// Repo and branch are read from the workspace's .git at resolve time — not
// only when a hook handshake carries them (the audit: repo on 1 of 1,667
// sessions).
func TestGitInfoReadFromWorkspace(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".git", "HEAD"), []byte("ref: refs/heads/feat/session-spine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !IsGitWorkspace(ws) || IsGitWorkspace(t.TempDir()) {
		t.Fatal("Git workspace eligibility did not match the filesystem")
	}
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: ws, StartTime: time.Now().Add(-2 * time.Minute)},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	r.Resolve(&e)
	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1", len(sessions))
	}
	s := sessions[0]
	if s.Repo == "" || s.Branch != "feat/session-spine" {
		t.Fatalf("repo/branch = %q/%q, want non-empty repo + branch from .git/HEAD", s.Repo, s.Branch)
	}
}

// A linked worktree (a .git FILE pointing at the real git dir) still
// resolves its branch — codex and agents often run inside worktrees.
func TestGitInfoFollowsWorktreeLink(t *testing.T) {
	ws := t.TempDir()
	gitDir := filepath.Join(ws, "real-git-dir")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "HEAD"), []byte("ref: refs/heads/wt-branch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".git"), []byte("gitdir: "+gitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	repo, branch := GitInfoFor(ws)
	if branch != "wt-branch" {
		t.Fatalf("branch = %q, want wt-branch via gitdir file", branch)
	}
	if repo == "" {
		t.Fatal("repo must fall back to the workspace basename")
	}
}

// A workspace that is not inside any git tree yields no repo and no branch:
// the basename of a non-repo is noise ("/", ".config"), not identity.
func TestGitInfoNonRepo(t *testing.T) {
	repo, branch := GitInfoFor(t.TempDir())
	if repo != "" || branch != "" {
		t.Fatalf("non-repo = %q/%q, want empty/empty", repo, branch)
	}
	if repo, branch := GitInfoFor(""); repo != "" || branch != "" {
		t.Fatalf("empty workspace = %q/%q, want empty", repo, branch)
	}
}

// A workspace nested inside a checkout resolves to the enclosing repo root,
// not its own basename.
func TestGitInfoWalksUpToGitRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(root, "pkg", "sub")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	repo, branch := GitInfoFor(nested)
	if repo != filepath.Base(root) || branch != "main" {
		t.Fatalf("nested workspace = %q/%q, want %q/main", repo, branch, filepath.Base(root))
	}
}

// Cached resolutions expire: a directory that becomes a repo later must not
// be served the stale empty result forever.
func TestGitInfoCacheExpires(t *testing.T) {
	ws := t.TempDir()
	gitCache = map[string]gitInfo{}
	if repo, _ := GitInfoFor(ws); repo != "" {
		t.Fatalf("pre-repo = %q, want empty", repo)
	}
	if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Still cached within the TTL.
	if repo, _ := GitInfoFor(ws); repo != "" {
		t.Fatalf("cached empty = %q, want empty within TTL", repo)
	}
	// Age the entry past the TTL; the new .git must resolve.
	gitCache[ws] = gitInfo{at: time.Now().Add(-2 * gitCacheTTL)}
	if repo, _ := GitInfoFor(ws); repo != filepath.Base(ws) {
		t.Fatalf("post-TTL = %q, want %q", repo, filepath.Base(ws))
	}
}

// Sweep drops expired git lookups: the cache holds recent workspaces, not
// every path the daemon has seen.
func TestSweepDropsExpiredGitLookups(t *testing.T) {
	r, _ := testResolver(t, fakeProcs{})
	gitCache = map[string]gitInfo{
		"/old":    {repo: "old", at: time.Now().Add(-gitCacheTTL - time.Minute)},
		"/recent": {repo: "recent", at: time.Now()},
	}
	t.Cleanup(func() { gitCache = map[string]gitInfo{} })
	r.Sweep()
	if _, ok := gitCache["/old"]; ok {
		t.Fatal("expired git lookup kept")
	}
	if _, ok := gitCache["/recent"]; !ok {
		t.Fatal("recent git lookup dropped")
	}
}

func TestGitInfoForConcurrentAndHardenedEntries(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			repo, branch := GitInfoFor(root)
			if repo != filepath.Base(root) || branch != "main" {
				t.Errorf("GitInfoFor = %q/%q, want %q/main", repo, branch, filepath.Base(root))
			}
		}()
	}
	wg.Wait()

	// Symlinked .git must be refused.
	symRoot := t.TempDir()
	if err := os.Symlink(filepath.Join(root, ".git"), filepath.Join(symRoot, ".git")); err != nil {
		t.Fatal(err)
	}
	if repo, branch := GitInfoFor(symRoot); repo != "" || branch != "" {
		t.Fatalf("symlinked .git resolved to %q/%q, want empty", repo, branch)
	}

	// Oversized .git pointer file must be refused.
	bigRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(bigRoot, ".git"), []byte("gitdir: "+strings.Repeat("a", maxGitMetaBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if repo, branch := GitInfoFor(bigRoot); repo != "" || branch != "" {
		t.Fatalf("oversized .git resolved to %q/%q, want empty", repo, branch)
	}
}

// A session created before the resolver started (root started long ago) is
// persisted immediately; a root that is still young is deferred — attributed
// in memory but not persisted until it outlives the floor.
func TestSessionFloorDefersYoungRoots(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/codex", CWD: "/repo", StartTime: time.Now()},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	id := r.Resolve(&e)
	if id == "" {
		t.Fatal("young root must still be attributed in memory")
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 0 {
		t.Fatalf("young root persisted %d sessions, want 0 (deferred)", n)
	}
	// The root ages past the floor: the next touch persists it.
	r.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	e2 := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now().Add(2 * time.Minute)}
	if id2 := r.Resolve(&e2); id2 != id {
		t.Fatalf("id changed across touch: %q vs %q", id2, id)
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 1 {
		t.Fatalf("sessions = %d, want 1 after floor", n)
	}
}

// A young root that dies before the floor never becomes a row. Regression:
// the promote path treated an untaggable root (dead, pruned by refresh) as
// aged past the floor — the touch throttle guarantees Tag fails first, so
// every young death leaked into the store.
func TestSessionFloorDropsYoungDeaths(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/codex", CWD: "/repo", StartTime: time.Now()},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	if id := r.Resolve(&e); id == "" {
		t.Fatal("must attribute in memory")
	}
	// Root exits young; the tagger prunes it on refresh.
	r.tagger = agents.New(mustConfig(t), fakeProcs{})
	r.tagger.Refresh()
	// A late touch must not promote the dead stub.
	r.mu.Lock()
	r.touchLocked("proc-100-0", time.Now().Add(2*time.Minute).Add(31*time.Second))
	rows := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{})))
	r.mu.Unlock()
	if rows != 0 {
		t.Fatalf("sessions = %d, want 0 (young death promoted via Tag-failure)", rows)
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{Status: model.SessionEnded}))); n != 0 {
		t.Fatalf("ended rows = %d, want 0", n)
	}
}

// A long-lived process-tree session persists once past the floor wherever its
// workspace lives. Regression guard for the removed /openclaw/ path marker:
// it stopped persistence for established conversations under that path.
func TestAgedWorkspacePersistsRegardlessOfPath(t *testing.T) {
	ws := "/Users/dev/code/openclaw/probe-42/workspace"
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/codex", CWD: ws, StartTime: time.Now().Add(-time.Hour)},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	if id := r.Resolve(&e); id == "" {
		t.Fatal("must attribute in memory")
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 1 {
		t.Fatalf("aged session persisted %d rows, want 1", n)
	}
}

// orchestratorTree is an openclaw family root (100) whose node child (101)
// spawns a codex run (102): the codex tag chain stops at codex itself.
func orchestratorTree() fakeProcs {
	started := time.Now().Add(-time.Hour)
	return fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Users/u/.openclaw/node/bin/node", RuntimeProgram: "/opt/openclaw/dist/index.js", CWD: "/ws", StartTime: started},
		101: {PID: 101, PPID: 100, Exe: "/Users/u/.openclaw/node/bin/node", RuntimeProgram: "/plugins/helper/server.mjs", CWD: "/ws", StartTime: started},
		102: {PID: 102, PPID: 101, Exe: "/opt/homebrew/bin/codex", CWD: "/ws/run", StartTime: started},
	}
}

func resolvePID(t *testing.T, r *Resolver, pid int32) string {
	t.Helper()
	e := event.Event{Kind: event.KindFileOpen, PID: pid, TS: time.Now()}
	id := r.Resolve(&e)
	if id == "" {
		t.Fatalf("pid %d not attributed", pid)
	}
	return id
}

func TestOrchestratedRunNestsUnderOrchestrator(t *testing.T) {
	r, st := testResolver(t, orchestratorTree())
	parent := resolvePID(t, r, 100)
	child := resolvePID(t, r, 102)
	got, ok := testutil.Lookup[model.Session](t)(st.GetSession(child))
	if !ok || got.Harness != "codex" || got.ParentID != parent {
		t.Fatalf("codex session = %+v, %v; want parent %q", got, ok, parent)
	}
}

// The orchestrator family's session is the one held by its highest ancestor,
// even when a nearer family member resolved a session of its own.
func TestOrchestratorParentIsFamilyRootSession(t *testing.T) {
	r, st := testResolver(t, orchestratorTree())
	parent := resolvePID(t, r, 100)
	resolvePID(t, r, 101)
	child := resolvePID(t, r, 102)
	if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(child)); got.ParentID != parent {
		t.Fatalf("codex parent = %q, want %q", got.ParentID, parent)
	}
}

// No session is invented for an orchestrator family that has none yet.
func TestOrchestratorWithoutSessionLeavesParentEmpty(t *testing.T) {
	r, st := testResolver(t, orchestratorTree())
	child := resolvePID(t, r, 102)
	if got, ok := testutil.Lookup[model.Session](t)(st.GetSession(child)); !ok || got.ParentID != "" {
		t.Fatalf("codex session = %+v, %v; want no parent", got, ok)
	}
}

func TestRootWithoutOtherHarnessHasNoParent(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	r, st := testResolver(t, fakeProcs{
		300: {PID: 300, PPID: 1, Exe: "/bin/zsh", StartTime: started},
		301: {PID: 301, PPID: 300, Exe: "/opt/homebrew/bin/codex", CWD: "/a", StartTime: started},
		302: {PID: 302, PPID: 301, Exe: "/opt/homebrew/bin/codex", CWD: "/b", StartTime: started},
	})
	for _, pid := range []int32{301, 302} {
		id := resolvePID(t, r, pid)
		if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(id)); got.ParentID != "" {
			t.Fatalf("pid %d parent = %q, want none", pid, got.ParentID)
		}
	}
}

// An IDE is infrastructure, not an orchestrator: an agent started from its
// terminal stays top-level even when the IDE has a session.
func TestInfraAncestorIsNotOrchestrator(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	r, st := testResolver(t, fakeProcs{
		400: {PID: 400, PPID: 1, Exe: "/Applications/Cursor.app/Contents/MacOS/Cursor", StartTime: started},
		401: {PID: 401, PPID: 400, Exe: "/bin/zsh", StartTime: started},
		402: {PID: 402, PPID: 401, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: started},
	})
	resolvePID(t, r, 400)
	child := resolvePID(t, r, 402)
	if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(child)); got.ParentID != "" {
		t.Fatalf("claude parent = %q, want none", got.ParentID)
	}
}

func mustConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, _ := config.Load("/nonexistent")
	return cfg
}

// The join: a transcript sighting merges into the process-tree session for the
// same harness+workspace, rekeying its events onto the conversation id and
// filling harness/workspace so the session is never nameless. This is what
// makes "claude · repo@branch · timeline" possible.
func TestTranscriptSessionJoinsProcessTreeSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now()},
	})
	// A process-tree session is created first (an OS event arrives).
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	procID := r.Resolve(&e)
	if procID == "" {
		t.Fatal("process-tree session not created")
	}

	// Then the transcript names the conversation for the same workspace.
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-abc", Harness: "claude", Workspace: "/repo", TS: time.Now()})

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 {
		t.Fatalf("sessions = %d, want 1 (joined, not duplicated): %+v", len(sessions), sessions)
	}
	s := sessions[0]
	if s.ID != "conv-abc" || s.Harness != "claude" || s.Workspace != "/repo" {
		t.Fatalf("joined session = %+v", s)
	}
	// The earlier OS event followed the rekey.
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if ev.SessionID == procID {
			t.Fatalf("event still on provisional id %q", procID)
		}
	}
}

// A transcript seen BEFORE the process tree is adopted: the process-tree
// resolve must reuse the conversation id, not mint a second session.
func TestProcessTreeAdoptsPriorTranscriptSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now()},
	})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-xyz", Harness: "claude", Workspace: "/repo", TS: time.Now()})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	id := r.Resolve(&e)
	if id != "conv-xyz" {
		t.Fatalf("resolved id = %q, want conv-xyz (adopted)", id)
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
}

// A second transcript id in the same workspace is a sibling conversation:
// the first transcript session must NOT be rekeyed onto it. Only
// process-tree (provisional) sessions are eligible for the rekey join.
func TestSecondTranscriptIdIsSiblingNotRekey(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now()},
	})
	now := time.Now()
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-1", Harness: "claude", Workspace: "/repo", TS: now})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-2", Harness: "claude", Workspace: "/repo", TS: now.Add(time.Minute)})

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 2 {
		t.Fatalf("sessions = %d, want 2 sibling rows: %+v", len(sessions), sessions)
	}
	for _, s := range sessions {
		if s.ID != "conv-1" && s.ID != "conv-2" {
			t.Fatalf("unexpected session id %q — a transcript session was rekeyed", s.ID)
		}
	}
}

// A process-tree session still rekeys onto a transcript sighting (the join),
// and a LATER transcript id leaves the joined row alone.
func TestTranscriptJoinThenSiblingStaysPut(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: time.Now()},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now()}
	procID := r.Resolve(&e)
	if procID == "" {
		t.Fatal("process-tree session not created")
	}
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-1", Harness: "claude", Workspace: "/repo", TS: time.Now()})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-2", Harness: "claude", Workspace: "/repo", TS: time.Now().Add(time.Minute)})

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 2 {
		t.Fatalf("sessions = %d, want 2 (joined conv-1 + sibling conv-2): %+v", len(sessions), sessions)
	}
	ids := map[string]bool{}
	for _, s := range sessions {
		ids[s.ID] = true
	}
	if !ids["conv-1"] || !ids["conv-2"] {
		t.Fatalf("session ids = %v, want conv-1 and conv-2", ids)
	}
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if ev.SessionID == procID {
			t.Fatalf("event still on provisional id %q", procID)
		}
	}
}

// A hook-stamped event from a tagged pid joins its process tree: the hook
// session carries the family root, and untagged-by-session events of that
// tree resolve to it instead of minting a process-tree row.
func TestHookEventJoinsProcessTree(t *testing.T) {
	rootStart := time.Now().Add(-time.Hour)
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/repo", StartTime: rootStart},
		200: {PID: 200, PPID: 100, Exe: "/bin/zsh", CWD: "/repo", StartTime: rootStart.Add(time.Minute)},
	})
	e := event.Event{Kind: event.KindPluginAction, PID: 200, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&e)
	s, ok := testutil.Lookup[model.Session](t)(st.GetSession("hook-x"))
	if !ok || s.RootPID != 100 || s.Confidence != model.ConfHook || s.Harness != "codex" {
		t.Fatalf("hook session = %+v (ok=%v), want root 100 codex hook", s, ok)
	}
	if s.RootStartedAt != rootStart.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("root_started_at = %q, want the root's start %s", s.RootStartedAt, rootStart)
	}
	if id := resolvePID(t, r, 100); id != "hook-x" {
		t.Fatalf("root pid resolves to %q, want hook-x", id)
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 1 {
		t.Fatalf("sessions = %d, want 1 (no process-tree row beside the hook row)", n)
	}
}

// A process-tree session already covering the root is rekeyed into the hook
// session: its row, events and pid cache move to the hook id.
func TestHookEventRekeysProcessTreeSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/repo", StartTime: time.Now().Add(-time.Hour)},
	})
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now(), Path: "/repo/a"}
	procID := r.Resolve(&e)
	st.PutEvent(e)
	if s, ok := testutil.Lookup[model.Session](t)(st.GetSession(procID)); !ok || s.Confidence != model.ConfProcessTree {
		t.Fatalf("process-tree session %q not persisted: %+v", procID, s)
	}

	h := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&h)

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 || sessions[0].ID != "hook-x" || sessions[0].RootPID != 100 || sessions[0].Confidence != model.ConfHook {
		t.Fatalf("sessions = %+v, want one hook-x rooted at 100", sessions)
	}
	moved := false
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if ev.SessionID == procID {
			t.Fatalf("event still attributed to rekeyed id %q", procID)
		}
		if ev.Path == "/repo/a" && ev.SessionID == "hook-x" {
			moved = true
		}
	}
	if !moved {
		t.Fatal("process-tree event did not follow the rekey to hook-x")
	}
	if id := resolvePID(t, r, 100); id != "hook-x" {
		t.Fatalf("pid cache resolves to %q, want hook-x", id)
	}
}

// A deferred (below-the-floor) process-tree session is promoted under the hook
// id: the hook named the conversation.
func TestHookEventPromotesDeferredSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/repo", StartTime: time.Now()},
	})
	procID := resolvePID(t, r, 100)
	if _, deferred := r.deferred[procID]; !deferred {
		t.Fatalf("young root %q not deferred", procID)
	}
	h := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&h)
	if len(r.deferred) != 0 {
		t.Fatalf("deferred = %+v, want empty after the hook join", r.deferred)
	}
	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 || sessions[0].ID != "hook-x" || sessions[0].RootPID != 100 {
		t.Fatalf("sessions = %+v, want one hook-x rooted at 100", sessions)
	}
}

// A second hook session on the same root is a sibling conversation, never a
// rename: the first keeps its row.
func TestHookEventDoesNotMergeSiblingHookSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/repo", StartTime: time.Now().Add(-time.Hour)},
	})
	a := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-a", TS: time.Now()}
	r.Resolve(&a)
	b := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-b", TS: time.Now()}
	r.Resolve(&b)
	if _, ok := testutil.Lookup[model.Session](t)(st.GetSession("hook-a")); !ok {
		t.Fatal("hook-a was merged into hook-b")
	}
	if s, ok := testutil.Lookup[model.Session](t)(st.GetSession("hook-b")); !ok || s.RootPID != 100 {
		t.Fatalf("hook-b = %+v, want rooted at 100", s)
	}
	if id := resolvePID(t, r, 100); id != "hook-b" {
		t.Fatalf("root resolves to %q, want the newest conversation hook-b", id)
	}
}

// Race at process start: the hook event lands before the tagger knows the
// pid. A later hook event for the same session fills the root.
func TestHookEventLateTagFillsRoot(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	e := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&e)
	if s, _ := testutil.Lookup[model.Session](t)(st.GetSession("hook-x")); s.RootPID != 0 {
		t.Fatalf("untagged pid set root %d", s.RootPID)
	}
	r.tagger = agents.New(mustConfig(t), fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/repo", StartTime: time.Now().Add(-time.Hour)},
	})
	r.tagger.Refresh()
	e2 := event.Event{Kind: event.KindPluginAction, PID: 100, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&e2)
	s, _ := testutil.Lookup[model.Session](t)(st.GetSession("hook-x"))
	if s.RootPID != 100 || s.Harness != "codex" {
		t.Fatalf("session = %+v, want root 100 codex after the late tag", s)
	}
}

// An untagged pid leaves the hook session rootless (unchanged behaviour).
func TestHookEventUntaggedPIDKeepsNoRoot(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	e := event.Event{Kind: event.KindPluginAction, PID: 999, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&e)
	s, ok := testutil.Lookup[model.Session](t)(st.GetSession("hook-x"))
	if !ok || s.RootPID != 0 || s.Confidence != model.ConfHook {
		t.Fatalf("session = %+v, want a rootless hook session", s)
	}
}

// A trace event (tool/turn/model call) stamped from a harness's own
// transcript names a transcript session, not a hook one.
func TestTraceEventCreatesTranscriptSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	e := event.Event{Kind: event.KindToolCall, SessionID: "conv-1", CallID: "c1", ToolName: "exec", TS: time.Now()}
	r.Resolve(&e)
	if s, ok := testutil.Lookup[model.Session](t)(st.GetSession("conv-1")); !ok || s.Confidence != model.ConfTranscript {
		t.Fatalf("session = %+v, want confidence transcript", s)
	}
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-2", Harness: "openclaw", Workspace: "openclaw:ember", TS: time.Now()})
	e2 := event.Event{Kind: event.KindTurn, SessionID: "conv-2", TS: time.Now()}
	r.Resolve(&e2)
	if s, _ := testutil.Lookup[model.Session](t)(st.GetSession("conv-2")); s.Confidence != model.ConfTranscript || s.Harness != "openclaw" {
		t.Fatalf("session = %+v, want openclaw transcript kept", s)
	}
	// A hook run read from the transcript is transcript activity too: it must
	// not claim a plugin hook identified the session.
	e3 := event.Event{Kind: event.KindHookRun, SessionID: "conv-3", CallID: "u1", ToolName: "SessionStart:startup", TS: time.Now()}
	r.Resolve(&e3)
	if s, ok := testutil.Lookup[model.Session](t)(st.GetSession("conv-3")); !ok || s.Confidence != model.ConfTranscript {
		t.Fatalf("session = %+v, want confidence transcript from a hook run", s)
	}
}

// The harness's own state ending a conversation ends its session.
func TestEndTranscriptSession(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "conv-1", Harness: "openclaw", Workspace: "openclaw:ember", TS: time.Now().Add(-time.Minute)})
	r.EndTranscriptSession("conv-1", time.Now())
	if s, _ := testutil.Lookup[model.Session](t)(st.GetSession("conv-1")); s.Status != model.SessionEnded {
		t.Fatalf("status = %q, want ended", s.Status)
	}
}

// A conversation that continues after it ended reopens on the harness's own
// record of work dated after the end while its root lives. Late records,
// records with no time of their own, transcript hits, wall-clock sightings, an
// open rollout and a dead root leave it ended.
func TestWorkAfterTheEndResumesSession(t *testing.T) {
	started := time.Now().Add(-48 * time.Hour)
	r, st := testResolver(t, fakeProcs{
		200: {PID: 200, PPID: 1, Exe: "/usr/local/bin/codex", CWD: "/repo", StartTime: started},
	})
	end := time.Now().Add(-time.Hour)
	for id, root := range map[string]int32{"live-root": 200, "dead-root": 300, "no-root": 0} {
		st.UpsertSession(model.Session{ID: id, Harness: "codex", RootPID: root, StartedAt: started, LastSeenAt: end.Add(-time.Minute), Status: model.SessionActive, Confidence: model.ConfTranscript})
		r.EndTranscriptSession(id, end)
	}
	status := func(id string) string {
		s, _ := testutil.Lookup[model.Session](t)(st.GetSession(id))
		return s.Status
	}
	for _, e := range []event.Event{
		{Kind: event.KindToolCall, SessionID: "live-root", TS: end.Add(-time.Second)},
		{Kind: event.KindToolCall, SessionID: "live-root"},
		{Kind: event.KindTranscriptHit, SessionID: "live-root", TS: end.Add(time.Minute)},
		{Kind: event.KindModelCall, SessionID: "dead-root", TS: end.Add(time.Minute)},
	} {
		r.Resolve(&e)
	}
	r.NoteTranscriptSighting(TranscriptSighting{ID: "live-root", Harness: "codex", TS: time.Now()})
	r.JoinTranscriptPID("live-root", 200)
	for _, id := range []string{"live-root", "dead-root", "no-root"} {
		if got := status(id); got != model.SessionEnded {
			t.Fatalf("%s: status %q before new work, want ended", id, got)
		}
	}
	for _, e := range []event.Event{
		{Kind: event.KindModelCall, SessionID: "live-root", TS: end.Add(time.Minute)},
		{Kind: event.KindPluginAction, SessionID: "no-root", TS: end.Add(time.Minute)},
	} {
		var emitted string
		r.OnSessionChange = func(s model.Session) {
			if s.ID == e.SessionID {
				emitted = s.Status
			}
		}
		r.Resolve(&e)
		if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(e.SessionID)); got.Status != model.SessionActive || got.EndedAt != nil || emitted != model.SessionActive {
			t.Fatalf("%s: status %q, ended_at %v, emitted %q after new work; want active, nil, active", e.SessionID, got.Status, got.EndedAt, emitted)
		}
	}
}

// A Cursor transcript line carries no time; re-read after its conversation
// ended, it is stamped with the read time and must not reopen the session.
func TestReplayedCursorLineKeepsSessionEnded(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	id := "0b8f6a2e-1111-2222-3333-444455556666"
	week := time.Now().Add(-7 * 24 * time.Hour)
	st.UpsertSession(model.Session{ID: id, Harness: "cursor", StartedAt: week, LastSeenAt: week, Status: model.SessionActive, Confidence: model.ConfTranscript})
	r.EndTranscriptSession(id, week.Add(25*time.Hour))
	tr := collect.NewCursorTracer(filepath.Join(t.TempDir(), ".cursor", "projects", "Users-x-repo", "agent-transcripts", id, id+".jsonl"), nil)
	evs, ok := tr.ParseLine(`{"role":"assistant","message":{"content":[{"type":"tool_use","name":"Read"}]}}`)
	if !ok || len(evs) == 0 {
		t.Fatalf("ParseLine = %v, %v; want events", evs, ok)
	}
	for i := range evs {
		r.Resolve(&evs[i])
	}
	if got, _ := testutil.Lookup[model.Session](t)(st.GetSession(id)); got.Status != model.SessionEnded {
		t.Fatalf("status %q after a re-read line, want ended", got.Status)
	}
}

// A resumed session takes its root back, free or held by a process-tree
// session minted on it while the session was ended (that one merges in):
// later tree events resolve to it, and Sweep ends it again when the root
// exits.
func TestResumedSessionHoldsItsRootAgain(t *testing.T) {
	for _, minted := range []bool{false, true} {
		started := time.Now().Add(-48 * time.Hour)
		procs := fakeProcs{200: {PID: 200, PPID: 1, Exe: "/usr/local/bin/codex", CWD: "/repo", StartTime: started}}
		r, st := testResolver(t, procs)
		end := time.Now().Add(-time.Hour)
		st.UpsertSession(model.Session{ID: "c", Harness: "codex", Workspace: "/repo", RootPID: 200, RootStartedAt: started.UTC().Format(time.RFC3339Nano), StartedAt: started, LastSeenAt: end.Add(-time.Minute), Status: model.SessionActive, Confidence: model.ConfTranscript})
		r.EndTranscriptSession("c", end)
		if minted {
			if got := r.Resolve(&event.Event{Kind: event.KindFileOpen, PID: 200, TS: end.Add(time.Minute)}); got == "c" || got == "" {
				t.Fatalf("tree event while ended resolved to %q, want a process-tree session", got)
			}
		}

		r.Resolve(&event.Event{Kind: event.KindModelCall, SessionID: "c", TS: end.Add(2 * time.Minute)})
		if got := r.Resolve(&event.Event{Kind: event.KindFileOpen, PID: 200, TS: end.Add(3 * time.Minute)}); got != "c" {
			t.Fatalf("minted=%v: tree event after the resume resolved to %q, want c", minted, got)
		}
		var live []string
		for _, s := range testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{})) {
			if s.Status != model.SessionEnded {
				live = append(live, s.ID)
			}
		}
		if !slices.Equal(live, []string{"c"}) {
			t.Fatalf("minted=%v: live sessions %v, want [c]", minted, live)
		}

		delete(procs, 200)
		r.tagger.Refresh()
		r.Sweep()
		if got, _ := testutil.Lookup[model.Session](t)(st.GetSession("c")); got.Status != model.SessionEnded {
			t.Fatalf("minted=%v: status %q after the root exited, want ended", minted, got.Status)
		}
	}
}

// A root pid now held by another process (a different start time) does not
// reopen the conversation it once ran.
func TestResumeNeedsTheRecordedRootProcess(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		200: {PID: 200, PPID: 1, Exe: "/usr/local/bin/codex", CWD: "/repo", StartTime: time.Now().Add(-time.Minute)},
	})
	started := time.Now().Add(-48 * time.Hour)
	end := time.Now().Add(-time.Hour)
	st.UpsertSession(model.Session{ID: "c", Harness: "codex", RootPID: 200, RootStartedAt: started.UTC().Format(time.RFC3339Nano), StartedAt: started, LastSeenAt: end.Add(-time.Minute), Status: model.SessionActive, Confidence: model.ConfTranscript})
	r.EndTranscriptSession("c", end)
	r.Resolve(&event.Event{Kind: event.KindModelCall, SessionID: "c", TS: end.Add(time.Minute)})
	if got, _ := testutil.Lookup[model.Session](t)(st.GetSession("c")); got.Status != model.SessionEnded {
		t.Fatalf("status %q with the root pid reused, want ended", got.Status)
	}
}

// A workspace label that is not an absolute path resolves no repo, even when
// the daemon's cwd sits inside a checkout.
func TestGitInfoForIgnoresNonPathWorkspace(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	gitCache = nil
	if repo, branch := GitInfoFor("openclaw:ember"); repo != "" || branch != "" {
		t.Fatalf("GitInfoFor(label) = %q@%q, want empty", repo, branch)
	}
}

// A hook session that joins an orchestrated codex root nests under the
// orchestrator's session, as the process-tree session it replaces would.
func TestHookEventNestsUnderOrchestrator(t *testing.T) {
	r, st := testResolver(t, orchestratorTree())
	parent := resolvePID(t, r, 100)
	h := event.Event{Kind: event.KindPluginAction, PID: 102, SessionID: "hook-x", TS: time.Now()}
	r.Resolve(&h)
	if got, ok := testutil.Lookup[model.Session](t)(st.GetSession("hook-x")); !ok || got.ParentID != parent || got.RootPID == 0 {
		t.Fatalf("hook session = %+v, %v; want parent %q and a root", got, ok, parent)
	}
}

// A harness that records its own repo, branch and parent session sets them
// on the session instead of the workspace probe.
func TestNoteTranscriptSightingCarriesRepoBranchParent(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	r.NoteTranscriptSighting(TranscriptSighting{
		ID: "h-child", Harness: "hermes", Workspace: "/nonexistent/proj/sub",
		Repo: "proj", Branch: "feat/x", ParentID: "h-root", TS: time.Now(),
	})
	s, ok := testutil.Lookup[model.Session](t)(st.GetSession("h-child"))
	if !ok || s.Harness != "hermes" || s.Repo != "proj" || s.Branch != "feat/x" || s.ParentID != "h-root" ||
		s.Workspace != "/nonexistent/proj/sub" || s.Confidence != model.ConfTranscript {
		t.Fatalf("session = %+v (ok=%v)", s, ok)
	}
}

// codexRolloutTree is an orchestrated codex process: its cwd is the
// orchestrator's home while its rollout names another workspace, so the
// harness+workspace join never matches.
func codexRolloutTree() fakeProcs {
	started := time.Now().Add(-time.Hour)
	return fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/opt/homebrew/bin/codex", CWD: "/Users/u/.openclaw", StartTime: started},
		200: {PID: 200, PPID: 100, Exe: "/bin/zsh", CWD: "/teams/x", StartTime: started.Add(time.Minute)},
	}
}

// The process holding a rollout open joins that rollout's session: the
// process-tree row for its root is rekeyed into it and the tree resolves to it.
func TestJoinTranscriptPIDRekeysProcessTreeSession(t *testing.T) {
	r, st := testResolver(t, codexRolloutTree())
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now(), Path: "/teams/x/a"}
	procID := r.Resolve(&e)
	st.PutEvent(e)
	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-a", Harness: "codex", Workspace: "/teams/x", TS: time.Now()})
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 2 {
		t.Fatalf("sessions before join = %d, want 2 (workspaces differ)", n)
	}

	r.JoinTranscriptPID("rollout-a", 100)

	sessions := testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))
	if len(sessions) != 1 {
		t.Fatalf("sessions = %+v, want one", sessions)
	}
	s := sessions[0]
	if s.ID != "rollout-a" || s.RootPID != 100 || s.RootStartedAt == "" || s.Confidence != model.ConfTranscript || s.Workspace != "/teams/x" {
		t.Fatalf("session = %+v, want rollout-a rooted at 100, transcript, /teams/x", s)
	}
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if ev.Path == "/teams/x/a" && ev.SessionID != "rollout-a" {
			t.Fatalf("process-tree event on %q, want rollout-a (was %q)", ev.SessionID, procID)
		}
	}
	if id := resolvePID(t, r, 200); id != "rollout-a" {
		t.Fatalf("child pid resolves to %q, want rollout-a", id)
	}
}

// A repeat join for the same session and pid changes nothing and emits nothing.
func TestJoinTranscriptPIDRepeatIsNoop(t *testing.T) {
	r, st := testResolver(t, codexRolloutTree())
	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-a", Harness: "codex", Workspace: "/teams/x", TS: time.Now()})
	r.JoinTranscriptPID("rollout-a", 100)
	before, _ := testutil.Lookup[model.Session](t)(st.GetSession("rollout-a"))
	emitted := 0
	r.OnSessionChange = func(model.Session) { emitted++ }

	r.JoinTranscriptPID("rollout-a", 100)

	after, _ := testutil.Lookup[model.Session](t)(st.GetSession("rollout-a"))
	if emitted != 0 || after != before {
		t.Fatalf("repeat join emitted %d, row %+v → %+v; want a no-op", emitted, before, after)
	}
	if n := len(testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{}))); n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
}

// A codex process that moves to a newer rollout (codex resume): the newer
// session takes the root, the earlier keeps its row and events, and joining
// the earlier again does not take the root back.
func TestJoinTranscriptPIDNewerRolloutTakesRoot(t *testing.T) {
	r, st := testResolver(t, codexRolloutTree())
	e := event.Event{Kind: event.KindFileOpen, PID: 100, TS: time.Now(), Path: "/teams/x/a"}
	r.Resolve(&e)
	st.PutEvent(e)
	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-a", Harness: "codex", Workspace: "/teams/x", TS: time.Now().Add(-10 * time.Minute)})
	r.JoinTranscriptPID("rollout-a", 100)

	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-b", Harness: "codex", Workspace: "/teams/x", TS: time.Now()})
	r.JoinTranscriptPID("rollout-b", 100)
	r.JoinTranscriptPID("rollout-a", 100)

	a, okA := testutil.Lookup[model.Session](t)(st.GetSession("rollout-a"))
	b, okB := testutil.Lookup[model.Session](t)(st.GetSession("rollout-b"))
	if !okA || !okB || a.RootPID != 100 || b.RootPID != 100 {
		t.Fatalf("a = %+v %v, b = %+v %v; want both rows rooted at 100", a, okA, b, okB)
	}
	kept := false
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if ev.Path == "/teams/x/a" && ev.SessionID == "rollout-a" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("the earlier session lost its events")
	}
	if id := resolvePID(t, r, 100); id != "rollout-b" {
		t.Fatalf("root pid resolves to %q, want the newer rollout-b", id)
	}
	if id := resolvePID(t, r, 200); id != "rollout-b" {
		t.Fatalf("child pid resolves to %q, want the newer rollout-b", id)
	}
}

// A pid the tagger does not name is ignored.
func TestJoinTranscriptPIDIgnoresUntaggedPID(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		300: {PID: 300, PPID: 1, Exe: "/usr/bin/vim", CWD: "/teams/x", StartTime: time.Now().Add(-time.Hour)},
	})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-a", Harness: "codex", Workspace: "/teams/x", TS: time.Now()})
	r.JoinTranscriptPID("rollout-a", 300)
	r.JoinTranscriptPID("rollout-a", 999)
	if s, _ := testutil.Lookup[model.Session](t)(st.GetSession("rollout-a")); s.RootPID != 0 {
		t.Fatalf("session = %+v, want no root", s)
	}
	if len(r.byRoot) != 0 || len(r.byPID) != 0 {
		t.Fatalf("byRoot = %v byPID = %v, want empty", r.byRoot, r.byPID)
	}
}

// Every event from a known pid carries its session id, not only the first:
// the drain loop stores e, not Resolve's return value.
func TestResolveStampsEveryEventFromCachedPID(t *testing.T) {
	r, _ := testResolver(t, codexRolloutTree())
	first := event.Event{Kind: event.KindConnOpen, PID: 100, TS: time.Now()}
	id := r.Resolve(&first)
	second := event.Event{Kind: event.KindConnClose, PID: 100, TS: time.Now()}
	r.Resolve(&second)
	if id == "" || first.SessionID != id || second.SessionID != id {
		t.Fatalf("first=%q second=%q, want both %q", first.SessionID, second.SessionID, id)
	}
}

// sharedCwdTree: an openclaw orchestrator (100) runs two codex processes in
// its own home (300 and 400), each with a shell child elsewhere.
func sharedCwdTree() fakeProcs {
	started := time.Now().Add(-time.Hour)
	return fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Users/u/.openclaw/node/bin/node", RuntimeProgram: "/opt/openclaw/dist/index.js", CWD: "/Users/u/.openclaw", StartTime: started},
		300: {PID: 300, PPID: 100, Exe: "/opt/homebrew/bin/codex", CWD: "/Users/u/.openclaw", StartTime: started.Add(time.Minute)},
		301: {PID: 301, PPID: 300, Exe: "/bin/zsh", CWD: "/teams/a", StartTime: started.Add(2 * time.Minute)},
		400: {PID: 400, PPID: 100, Exe: "/opt/homebrew/bin/codex", CWD: "/Users/u/.openclaw", StartTime: started.Add(3 * time.Minute)},
		401: {PID: 401, PPID: 400, Exe: "/bin/zsh", CWD: "/teams/b", StartTime: started.Add(4 * time.Minute)},
	}
}

func wantRoot(t *testing.T, st *store.Store, id string, root int32, parent string) {
	t.Helper()
	s, ok := testutil.Lookup[model.Session](t)(st.GetSession(id))
	if !ok || s.Harness != "codex" || s.RootPID != root || s.ParentID != parent {
		t.Fatalf("session %q = %+v, %v; want codex rooted at %d under %q", id, s, ok, root, parent)
	}
}

// Two codex processes in one working directory: each root mints its own
// session under the orchestrator, and repeated events from either process or
// its children never move a root.
func TestSameCwdRootsMintTheirOwnSessions(t *testing.T) {
	r, st := testResolver(t, sharedCwdTree())
	orch := resolvePID(t, r, 100)
	a := resolvePID(t, r, 300)
	b := resolvePID(t, r, 400)
	if a == b {
		t.Fatalf("both roots resolved to %q, want one session each", a)
	}
	wantRoot(t, st, a, 300, orch)
	wantRoot(t, st, b, 400, orch)

	for _, pid := range []int32{300, 400, 301, 401, 400, 300} {
		want := a
		if pid >= 400 {
			want = b
		}
		if got := resolvePID(t, r, pid); got != want {
			t.Fatalf("pid %d resolved to %q, want %q", pid, got, want)
		}
	}
	wantRoot(t, st, a, 300, orch)
	wantRoot(t, st, b, 400, orch)
}

// A root that would adopt a stored process-tree session on another root is
// refused and the refusal logged once.
func TestSameCwdRootMismatchLoggedOnce(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	r, _ := testResolver(t, sharedCwdTree())
	resolvePID(t, r, 100)
	a := resolvePID(t, r, 300)
	for _, pid := range []int32{400, 401, 400, 300} {
		resolvePID(t, r, pid)
	}
	if n := strings.Count(buf.String(), a); n != 1 {
		t.Fatalf("mismatch logged %d times, want once:\n%s", n, buf.String())
	}
}

// A Code conversation in the Claude desktop app ends when its own claude
// process exits; the app and the other conversations keep running.
func TestDesktopConversationEndsWithItsOwnProcess(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	procs := fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/Applications/Claude.app/Contents/MacOS/Claude", StartTime: started},
		110: {PID: 110, PPID: 100, Exe: "/Applications/Claude.app/Contents/Helpers/disclaimer", StartTime: started},
		111: {PID: 111, PPID: 110, Exe: "/Users/x/Library/Application Support/Claude/claude-code/2.1.281/claude.app/Contents/MacOS/claude", CWD: "/repo/.worktrees/a", StartTime: started},
		112: {PID: 112, PPID: 111, Exe: "/usr/bin/python3", CWD: "/repo/.worktrees/a", StartTime: started},
		120: {PID: 120, PPID: 100, Exe: "/Applications/Claude.app/Contents/Helpers/disclaimer", StartTime: started},
		121: {PID: 121, PPID: 120, Exe: "/Users/x/Library/Application Support/Claude/claude-code/2.1.281/claude.app/Contents/MacOS/claude", CWD: "/repo/.worktrees/b", StartTime: started},
		122: {PID: 122, PPID: 121, Exe: "/usr/bin/python3", CWD: "/repo/.worktrees/b", StartTime: started},
	}
	r, st := testResolver(t, procs)
	for _, e := range []event.Event{
		{Kind: event.KindPluginAction, PID: 112, SessionID: "conv-a", TS: time.Now()},
		{Kind: event.KindPluginAction, PID: 122, SessionID: "conv-b", TS: time.Now()},
	} {
		r.Resolve(&e)
	}
	a, _ := testutil.Lookup[model.Session](t)(st.GetSession("conv-a"))
	b, _ := testutil.Lookup[model.Session](t)(st.GetSession("conv-b"))
	if a.RootPID != 111 || b.RootPID != 121 || a.Harness != "claude" {
		t.Fatalf("roots a=%d b=%d harness=%q; want each conversation's claude process", a.RootPID, b.RootPID, a.Harness)
	}

	delete(procs, 111)
	delete(procs, 112)
	r.tagger = agents.New(mustConfig(t), procs)
	r.tagger.Refresh()
	r.Sweep()
	a, _ = testutil.Lookup[model.Session](t)(st.GetSession("conv-a"))
	b, _ = testutil.Lookup[model.Session](t)(st.GetSession("conv-b"))
	if a.Status != model.SessionEnded || b.Status == model.SessionEnded {
		t.Fatalf("after conversation a exits: a=%s b=%s; want only a ended", a.Status, b.Status)
	}
}

// Sweep ends each session when its own root exits, never the neighbour's.
func TestSameCwdSweepEndsEachOnItsOwnRoot(t *testing.T) {
	procs := sharedCwdTree()
	r, st := testResolver(t, procs)
	orch := resolvePID(t, r, 100)
	a := resolvePID(t, r, 300)
	b := resolvePID(t, r, 400)

	exit := func(pids ...int32) {
		for _, pid := range pids {
			delete(procs, pid)
		}
		r.tagger = agents.New(mustConfig(t), procs)
		r.tagger.Refresh()
		r.Sweep()
	}
	status := func(id string) string {
		s, _ := testutil.Lookup[model.Session](t)(st.GetSession(id))
		return s.Status
	}

	exit(400, 401)
	if status(b) != model.SessionEnded || status(a) == model.SessionEnded || status(orch) == model.SessionEnded {
		t.Fatalf("after 400 exits: a=%s b=%s orch=%s; want only b ended", status(a), status(b), status(orch))
	}
	exit(300, 301)
	if status(a) != model.SessionEnded || status(orch) == model.SessionEnded {
		t.Fatalf("after 300 exits: a=%s orch=%s; want a ended", status(a), status(orch))
	}
}

// A transcript sighting in a working directory two processes share cannot
// tell which one holds the rollout: neither process-tree row merges by scope.
// The open-rollout join merges the holder's row, and each rollout ends on its
// own root.
func TestSameCwdTranscriptJoinsTheRootHoldingIt(t *testing.T) {
	const home = "/Users/u/.openclaw"
	r, st := testResolver(t, sharedCwdTree())
	orch := resolvePID(t, r, 100)
	ea := event.Event{Kind: event.KindFileOpen, PID: 301, TS: time.Now(), Path: "/teams/a/x"}
	a := r.Resolve(&ea)
	st.PutEvent(ea)
	eb := event.Event{Kind: event.KindFileOpen, PID: 401, TS: time.Now(), Path: "/teams/b/x"}
	b := r.Resolve(&eb)
	st.PutEvent(eb)
	if a == "" || a == b {
		t.Fatalf("a=%q b=%q, want one session per root", a, b)
	}

	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-a", Harness: "codex", Workspace: home, TS: time.Now()})
	for _, id := range []string{a, b} {
		if _, ok := testutil.Lookup[model.Session](t)(st.GetSession(id)); !ok {
			t.Fatalf("process-tree row %q merged by scope alone", id)
		}
	}

	r.JoinTranscriptPID("rollout-a", 300)
	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-a", Harness: "codex", Workspace: home, TS: time.Now()})
	wantRoot(t, st, "rollout-a", 300, orch)
	wantRoot(t, st, b, 400, orch)
	if _, ok := testutil.Lookup[model.Session](t)(st.GetSession(a)); ok {
		t.Fatalf("row %q not merged into rollout-a", a)
	}

	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-b", Harness: "codex", Workspace: home, TS: time.Now()})
	r.JoinTranscriptPID("rollout-b", 400)
	wantRoot(t, st, "rollout-a", 300, orch)
	wantRoot(t, st, "rollout-b", 400, orch)
	if _, ok := testutil.Lookup[model.Session](t)(st.GetSession(b)); ok {
		t.Fatalf("row %q not merged into rollout-b", b)
	}

	want := map[string]string{"/teams/a/x": "rollout-a", "/teams/b/x": "rollout-b"}
	for _, ev := range testutil.Read[[]event.Event](t)(st.QueryEvents(store.EventFilter{Limit: 10})) {
		if w, ok := want[ev.Path]; ok && ev.SessionID != w {
			t.Fatalf("event %s on %q, want %q", ev.Path, ev.SessionID, w)
		}
	}
	for pid, w := range map[int32]string{300: "rollout-a", 301: "rollout-a", 400: "rollout-b", 401: "rollout-b"} {
		if got := resolvePID(t, r, pid); got != w {
			t.Fatalf("pid %d resolves to %q, want %q", pid, got, w)
		}
	}
	roots := map[int32]string{}
	for _, s := range testutil.Read[[]model.Session](t)(st.ListSessions(store.SessionFilter{Harness: "codex"})) {
		if prev, dup := roots[s.RootPID]; dup {
			t.Fatalf("%q and %q share root %d", prev, s.ID, s.RootPID)
		}
		roots[s.RootPID] = s.ID
	}
}

// A sighting's origin lands on the session and a later sighting without one
// keeps it.
func TestNoteTranscriptSightingCarriesOrigin(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "c1", Harness: "codex", Workspace: "/nonexistent/w", Origin: "x (openclaw)", TS: time.Now()})
	r.NoteTranscriptSighting(TranscriptSighting{ID: "c1", Harness: "codex", Workspace: "/nonexistent/w", TS: time.Now()})
	if s, ok := testutil.Lookup[model.Session](t)(st.GetSession("c1")); !ok || s.Origin != "x (openclaw)" {
		t.Fatalf("session = %+v (ok=%v)", s, ok)
	}
}

// Trace coverage counts a session as seen only on conversation activity: a
// transcript sighting, a hook handshake or a hook event. Its harness process
// touching files, or the trace rows themselves, are not a sighting.
func TestSightedByHarness(t *testing.T) {
	r, st := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/codex", CWD: "/repo", StartTime: time.Now().Add(-time.Hour)},
	})
	boot := time.Now()

	// Before boot: a sighting that no longer counts.
	r.now = func() time.Time { return boot.Add(-time.Minute) }
	r.NoteTranscriptSighting(TranscriptSighting{ID: "old", Harness: "hermes", Workspace: "/w", TS: boot.Add(-time.Minute)})
	r.now = func() time.Time { return boot.Add(time.Minute) }

	r.NoteTranscriptSighting(TranscriptSighting{ID: "rollout-1", Harness: "codex", Workspace: "/repo", TS: boot})
	r.HandleHandshake(Handshake{SessionID: "hook-1", Harness: "claude", Workspace: "/w", TS: boot})
	st.UpsertSession(model.Session{ID: "cursor-1", Harness: "cursor", Confidence: model.ConfHook, StartedAt: boot, LastSeenAt: boot})
	hook := event.Event{Kind: event.KindPluginAction, SessionID: "cursor-1", TS: boot}
	r.Resolve(&hook)
	st.UpsertSession(model.Session{ID: "opencode-1", Harness: "opencode", Confidence: model.ConfTranscript, StartedAt: boot, LastSeenAt: boot})
	trace := event.Event{Kind: event.KindModelCall, SessionID: "opencode-1", TS: boot}
	r.Resolve(&trace)
	touch := event.Event{Kind: event.KindFileOpen, PID: 100, TS: boot}
	r.Resolve(&touch)

	got := r.SightedByHarness(boot)
	want := map[string]int{"codex": 1, "claude": 1, "cursor": 1}
	if len(got) != len(want) || got["codex"] != 1 || got["claude"] != 1 || got["cursor"] != 1 {
		t.Fatalf("SightedByHarness = %v, want %v (no sighting before boot, from a trace row, or from a process touching files)", got, want)
	}
}

// A child that exited before its ES event was resolved is not in the process
// table: the event joins the family of the parent ES recorded, and the dead
// child's pid is not cached for whatever process reuses it.
func TestResolveExitedChildByESParent(t *testing.T) {
	started := time.Now().Add(-time.Hour)
	r, _ := testResolver(t, fakeProcs{
		100: {PID: 100, PPID: 1, Exe: "/usr/local/bin/claude", CWD: "/repo", StartTime: started},
	})
	want := ProcSessionID(100, started)

	e := event.Event{Kind: event.KindFileOpen, PID: 4242, PPID: 100, TS: time.Now(), Path: "/repo/.git/index"}
	if id := r.Resolve(&e); id != want || e.SessionID != want {
		t.Fatalf("exited child: id=%q session=%q, want %q", id, e.SessionID, want)
	}
	again := event.Event{Kind: event.KindExec, PID: 4243, PPID: 100, TS: time.Now()}
	if id := r.Resolve(&again); id != want {
		t.Fatalf("second exited child via the cached parent: id=%q, want %q", id, want)
	}
	if _, cached := r.byPID[4242]; cached {
		t.Fatal("the exited child's pid was cached")
	}
	for _, orphan := range []event.Event{
		{Kind: event.KindFileOpen, PID: 4244, PPID: 1, TS: time.Now()},
		{Kind: event.KindFileOpen, PID: 4245, TS: time.Now()},
		{Kind: event.KindFileOpen, PID: 4246, PPID: 4246, TS: time.Now()},
		{Kind: event.KindFileOpen, PID: 4247, PPID: 999, TS: time.Now()},
	} {
		if id := r.Resolve(&orphan); id != "" {
			t.Fatalf("event %+v attributed to %q, want unattributed", orphan, id)
		}
	}
}

// A session's trace events write and broadcast its row once per identity
// change, and at least every ensureRefresh, not once per event; activity
// still advances last_seen and wakes an idle session.
func TestStampedEventsEnsureTheSessionOncePerChange(t *testing.T) {
	r, st := testResolver(t, fakeProcs{})
	var changes int
	r.OnSessionChange = func(model.Session) { changes++ }
	base := time.Now().Add(-time.Hour).UTC()
	for i := 0; i < 50; i++ {
		r.Resolve(&event.Event{Kind: event.KindToolCall, SessionID: "s1", TS: base.Add(time.Duration(i) * 100 * time.Millisecond)})
	}
	if changes != 1 {
		t.Fatalf("50 events in 5 s broadcast the session %d times, want 1", changes)
	}
	r.Resolve(&event.Event{Kind: event.KindToolCall, SessionID: "s1", TS: base.Add(ensureRefresh + time.Second)})
	if changes != 2 {
		t.Fatalf("after ensureRefresh: %d broadcasts, want 2", changes)
	}
	// The sweep idles it two seconds after its last write; an event right
	// after wakes it.
	r.now = func() time.Time { return base.Add(ensureRefresh + idleAfter + 2*time.Second) }
	r.Sweep()
	if sess, _, _ := st.GetSession("s1"); sess.Status != model.SessionIdle {
		t.Fatalf("session not idled by the sweep: %+v", sess)
	}
	at := base.Add(ensureRefresh + 3*time.Second)
	r.Resolve(&event.Event{Kind: event.KindToolCall, SessionID: "s1", TS: at})
	sess, ok, err := st.GetSession("s1")
	if err != nil || !ok || sess.Status != model.SessionActive || !sess.LastSeenAt.Equal(at) {
		t.Fatalf("session after a later event: %+v %v %v, want active, last seen %v", sess, ok, err, at)
	}
}
