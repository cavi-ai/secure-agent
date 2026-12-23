package collect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
)

const cursorUserLine = `{"role":"user","message":{"content":[{"type":"text","text":"<user_query>\nhow can i check the current remote\n</user_query>"}]}}`
const cursorAssistantLine = `{"role":"assistant","message":{"content":[{"type":"text","text":"Checking remotes."},{"type":"tool_use","name":"Shell","input":{"command":"git remote -v"}},{"type":"tool_use","name":"Glob","input":{"glob_pattern":"**/.gitignore"}}]}}`

func TestCursorTraceToolsAndTurns(t *testing.T) {
	tr := NewCursorTracer("/Users/x/.cursor/projects/Volumes-Work-hermes/agent-transcripts/abc/abcdef12-3456.jsonl", nil)
	id, ws := tr.Session()
	if id != "abcdef12-3456" {
		t.Fatalf("session id = %q, want the filename uuid", id)
	}
	if ws != "/Volumes/Work/hermes" {
		t.Fatalf("workspace = %q, want the decoded slug", ws)
	}

	// Assistant record → one tool_call per tool_use; status unknown (no
	// tool_result in Cursor; "running" would be swept to error).
	evs, ok := tr.ParseLine(cursorAssistantLine)
	if !ok || len(evs) != 2 {
		t.Fatalf("assistant evs = %+v, want 2 tool calls", evs)
	}
	for _, e := range evs {
		if e.Kind != event.KindToolCall || e.ToolStatus != "unknown" || e.SessionID != "abcdef12-3456" {
			t.Fatalf("tool_call = %+v", e)
		}
	}
	if evs[0].ToolName != "Shell" || evs[1].ToolName != "Glob" {
		t.Fatalf("tool names = %q,%q", evs[0].ToolName, evs[1].ToolName)
	}
	// No usage in Cursor transcripts: no model_call is invented.
	for _, e := range evs {
		if e.Kind == event.KindModelCall {
			t.Fatal("Cursor has no usage; a model_call must not be fabricated")
		}
	}

	// User record with text → a turn boundary.
	evs, ok = tr.ParseLine(cursorUserLine)
	if !ok || len(evs) != 1 || evs[0].Kind != event.KindTurn {
		t.Fatalf("user evs = %+v, want one turn", evs)
	}
}

func TestCursorRejectsForeign(t *testing.T) {
	tr := NewCursorTracer("/tmp/x.jsonl", nil)
	if _, ok := tr.ParseLine(`{"tool":"Read","pid":1}`); ok {
		t.Fatal("plugin activity line must not parse as a Cursor transcript")
	}
	if _, ok := tr.ParseLine(`{"role":"system","message":{"content":[]}}`); ok {
		t.Fatal("non user/assistant roles produce no trace")
	}
}

func TestIsCursorTranscriptPath(t *testing.T) {
	grokHost := "/Users/x/.grok/agent-host-daemon/projects/slug/agent-transcripts/abc/abc.jsonl"
	grokProj := "/Users/x/.grok/projects/slug/agent-transcripts/abc/abc.jsonl"
	legacy := "/Users/x/.cursor/projects/slug/agent-transcripts/abc/abc.jsonl"
	for _, p := range []string{grokHost, grokProj, legacy} {
		if !IsCursorTranscriptPath(p) || !IsGrokBuildTranscriptPath(p) {
			t.Fatalf("agent transcript not recognized: %s", p)
		}
	}
	if IsCursorTranscriptPath("/Users/x/.cursor/logs/foo.jsonl") || IsGrokBuildTranscriptPath("/Users/x/.grok/logs/foo.jsonl") {
		t.Fatal("non-transcript log misclassified as an agent transcript")
	}
	if got := harnessForPath(grokHost); got != "grok-build" {
		t.Fatalf("harnessForPath(grokHost) = %q, want grok-build", got)
	}
	if got := harnessForPath(grokProj); got != "grok-build" {
		t.Fatalf("harnessForPath(grokProj) = %q, want grok-build", got)
	}
	if got := harnessForPath(legacy); got != "cursor" {
		t.Fatalf("harnessForPath(legacy) = %q, want cursor", got)
	}
}

func TestWorkspaceFromCursorSlugOnlyTrustedRoots(t *testing.T) {
	if got := workspaceFromCursorSlug("Volumes-Work-hermes"); got != "/Volumes/Work/hermes" {
		t.Fatalf("slug decode = %q", got)
	}
	// A slug that does not start at a known root is left empty, never guessed.
	if got := workspaceFromCursorSlug("some-random-project"); got != "" {
		t.Fatalf("untrusted slug = %q, want empty", got)
	}
}

// Cursor records carry no tool-call id; synthetic ids (session + sequence)
// key the rows so re-reads upsert instead of inserting unpairable dupes.
func TestCursorToolCallsCarrySyntheticCallID(t *testing.T) {
	tr := NewCursorTracer("/Users/x/.cursor/projects/slug-x/agent-transcripts/abc/abc.jsonl", nil)
	line := `{"role":"assistant","message":{"content":[{"type":"tool_use","name":"Read"}]}}`
	evs, _ := tr.ParseLine(line)
	if len(evs) != 1 || evs[0].CallID == "" {
		t.Fatalf("call id = %+v, want synthetic non-empty", evs)
	}
	tr2 := NewCursorTracer("/Users/x/.cursor/projects/slug-x/agent-transcripts/abc/abc.jsonl", nil)
	evs2, _ := tr2.ParseLine(line)
	if evs2[0].CallID != evs[0].CallID {
		t.Fatalf("rebuild id %q != original %q", evs2[0].CallID, evs[0].CallID)
	}
}

// The synthetic id sequence resumes past the calls already in the file after
// a daemon restart (the tailer resumes at EOF; a counter restarting at 1
// would upsert later calls onto pre-restart rows).
func TestCursorToolCallSequenceSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session-uuid.jsonl")
	pre := strings.Join([]string{
		`{"role":"assistant","message":{"content":[{"type":"tool_use","name":"Read"},{"type":"tool_use","name":"Edit"}]}}`,
		`{"role":"user","message":{"content":[{"type":"text","text":"next"}]}}`,
		"", // trailing newline, as a real transcript has
	}, "\n")
	if err := os.WriteFile(path, []byte(pre), 0o644); err != nil {
		t.Fatal(err)
	}
	prior, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer prior.Close()
	tr := NewCursorTracer(path, prior)
	line := `{"role":"assistant","message":{"content":[{"type":"tool_use","name":"Bash"}]}}`
	evs, ok := tr.ParseLine(line)
	if !ok || len(evs) != 1 {
		t.Fatalf("evs = %+v, want 1 tool call", evs)
	}
	if want := "session-uuid-cur-3"; evs[0].CallID != want {
		t.Fatalf("call id = %q, want %q (resumes past the 2 pre-restart calls)", evs[0].CallID, want)
	}
}

// The scanner builds a file's tracer when it parses the file's first unread
// line, which is already on disk: ids resume past the calls before that line,
// not past the ones it is about to parse.
func TestLazyTracerIDsResumePastEarlierCallsOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".cursor", "projects", "slug", "agent-transcripts", "s1")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "s1.jsonl")
	pre := `{"role":"assistant","message":{"content":[{"type":"tool_use","name":"Read"},{"type":"tool_use","name":"Edit"}]}}` + "\n"
	line := `{"role":"assistant","message":{"content":[{"type":"tool_use","name":"Bash"},{"type":"tool_use","name":"Grep"}]}}`
	if err := os.WriteFile(path, []byte(pre+line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var tracers jsonlTracers
	r := tracers.Parse(path, line, int64(len(pre)), f)
	if len(r.Events) != 2 || r.Events[0].CallID != "s1-cur-3" || r.Events[1].CallID != "s1-cur-4" {
		t.Fatalf("call ids = %+v, want s1-cur-3 and s1-cur-4", r.Events)
	}
}
