package collect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
)

// Cursor agent-transcript trace parsing
// (~/.cursor/projects/<slug>/agent-transcripts/<uuid>/<uuid>.jsonl).
//
// Cursor writes one JSONL file per agent run. Each line is a role record with
// a message.content array carrying text and tool_use blocks. Two deliberate
// limits, because the format has them:
//   - No timestamps: events use the observation time (file append time).
//   - No tool_result: a tool_use is never paired with its result. Status is
//     "unknown"; "running" would be flipped to "error" by the running-row sweep.
//
// No model id, token counts, or cost appear in these transcripts either, so
// Cursor sessions carry tool calls and turns only. Content is never carried
// into events — only tool names.
//
// The session id is the file's own UUID (the directory and file share it);
// the workspace is derived best-effort from the project slug.

// cursorRecord is the subset of the Cursor transcript schema the tracer reads.
type cursorRecord struct {
	Role    string `json:"role"` // user | assistant
	Message struct {
		Content []json.RawMessage `json:"content"`
	} `json:"message"`
}

type cursorContent struct {
	Type string `json:"type"` // text | tool_use
	Name string `json:"name"` // tool_use: tool name
	Text string `json:"text"` // text blocks
}

// CursorTracer turns Cursor transcript lines into trace events. Stateful
// only for the per-file session id and the synthetic call-id sequence:
// Cursor has no pairing or usage to track.
type CursorTracer struct {
	sessionID string
	workspace string
	// toolSeq numbers tool calls within this file for the synthetic call id
	// (Cursor carries none; id-less rows insert forever without updating).
	toolSeq int
}

// NewCursorTracer builds a tracer for one transcript file, taking the session
// id from the filename (<uuid>.jsonl) and the workspace from the project slug.
// The tool-call sequence is seeded from the calls in prior, the file's bytes
// before the first line this tracer parses, so ids resume past them after a
// daemon restart; prior may be nil.
func NewCursorTracer(path string, prior io.Reader) *CursorTracer {
	base := strings.TrimSuffix(filepath.Base(path), ".jsonl")
	t := &CursorTracer{sessionID: base, toolSeq: countCursorToolCalls(prior)}
	// .../projects/<slug>/agent-transcripts/<uuid>/<uuid>.jsonl → slug.
	if parts := strings.Split(filepath.ToSlash(path), "/projects/"); len(parts) == 2 {
		slug := strings.SplitN(parts[1], "/", 2)[0]
		t.workspace = workspaceFromCursorSlug(slug)
	}
	return t
}

// countCursorToolCalls counts the tool calls in r, matching ParseLine's
// emission rule exactly (assistant records, tool_use with a name).
func countCursorToolCalls(r io.Reader) int {
	if r == nil {
		return 0
	}
	n := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") || !strings.Contains(line, `"role"`) {
			continue
		}
		var rec cursorRecord
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Role != "assistant" {
			continue
		}
		for _, raw := range rec.Message.Content {
			var c cursorContent
			if json.Unmarshal(raw, &c) == nil && c.Type == "tool_use" && c.Name != "" {
				n++
			}
		}
	}
	return n
}

// workspaceFromCursorSlug best-effort decodes Cursor's lossy project slug
// ("Volumes-Work-hermes" → "/Volumes/Work/hermes"). Dashes inside real path
// components are indistinguishable from separators, so this is only trusted
// when the slug starts at a known root; otherwise it is left empty rather
// than guessed into a wrong path.
func workspaceFromCursorSlug(slug string) string {
	for _, root := range []string{"Volumes-", "Users-", "home-", "private-", "tmp-"} {
		if strings.HasPrefix(slug, root) {
			return "/" + strings.ReplaceAll(slug, "-", "/")
		}
	}
	return ""
}

// Session returns the identity learned from the filename.
func (t *CursorTracer) Session() (id, workspace string) { return t.sessionID, t.workspace }

func isGrokBuildProjectTranscriptPath(path string) bool {
	return (strings.Contains(path, "/.grok/agent-host-daemon/projects/") ||
		strings.Contains(path, "/.grok/projects/")) &&
		strings.Contains(path, "/agent-transcripts/") &&
		strings.HasSuffix(path, ".jsonl")
}

func isLegacyCursorProjectTranscriptPath(path string) bool {
	return strings.Contains(path, "/.cursor/projects/") &&
		strings.Contains(path, "/agent-transcripts/") &&
		strings.HasSuffix(path, ".jsonl")
}

// IsGrokBuildTranscriptPath reports whether a tailed file is a Grok Build or
// legacy Cursor agent transcript (project agent-transcripts).
func IsGrokBuildTranscriptPath(path string) bool {
	return IsCursorTranscriptPath(path)
}

// IsCursorTranscriptPath reports whether a tailed file is a Grok Build or
// legacy Cursor agent transcript (project agent-transcripts), not one of the
// other logs.
func IsCursorTranscriptPath(path string) bool {
	return isGrokBuildProjectTranscriptPath(path) || isLegacyCursorProjectTranscriptPath(path)
}

// ParseLine consumes one transcript line and returns zero or more trace
// events. ok=false means the line is not a Cursor role record.
func (t *CursorTracer) ParseLine(line string) (events []event.Event, ok bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "{") || !strings.Contains(trimmed, `"role"`) {
		return nil, false
	}
	var rec cursorRecord
	if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
		return nil, false
	}
	if rec.Role != "assistant" && rec.Role != "user" || t.sessionID == "" {
		return nil, false
	}
	var contents []cursorContent
	for _, raw := range rec.Message.Content {
		var c cursorContent
		if err := json.Unmarshal(raw, &c); err == nil {
			contents = append(contents, c)
		}
	}
	ts := time.Now() // Cursor transcripts carry no timestamps.
	defer func() { markObserved(events) }()

	switch rec.Role {
	case "assistant":
		for _, c := range contents {
			if c.Type == "tool_use" && c.Name != "" {
				t.toolSeq++
				events = append(events, event.Event{
					Kind: event.KindToolCall, TS: ts, SessionID: t.sessionID,
					// Synthetic id: stable per file + sequence. No result ever
					// pairs with it, but the row is keyed and idempotent under
					// transcript re-reads instead of a new row each time.
					CallID:   fmt.Sprintf("%s-cur-%d", t.sessionID, t.toolSeq),
					ToolName: c.Name, ToolStatus: "unknown",
				})
			}
		}
	case "user":
		// A user record with real text is a turn boundary. Cursor wraps the
		// prompt in <user_query> tags; that still counts as a turn.
		for _, c := range contents {
			if c.Type == "text" && strings.TrimSpace(c.Text) != "" {
				events = append(events, event.Event{
					Kind: event.KindTurn, TS: ts, SessionID: t.sessionID,
				})
				break
			}
		}
	}
	return events, len(events) > 0
}
