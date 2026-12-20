package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

// ReportCount is one grouped count in a SessionReport: a tool, a file path, a
// remote host.
type ReportCount struct {
	Key        string `json:"key"`
	Count      int    `json:"count"`
	Errors     int    `json:"errors,omitempty"`      // tools: calls with tool_status "error"
	DurationMs int64  `json:"duration_ms,omitempty"` // tools: summed call duration
}

// ReportModel is one model's usage in a SessionReport.
type ReportModel struct {
	Model     string  `json:"model"`
	Calls     int     `json:"calls"`
	TokensIn  int64   `json:"tokens_in"`
	TokensOut int64   `json:"tokens_out"`
	CostUSD   float64 `json:"cost_usd"`
	Unpriced  int     `json:"unpriced_calls"` // calls with cost 0 (model not in the pricing table)
}

// ReportLine is one timestamped line in a SessionReport list.
type ReportLine struct {
	TS         string `json:"ts"`
	Kind       string `json:"kind"`
	Label      string `json:"label"`
	Status     string `json:"status,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
}

// SessionReport is what one session did: its tools, models, spend, files,
// hosts, guard decisions, findings and secret-rule hits, plus the opening of
// its timeline. It carries names, paths, hosts, model ids, rule ids and
// counts — never content.
type SessionReport struct {
	Integrity              *integrity.Projection       `json:"project_integrity,omitempty"`
	Evidence               *ReportEvidence             `json:"evidence,omitempty"`
	Reviews                []model.ReviewRecord        `json:"reviews"`
	Incidents              []model.IncidentReport      `json:"incidents"`
	IncidentsAvailable     bool                        `json:"incidents_available"`
	Interventions          []model.InterventionReceipt `json:"interventions"`
	InterventionsAvailable bool                        `json:"interventions_available"`
	Session                model.Session               `json:"session"`
	DurationS              int64                       `json:"duration_s"` // started → ended, or → last seen
	Events                 int                         `json:"events"`     // events aggregated (at most reportEventCap)
	Turns                  int                         `json:"turns"`
	ToolCalls              int                         `json:"tool_calls"`
	ModelCalls             int                         `json:"model_calls"`
	ModelProvider          string                      `json:"model_provider,omitempty"`
	TokensIn               int64                       `json:"tokens_in"`
	TokensOut              int64                       `json:"tokens_out"`
	CostUSD                float64                     `json:"cost_usd"`
	Unpriced               int                         `json:"unpriced_calls"`
	Tools                  []ReportCount               `json:"tools"`       // by count desc
	Models                 []ReportModel               `json:"models"`      // by cost desc
	Files                  []ReportCount               `json:"files"`       // file open/write/delete by path, count desc, at most ReportTopN
	Hosts                  []ReportCount               `json:"hosts"`       // connections by remote host, count desc, at most ReportTopN
	Guard                  []ReportLine                `json:"guard"`       // guard prompts and resolutions
	SecretHits             []ReportLine                `json:"secret_hits"` // label = rule id, status = detection layer
	Flags                  []model.Flag                `json:"flags"`
	Timeline               []ReportLine                `json:"timeline"` // oldest first, at most reportTimelineCap
}

const (
	reportEventCap    = 20000
	reportTimelineCap = 500
	reportFlagLimit   = 1000
	// Pool pressure must not delay reports, but decoding the supported
	// event cap needs more time than a small indexed lookup.
	reportEventAcquireTimeout = 100 * time.Millisecond
	reportEventReadTimeout    = time.Second
)

// ReportTopN caps a SessionReport's Files and Hosts lists.
const ReportTopN = 50

type sessionReportReader interface {
	GetSessionBounded(string) (model.Session, bool, error)
	sessionEventsOldestFirst(string) ([]event.Event, error)
	QueryFlags(FlagFilter) ([]model.Flag, error)
	SessionOutcomes(string) SessionOutcomeHistory
}

// SessionReport distinguishes unavailable identity from a missing session.
// Source failures retain independently readable sections with explicit limits.
func (s *Store) SessionReport(id string) (_ SessionReport, _ bool, readErr error) {
	defer func() { s.noteRead("session reports", readErr) }()
	return readSessionReport(s, id)
}

// readSessionReport aggregates retained evidence independently of storage.
// Identity must be readable before any evidence sources are queried.
func readSessionReport(reader sessionReportReader, id string) (SessionReport, bool, error) {
	sess, ok, err := reader.GetSessionBounded(id)
	if err != nil {
		return SessionReport{}, false, err
	}
	if !ok {
		return SessionReport{}, false, nil
	}
	rep := SessionReport{
		Session:    sess,
		Tools:      []ReportCount{},
		Models:     []ReportModel{},
		Files:      []ReportCount{},
		Hosts:      []ReportCount{},
		Guard:      []ReportLine{},
		SecretHits: []ReportLine{},
		Flags:      []model.Flag{},
		Timeline:   []ReportLine{},
		Reviews:    []model.ReviewRecord{},
		Evidence:   &ReportEvidence{},
	}
	end := sess.LastSeenAt
	if sess.EndedAt != nil {
		end = *sess.EndedAt
	}
	if d := end.Sub(sess.StartedAt); d > 0 && !sess.StartedAt.IsZero() {
		rep.DurationS = int64(d / time.Second)
	}

	tools := map[string]*ReportCount{}
	models := map[string]*ReportModel{}
	files := map[string]int{}
	hosts := map[string]int{}
	events, eventErr := reader.sessionEventsOldestFirst(id)
	if eventErr != nil {
		events = nil
	}
	rep.Evidence.Events = ReportSourceEvidence{Available: eventErr == nil, AtLimit: len(events) >= reportEventCap, Limit: reportEventCap}
	for _, e := range events {
		rep.Events++
		ts := e.TS.UTC().Format(time.RFC3339)
		switch e.Kind {
		case event.KindTurn:
			rep.Turns++
		case event.KindToolCall:
			rep.ToolCalls++
			name := orUnknown(e.ToolName)
			t := tools[name]
			if t == nil {
				t = &ReportCount{Key: name}
				tools[name] = t
			}
			t.Count++
			if !addReportInt64(&t.DurationMs, e.DurationMs) {
				return SessionReport{}, false, errors.New("session report tool duration overflow")
			}
			if e.ToolStatus == "error" {
				t.Errors++
			}
		case event.KindModelCall:
			rep.ModelCalls++
			// A client name does not identify the provider. Retain a label
			// only when the observed calls agree, including missing labels.
			provider := strings.ToLower(strings.TrimSpace(e.Provider))
			switch provider {
			case "anthropic", "openai", "google", "gemini", "mistral", "xai", "openrouter", "bedrock", "azure", "ollama":
			case "":
				provider = "unknown"
			default:
				provider = "other"
			}
			if rep.ModelCalls == 1 {
				rep.ModelProvider = provider
			} else if rep.ModelProvider != provider {
				rep.ModelProvider = "mixed"
			}
			if !addReportInt64(&rep.TokensIn, e.TokensIn) || !addReportInt64(&rep.TokensOut, e.TokensOut) {
				return SessionReport{}, false, errors.New("session report token total overflow")
			}
			rep.CostUSD += e.CostUSD
			if math.IsInf(rep.CostUSD, 0) || math.IsNaN(rep.CostUSD) {
				return SessionReport{}, false, errors.New("nonfinite session report cost")
			}
			name := orUnknown(e.Model)
			m := models[name]
			if m == nil {
				m = &ReportModel{Model: name}
				models[name] = m
			}
			m.Calls++
			if !addReportInt64(&m.TokensIn, e.TokensIn) || !addReportInt64(&m.TokensOut, e.TokensOut) {
				return SessionReport{}, false, errors.New("session report model token overflow")
			}
			m.CostUSD += e.CostUSD
			if math.IsInf(m.CostUSD, 0) || math.IsNaN(m.CostUSD) {
				return SessionReport{}, false, errors.New("nonfinite session model cost")
			}
			if e.CostUSD == 0 {
				rep.Unpriced++
				m.Unpriced++
			}
		case event.KindFileOpen, event.KindFileWrite, event.KindFileDelete:
			if e.Path != "" {
				files[e.Path]++
			}
		case event.KindConnOpen:
			if e.RemoteHost != "" {
				hosts[e.RemoteHost]++
			}
		case event.KindGuardPrompt, event.KindGuardResolved:
			rep.Guard = append(rep.Guard, ReportLine{TS: ts, Kind: e.Kind.String(), Label: e.Detail})
		case event.KindTranscriptHit:
			rule, layer := splitSecretHit(e.Detail)
			rep.SecretHits = append(rep.SecretHits, ReportLine{TS: ts, Kind: e.Kind.String(), Label: rule, Status: layer})
		}
		if len(rep.Timeline) < reportTimelineCap {
			rep.Timeline = append(rep.Timeline, timelineLine(e, ts))
		}
	}

	for _, t := range tools {
		rep.Tools = append(rep.Tools, *t)
	}
	sort.Slice(rep.Tools, func(i, j int) bool {
		a, b := rep.Tools[i], rep.Tools[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Key < b.Key
	})
	for _, m := range models {
		rep.Models = append(rep.Models, *m)
	}
	sort.Slice(rep.Models, func(i, j int) bool {
		a, b := rep.Models[i], rep.Models[j]
		if a.CostUSD != b.CostUSD {
			return a.CostUSD > b.CostUSD
		}
		if a.Calls != b.Calls {
			return a.Calls > b.Calls
		}
		return a.Model < b.Model
	})
	rep.Files = topCounts(files, ReportTopN)
	rep.Hosts = topCounts(hosts, ReportTopN)
	var flagErr error
	rep.Flags, flagErr = reader.QueryFlags(FlagFilter{SessionID: id, Limit: reportFlagLimit})
	if flagErr != nil {
		rep.Flags = nil
	}
	rep.Evidence.Flags = ReportSourceEvidence{Available: flagErr == nil, AtLimit: len(rep.Flags) >= reportFlagLimit, Limit: reportFlagLimit}
	history := reader.SessionOutcomes(id)
	rep.Reviews, rep.Incidents, rep.Interventions = history.Reviews, history.Incidents, history.Interventions
	rep.Evidence.Reviews, rep.Evidence.Incidents, rep.Evidence.Interventions = history.Evidence.Reviews, history.Evidence.Incidents, history.Evidence.Interventions
	rep.IncidentsAvailable, rep.InterventionsAvailable = history.Evidence.Incidents.Available, history.Evidence.Interventions.Available
	if rep.Flags == nil {
		rep.Flags = []model.Flag{}
	}
	if rep.Incidents == nil {
		rep.Incidents = []model.IncidentReport{}
	}
	if rep.Interventions == nil {
		rep.Interventions = []model.InterventionReceipt{}
	}
	return rep, true, nil
}

// addReportInt64 leaves the sum unchanged if the addition would overflow.
func addReportInt64(sum *int64, value int64) bool {
	if (value > 0 && *sum > math.MaxInt64-value) || (value < 0 && *sum < math.MinInt64-value) {
		return false
	}
	*sum += value
	return true
}

// sessionEventsSQL reads one session's events oldest first;
// idx_events_session_time serves the order without a sort.
var sessionEventsSQL = `SELECT kind, ts, COALESCE(path,''), COALESCE(remote_host,''), COALESCE(detail,''), tool, tool_status, duration_ms, model, tokens_in, tokens_out, cost_usd, COALESCE(provider,'')
		FROM events WHERE session_id = ? ORDER BY ` + memoryTimestampExpr("ts") + ` ASC, id ASC LIMIT ?`

// sessionEventsOldestFirst reads up to reportEventCap of one session's events
// in time order (insertion order breaks ties).
func (s *Store) sessionEventsOldestFirst(id string) (out []event.Event, readErr error) {
	defer func() { s.noteRead("session report events", readErr) }()
	waitCtx, cancelWait := context.WithTimeout(context.Background(), reportEventAcquireTimeout)
	conn, err := s.db.Conn(waitCtx)
	cancelWait()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), reportEventReadTimeout)
	defer cancel()
	rows, err := conn.QueryContext(ctx, sessionEventsSQL, id, reportEventCap)
	if err != nil {
		return nil, err
	}
	return scanSessionEvents(ctx, rows)
}

// scanSessionEvents discards the entire source on cancellation, decode or
// cursor failure.
func scanSessionEvents(ctx context.Context, rows *sql.Rows) ([]event.Event, error) {
	defer rows.Close()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := []event.Event{}
	for rows.Next() {
		var e event.Event
		var kind int
		var ts string
		var tool, toolStatus, modelName sql.NullString
		var durMs, tokIn, tokOut sql.NullInt64
		var cost sql.NullFloat64
		if err := rows.Scan(&kind, &ts, &e.Path, &e.RemoteHost, &e.Detail,
			&tool, &toolStatus, &durMs, &modelName, &tokIn, &tokOut, &cost, &e.Provider); err != nil {
			return nil, err
		}
		e.Kind = event.Kind(kind)
		at, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return nil, errors.New("invalid session event timestamp")
		}
		e.TS = at
		if math.IsInf(cost.Float64, 0) || math.IsNaN(cost.Float64) {
			return nil, errors.New("nonfinite session report event cost")
		}
		e.ToolName, e.ToolStatus, e.Model = tool.String, toolStatus.String, modelName.String
		e.DurationMs, e.TokensIn, e.TokensOut, e.CostUSD = durMs.Int64, tokIn.Int64, tokOut.Int64, cost.Float64
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// timelineLine labels an event by the first identity it carries: tool, model,
// path, host, then detail.
func timelineLine(e event.Event, ts string) ReportLine {
	label := e.Detail
	for _, v := range []string{e.ToolName, e.Model, e.Path, e.RemoteHost} {
		if v != "" {
			label = v
			break
		}
	}
	line := ReportLine{TS: ts, Kind: e.Kind.String(), Label: label}
	if e.Kind == event.KindToolCall {
		line.Status, line.DurationMs = e.ToolStatus, e.DurationMs
	}
	return line
}

// splitSecretHit reads a transcript-hit detail "<harness>:<layer>:<rule>" as
// (rule, layer). Any other shape is returned whole as the rule.
func splitSecretHit(detail string) (rule, layer string) {
	parts := strings.SplitN(detail, ":", 3)
	if len(parts) == 3 && parts[2] != "" {
		return parts[2], parts[1]
	}
	return detail, ""
}

func orUnknown(s string) string {
	if s == "" {
		return "(unknown)"
	}
	return s
}

// topCounts orders a key→count map by count desc, then key, keeping n.
func topCounts(m map[string]int, n int) []ReportCount {
	out := make([]ReportCount, 0, len(m))
	for k, c := range m {
		out = append(out, ReportCount{Key: k, Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
