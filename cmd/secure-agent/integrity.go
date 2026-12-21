package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/project"
)

type integrityReport struct {
	Pull     *project.PullReview `json:"github_pull_request,omitempty"`
	Version  int                 `json:"schema_version"`
	Record   project.Record      `json:"record"`
	History  *historyReport      `json:"history,omitempty"`
	Enrolled bool                `json:"enrolled"`
}
type historyReport struct {
	Partial    bool                                `json:"partial"`
	Sessions   []sessionSummary                    `json:"sessions"`
	ByHarness  map[string]harnessCounts            `json:"by_harness"`
	ByProvider map[string]harnessCounts            `json:"by_provider"`
	ByMonth    map[string]map[string]harnessCounts `json:"by_month_utc"`
}
type sessionSummary struct {
	ID       string    `json:"session_ref"`
	Harness  string    `json:"harness"`
	Provider string    `json:"provider"`
	Started  time.Time `json:"started_at"`
	Calls    int       `json:"tool_calls"`
	Errors   int       `json:"tool_errors"`
	Decision string    `json:"decision"`
	Partial  bool      `json:"partial"`
}
type harnessCounts struct {
	Sessions   int `json:"sessions"`
	Verified   int `json:"verified"`
	Review     int `json:"review"`
	Unverified int `json:"unverified"`
	Partial    int `json:"partial"`
	Calls      int `json:"tool_calls"`
	Errors     int `json:"tool_errors"`
}

func pullFlag(flags *flag.FlagSet) *int {
	number := 0
	flags.Func("pr", "GitHub pull request number", func(value string) error {
		n, err := strconv.Atoi(value)
		if err != nil || n <= 0 || number != 0 {
			return errors.New("expected one positive pull request number")
		}
		number = n
		return nil
	})
	return &number
}

func runIntegrity(client *http.Client, args []string, out io.Writer) error {
	if len(args) > 0 && args[0] == "patterns" {
		return runPatterns(client, args[1:], out)
	}
	if len(args) > 0 && args[0] == "verify" {
		return verifyHandoff(client, args[1:], out)
	}
	flags := flag.NewFlagSet("integrity", flag.ContinueOnError)
	base := flags.String("base", "", "local comparison commit or ref (defaults to HEAD)")
	history := flags.Int("history", 0, "include up to 50 sessions from this checkout")
	enroll := flags.Bool("enroll", false, "create the default local observation policy for daemon startup")
	claims := flags.Bool("claims", false, "enable final-message comparison on enrollment")
	asJSON := flags.Bool("json", false, "print a structured report")
	archive := flags.String("archive", "", "create a private JSON evidence file outside the checkout")
	github := flags.String("github", "", "GitHub owner/repository")
	pull := pullFlag(flags)
	forgejo := flags.String("forgejo", "", "HTTPS Forgejo repository URL")
	var jobs []string
	flags.Func("check", "exact required CI job name (repeatable)", func(value string) error { jobs = append(jobs, value); return nil })
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return err
	}
	if flags.NArg() != 0 || *history < 0 || *history > 50 || *claims && !*enroll || *github != "" && *forgejo != "" {
		return errors.New("invalid integrity options, see secure-agent integrity --help")
	}
	var provider *project.Provider
	if *github != "" {
		provider = &project.Provider{Kind: "github", Repo: *github, Jobs: jobs}
	}
	if *forgejo != "" {
		u, err := url.Parse(*forgejo)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Scheme != "https" || u.Hostname() == "" {
			return errors.New("expected a credential-free HTTPS Forgejo repository URL")
		}
		provider = &project.Provider{Kind: "forgejo", Repo: strings.Trim(u.Path, "/"), Origin: "https://" + u.Host, Jobs: jobs}
	}
	if (provider != nil) != (len(jobs) > 0) {
		return errors.New("select one provider and at least one --check")
	}
	timeout := 20 * time.Second
	if *pull != 0 {
		if *github == "" || *base != "" || *enroll {
			return errors.New("--pr requires --github and --check and cannot be combined with --base or --enroll")
		}
		timeout = time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	var root string
	var record project.Record
	var review *project.PullReview
	if *pull != 0 {
		record, root, review, err = project.InspectPull(ctx, dir, provider, *pull)
	} else {
		record, root, err = project.Inspect(ctx, dir, *base, provider, *claims, *enroll)
	}
	if err != nil {
		return err
	}
	report := integrityReport{Version: 1, Record: record, Enrolled: *enroll, Pull: review}
	if *history > 0 {
		report.History = projectHistory(ctx, client, root, *history)
	}
	if *archive != "" {
		path, err := filepath.Abs(*archive)
		if err != nil {
			return err
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(path))
		if err != nil || parent == root || strings.HasPrefix(parent, root+"/") {
			return errors.New("archive must be outside the checkout")
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = json.NewEncoder(f).Encode(report)
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(report)
	}
	fmt.Fprintf(out, "%s · %s %s · %s · %s\n", record.Project, record.Candidate.Kind, record.Candidate.ID, record.Decision, strings.ReplaceAll(record.Assurance, "_", " "))
	fmt.Fprintf(out, "Base %s · %d staged · %d unstaged · %d untracked\n", record.Base, record.Staged, record.Unstaged, record.Untracked)
	for _, item := range record.Signals {
		location := item.Side
		if item.Line > 0 {
			location += fmt.Sprintf(" line %d", item.Line)
		}
		fmt.Fprintf(out, "%s · %s · %s (%d)\n", terminalSafe(record.LocalPaths[item.FileID]), location, strings.ReplaceAll(item.Kind, "_", " "), item.Count)
	}
	if review != nil {
		printPullReview(out, *review)
	} else if h := record.Hosted; h != nil {
		for _, job := range h.Jobs {
			fmt.Fprintf(out, "%s · %s · %s\n", h.Provider, job.Name, job.Result)
		}
	}
	for _, gap := range append(record.Reasons, record.Gaps...) {
		fmt.Fprintln(out, strings.ReplaceAll(gap, "_", " "))
	}
	if h := report.History; h != nil {
		fmt.Fprintf(out, "%d retained sessions · partial %t\n", len(h.Sessions), h.Partial)
		for _, s := range h.Sessions {
			fmt.Fprintf(out, "%s · %s · %d recorded tool errors in %d calls · %s\n", s.ID, s.Harness, s.Errors, s.Calls, s.Decision)
		}
	}
	if *enroll {
		fmt.Fprintln(out, "Enrollment saved for the next daemon start.")
	}
	return nil
}

func printPullReview(out io.Writer, r project.PullReview) {
	state := r.State
	if r.Merged {
		state = "merged"
	} else if r.Draft {
		state += " draft"
	}
	fmt.Fprintf(out, "GitHub %s#%d · %s · base tip %s\n", r.Repo, r.Number, state, r.Base)
	if r.BaseGap != "" {
		fmt.Fprintln(out, "Base checks · "+strings.ReplaceAll(r.BaseGap, "_", " "))
	}
	for _, job := range r.Changes {
		fmt.Fprintf(out, "%s · %s → %s · %s\n", job.Name, job.Base, job.Head, strings.ReplaceAll(job.Change, "_", " "))
		if job.BaseURL != "" {
			fmt.Fprintln(out, "  Base", job.BaseURL)
		}
		if job.HeadURL != "" {
			fmt.Fprintln(out, "  Head", job.HeadURL)
		}
	}
}

// Always resolve the current record over the configured daemon socket.
// A delivery is only a revision floor. It never supplies the decision.
func verifyHandoff(client *http.Client, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("integrity verify", flag.ContinueOnError)
	path := flags.String("policy", "", "absolute receiver-controlled policy file")
	worktree := flags.String("worktree", "", "expected worktree ID")
	id := flags.String("session", "", "exact session ID")
	head := flags.String("head", "", "expected full commit ID")
	minimum := flags.Int("min-revision", 1, "lowest acceptable record revision")
	github := flags.String("github", "", "expected GitHub owner/repository")
	pull := pullFlag(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*path) || *worktree == "" || !project.ValidSession(*id) || *head == "" || *minimum < 1 {
		return errors.New("expected --policy, --worktree, --session, --head and an optional positive --min-revision")
	}
	if (*github != "") != (*pull != 0) {
		return errors.New("use --github and --pr together for pull request verification")
	}
	local := *client
	local.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	code, body, err := sessionRequest(&local, sessionOutcomesURL(*id))
	if err != nil {
		return errors.New("session outcomes unavailable")
	}
	if code != http.StatusOK {
		return fmt.Errorf("session outcomes returned HTTP %d", code)
	}
	result, err := project.VerifyCurrent([]byte(body), *path, *worktree, *id, *head, *minimum)
	if err != nil {
		return err
	}
	if *pull == 0 {
		return json.NewEncoder(out).Encode(result)
	}
	pr, err := project.BindPull(context.Background(), *github, *pull, result)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		project.Handoff
		Pull project.PullRequest `json:"github_pull_request"`
	}{result, pr})
}

// Scope by canonical checkout as well as repository label. Only aggregate
// retained counts. A failed tool call is not an integrity verdict.
func projectHistory(ctx context.Context, client *http.Client, root string, limit int) *historyReport {
	h := &historyReport{Sessions: []sessionSummary{}, ByHarness: map[string]harnessCounts{}, ByProvider: map[string]harnessCounts{}, ByMonth: map[string]map[string]harnessCounts{}}
	code, body, err := sessionRequest(client, "http://unix/sessions?limit=128&repo="+url.QueryEscape(filepath.Base(root)))
	var rows []sessionRow
	if err != nil || code != http.StatusOK || json.Unmarshal([]byte(body), &rows) != nil {
		h.Partial = true
		return h
	}
	h.Partial = len(rows) >= 128
	for _, row := range rows {
		if row.ID == "" || row.ID == "." || row.ID == ".." || strings.ContainsAny(row.ID, "/\\") || filepath.Clean(row.Workspace) != root {
			continue
		}
		if len(h.Sessions) >= limit || ctx.Err() != nil {
			h.Partial = true
			break
		}
		s := sessionSummary{ID: sessionReference(row.ID), Harness: historyHarness(row.Harness), Started: row.StartedAt, Decision: "unverified"}
		code, body, err := sessionRequest(client, sessionReportURL(row.ID, "json"))
		if err != nil || code != http.StatusOK || !summarizeSession([]byte(body), row, &s) {
			s.Partial = true
		}
		h.add(s)
	}
	return h
}

func (h *historyReport) add(s sessionSummary) {
	month := s.Started.UTC().Format("2006-01")
	if s.Started.IsZero() {
		s.Partial = true
		month = "unknown"
	}
	if h.ByMonth[month] == nil {
		h.ByMonth[month] = map[string]harnessCounts{}
	}
	h.Partial = h.Partial || s.Partial
	if s.Provider == "" {
		s.Provider = "unknown"
	}
	add := func(group map[string]harnessCounts, key string) {
		stats := group[key]
		stats.Sessions++
		stats.Calls += s.Calls
		stats.Errors += s.Errors
		if s.Partial {
			stats.Partial++
		}
		switch s.Decision {
		case "verified":
			stats.Verified++
		case "review":
			stats.Review++
		default:
			stats.Unverified++
		}
		group[key] = stats
	}
	add(h.ByHarness, s.Harness)
	add(h.ByProvider, s.Provider)
	add(h.ByMonth[month], s.Provider)
	h.Sessions = append(h.Sessions, s)
}

func sessionReference(id string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(id)))[:16]
}

func historyHarness(harness string) string {
	if slices.Contains([]string{"claude", "codex", "opencode", "cursor", "hermes", "openclaw", "antigravity"}, harness) {
		return harness
	}
	return "other"
}

type sessionEvidence struct {
	Models []struct {
		Model string `json:"model"`
		Calls int    `json:"calls"`
	} `json:"models"`
	Session    sessionRow `json:"session"`
	Provider   string     `json:"model_provider"`
	ModelCalls int        `json:"model_calls"`
	Calls      int        `json:"tool_calls"`
	Tools      []struct {
		Errors int `json:"errors"`
		Count  int `json:"count"`
	} `json:"tools"`
	Evidence struct {
		Events struct {
			Available bool `json:"available"`
			AtLimit   bool `json:"at_limit"`
		} `json:"events"`
	} `json:"evidence"`
	Integrity *struct {
		Version int              `json:"schema_version"`
		Partial bool             `json:"partial"`
		Records []project.Record `json:"records"`
	} `json:"project_integrity"`
}

func (x *sessionEvidence) decode(body []byte, row sessionRow) bool {
	return json.Unmarshal(body, x) == nil && x.Session.ID == row.ID && x.Session.Workspace == row.Workspace && x.Session.Harness == row.Harness
}

func summarizeSession(body []byte, row sessionRow, s *sessionSummary) bool {
	var x sessionEvidence
	if !x.decode(body, row) || x.Calls < 0 || x.Calls > 1<<30 {
		return false
	}
	total, failures := 0, 0
	for _, t := range x.Tools {
		if t.Count < 0 || t.Errors < 0 || t.Errors > t.Count || t.Count > x.Calls-total {
			return false
		}
		total += t.Count
		failures += t.Errors
	}
	s.Calls, s.Errors = x.Calls, failures
	s.Partial = !x.Evidence.Events.Available || x.Evidence.Events.AtLimit
	if !s.Partial && x.ModelCalls > 0 {
		s.Provider = x.Provider
	}
	if total != x.Calls {
		s.Partial = true
	}
	if p := x.Integrity; p != nil && p.Version == 1 && len(p.Records) == 1 {
		r := p.Records[0]
		s.Partial = s.Partial || p.Partial || len(r.Gaps) > 0 || r.Candidate.ID == "" || r.Decision != "verified" && r.Decision != "review"
		if r.Decision == "verified" && (len(r.Checks) == 0 || len(r.Reasons) != 0 || r.Candidate.Kind != "commit") {
			s.Partial = true
		}
		for _, check := range r.Checks {
			if check.Source != "trusted_ci" || check.Freshness != "current" || check.Expires == nil || !check.Expires.After(time.Now()) || r.Decision == "verified" && check.Result != "passed" {
				s.Partial = true
			}
		}
		if r.Decision == "review" || r.Decision == "verified" && !s.Partial {
			s.Decision = r.Decision
		}
	} else {
		s.Partial = true
	}
	return true
}
