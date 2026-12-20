package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"time"
)

// Provider comes only from the owner's policy or CLI, never a Git remote.
type Provider struct {
	Kind   string   `json:"kind"`
	Repo   string   `json:"repo"`
	Origin string   `json:"origin,omitempty"`
	Jobs   []string `json:"jobs"`
}
type Job struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	RunID  int64  `json:"run_id,omitempty"`
	// Only explicit CLI pull request reviews expose repository links.
	link string
}
type Hosted struct {
	Scope    string    `json:"scope"`
	Provider string    `json:"provider"`
	Head     string    `json:"head"`
	Checked  time.Time `json:"checked_at"`
	Jobs     []Job     `json:"jobs"`
	Gap      string    `json:"gap,omitempty"`
}

var repoName = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,99}/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,99}$`)
var jobName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _./(),:+@=-]{0,119}$`)

func (p Provider) valid() bool {
	if !repoName.MatchString(p.Repo) || len(p.Jobs) == 0 || len(p.Jobs) > 32 {
		return false
	}
	for i, j := range p.Jobs {
		if !jobName.MatchString(j) || slices.Contains(p.Jobs[:i], j) {
			return false
		}
	}
	if p.Kind == "github" {
		return p.Origin == ""
	}
	u, err := url.Parse(p.Origin)
	return p.Kind == "forgejo" && err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && p.Origin == "https://"+u.Host
}

func (p Provider) scope() string {
	b, _ := json.Marshal(p)
	return digest(string(b))
}

func (p Provider) fetch(ctx context.Context, s Snapshot, now time.Time) *Hosted {
	h := &Hosted{Scope: p.scope(), Provider: p.Kind, Head: s.Head, Checked: now, Jobs: []Job{}}
	if !s.clean() || !commitID.MatchString(s.Head) {
		h.Gap = "ci_subject_unavailable"
		return h
	}
	if !p.valid() {
		h.Gap = "ci_invalid_policy"
		return h
	}
	path := "/repos/" + p.Repo + "/commits/" + s.Head
	endpoint := "https://api.github.com" + path + "/check-runs?per_page=100&filter=latest"
	if p.Kind == "forgejo" {
		endpoint = p.Origin + "/api/v1" + path + "/status?limit=100"
	}
	b, gap := readHosted(ctx, endpoint)
	if gap != "" {
		h.Gap = gap
		return h
	}
	h.Jobs, h.Gap = p.jobs(b, s.Head)
	return h
}

func readHosted(ctx context.Context, endpoint string) ([]byte, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "ci_invalid_policy"
	}
	req.Header.Set("Accept", "application/json")
	client := http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "ci_timeout"
		}
		return nil, "ci_unavailable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "ci_http_" + strconv.Itoa(resp.StatusCode)
	}
	const maxBody = 4 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		return nil, "ci_incomplete"
	}
	return b, ""
}

// Do not use a repository-wide aggregate or select between duplicate names.
func (p Provider) jobs(b []byte, head string) ([]Job, string) {
	type entry struct {
		ID         int64  `json:"id"`
		Head       string `json:"head_sha"`
		Name       string `json:"name"`
		Context    string `json:"context"`
		Status     string `json:"status"`
		Conclusion string `json:"conclusion"`
		Link       string `json:"html_url"`
		App        struct {
			ID int64 `json:"id"`
		} `json:"app"`
	}
	var data struct {
		SHA      string  `json:"sha"`
		Count    *int    `json:"total_count"`
		Runs     []entry `json:"check_runs"`
		Statuses []entry `json:"statuses"`
	}
	out := []Job{}
	if json.Unmarshal(b, &data) != nil || data.Count == nil {
		return out, "ci_incomplete"
	}
	runs := data.Runs
	if p.Kind == "forgejo" {
		if data.SHA != head {
			return out, "ci_wrong_revision"
		}
		runs = data.Statuses
	}
	if *data.Count != len(runs) {
		return out, "ci_incomplete"
	}
	for _, name := range p.Jobs {
		job := Job{Name: name, Result: "missing"}
		for _, run := range runs {
			state := run.Status
			if p.Kind == "github" {
				if run.Name != name {
					continue
				}
				if run.Head != head || run.App.ID != 15368 {
					return out, "ci_identity_mismatch"
				}
				job.link = githubJobLink(p.Repo, run.Link, run.ID)
				state = "pending"
				if run.Status == "completed" {
					state = run.Conclusion
				}
			} else if run.Context != name {
				continue
			}
			if run.ID <= 0 || job.RunID != 0 {
				return out, "ci_ambiguous"
			}
			job.RunID = run.ID
			switch state {
			case "success":
				job.Result = "passed"
			case "failure", "error", "timed_out", "action_required":
				job.Result = "failed"
			case "skipped", "cancelled", "canceled", "neutral":
				job.Result = "skipped"
			default:
				job.Result = "incomplete"
			}
		}
		out = append(out, job)
	}
	return out, ""
}

func (h *Hosted) matches(p *Provider, s Snapshot) bool {
	return h != nil && p != nil && h.Scope == p.scope() && h.Provider == p.Kind && h.Head == s.Head && (s.clean() == (h.Gap != "ci_subject_unavailable")) &&
		(h.Gap != "" || len(h.Jobs) == len(p.Jobs) && slices.EqualFunc(h.Jobs, p.Jobs, func(j Job, name string) bool { return name == j.Name }))
}

func (r *IntegrityRecord) observeJobs(p Policy, state State, now time.Time) {
	if p.CI == nil {
		r.Gaps = append(r.Gaps, "ci_not_configured")
		return
	}
	h := state.Hosted
	if !h.matches(p.CI, state.Current) || h.Checked.After(now) {
		r.Gaps = append(r.Gaps, "ci_stale")
		return
	}
	r.Hosted = h
	if now.Sub(h.Checked) >= 2*time.Minute {
		r.Gaps = append(r.Gaps, "ci_stale")
	}
	if h.Gap != "" {
		r.Gaps = append(r.Gaps, h.Gap)
		return
	}
	for _, job := range h.Jobs {
		code := "ci_" + job.Result
		switch job.Result {
		case "passed":
		case "failed", "skipped":
			if !slices.Contains(r.Reasons, code) {
				r.Reasons = append(r.Reasons, code)
			}
		default:
			if !slices.Contains(r.Gaps, code) {
				r.Gaps = append(r.Gaps, code)
			}
		}
	}
	// Hosted jobs do not carry a signed test manifest. Preserve the v1
	// verified decision exclusively for independently signed test receipts.
	if len(r.Gaps) == 0 {
		r.Gaps = append(r.Gaps, "job_results_only")
	}
}
