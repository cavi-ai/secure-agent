package integrity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PullRequest contains only the owner-selected repository and immutable
// revision IDs. Branch names, titles and fork URLs are not evidence sources.
type PullRequest struct {
	Repo   string `json:"repository"`
	Number int    `json:"number"`
	Base   string `json:"base_sha"`
	Head   string `json:"head_sha"`
	State  string `json:"state"`
	Draft  bool   `json:"draft"`
	Merged bool   `json:"merged"`
}

type PullReview struct {
	PullRequest
	Checked time.Time   `json:"checked_at"`
	BaseGap string      `json:"base_gap,omitempty"`
	Changes []JobChange `json:"jobs"`
}

type JobChange struct {
	Name    string `json:"name"`
	Base    string `json:"base_result"`
	Head    string `json:"head_result"`
	Change  string `json:"change"`
	BaseURL string `json:"base_url,omitempty"`
	HeadURL string `json:"head_url,omitempty"`
}

func readPull(ctx context.Context, repo string, number int) (PullRequest, error) {
	if !repoName.MatchString(repo) || number < 1 {
		return PullRequest{}, errors.New("expected a GitHub owner/repository and positive pull request number")
	}
	body, gap := readHosted(ctx, fmt.Sprintf("https://api.github.com/repos/%s/pulls/%d", repo, number))
	if gap != "" {
		return PullRequest{}, fmt.Errorf("GitHub pull request unavailable (%s)", gap)
	}
	return parsePull(body, repo, number)
}

func parsePull(body []byte, repo string, number int) (PullRequest, error) {
	var data struct {
		Number        int
		State         string
		Merged, Draft *bool
		Base          struct {
			SHA  string
			Repo struct {
				Name string `json:"full_name"`
			}
		}
		Head struct{ SHA string }
	}
	if json.Unmarshal(body, &data) != nil || data.Number != number || !strings.EqualFold(data.Base.Repo.Name, repo) ||
		data.Draft == nil || data.Merged == nil || (data.State != "open" && data.State != "closed") ||
		(data.State == "open" && *data.Merged) || !commitID.MatchString(data.Base.SHA) || !commitID.MatchString(data.Head.SHA) {
		return PullRequest{}, errors.New("GitHub returned an incomplete or mismatched pull request")
	}
	return PullRequest{Repo: repo, Number: number, Base: data.Base.SHA, Head: data.Head.SHA, State: data.State, Draft: *data.Draft, Merged: *data.Merged}, nil
}

func (pr PullRequest) eligible(head string) error {
	if pr.Head != head {
		return errors.New("GitHub pull request head differs from the expected commit")
	}
	if pr.State != "open" || pr.Draft || pr.Merged {
		return errors.New("GitHub handoff requires an open, non-draft pull request")
	}
	return nil
}

// BindPull adds a live constraint to an already verified handoff.
func BindPull(ctx context.Context, repo string, number int, verified Handoff) (PullRequest, error) {
	pr, err := readPull(ctx, repo, number)
	if err != nil {
		return PullRequest{}, err
	}
	if err := pr.eligible(verified.Candidate); err != nil {
		return PullRequest{}, err
	}
	if !time.Now().Before(verified.Expires) {
		return PullRequest{}, errors.New("handoff expired while checking GitHub")
	}
	return pr, nil
}

func githubJobLink(repo, raw string, id int64) string {
	prefix := "https://github.com/" + repo + "/actions/runs/"
	if len(raw) <= len(prefix) || !strings.EqualFold(raw[:len(prefix)], prefix) {
		return ""
	}
	run, job, ok := strings.Cut(raw[len(prefix):], "/job/")
	n, err := strconv.ParseUint(run, 10, 64)
	if !ok || err != nil || n == 0 || run != strconv.FormatUint(n, 10) || id <= 0 || job != strconv.FormatInt(id, 10) {
		return ""
	}
	return prefix + run + "/job/" + job
}

// Only compare decisive outcomes. Neither a skip nor an unavailable run
// establishes whether a failure was already present.
func jobChange(base, head string) string {
	switch {
	case base == "passed" && head == "failed":
		return "new_failure"
	case base == "failed" && head == "failed":
		return "failed_on_both"
	case base == "failed" && head == "passed":
		return "now_passing"
	case base == "passed" && head == "passed":
		return "passed_on_both"
	default:
		return "inconclusive"
	}
}

func (r *PullReview) compare(p Provider, base, head *Hosted) {
	r.BaseGap = base.Gap
	baseOK := base.Gap == "" && base.matches(&p, Snapshot{Head: r.Base})
	headOK := head.Gap == "" && head.matches(&p, Snapshot{Head: r.Head})
	for i, name := range p.Jobs {
		change := JobChange{Name: name, Base: "unavailable", Head: "unavailable"}
		// Provider.jobs emits exactly one entry per selected name, in order,
		// or a gap. Do not consume partial results preceding a parse error.
		if baseOK {
			change.Base, change.BaseURL = base.Jobs[i].Result, base.Jobs[i].link
		}
		if headOK {
			change.Head, change.HeadURL = head.Jobs[i].Result, head.Jobs[i].link
		}
		change.Change = jobChange(change.Base, change.Head)
		r.Changes = append(r.Changes, change)
	}
}

func InspectPull(ctx context.Context, p Policy, number int) (IntegrityRecord, PullReview, error) {
	if !p.Observe || p.CI == nil || p.CI.Kind != "github" || !p.CI.valid() {
		return IntegrityRecord{}, PullReview{}, errors.New("pull request review requires GitHub and named checks")
	}
	pr, err := readPull(ctx, p.CI.Repo, number)
	if err != nil {
		return IntegrityRecord{}, PullReview{}, err
	}
	review := PullReview{PullRequest: pr}
	record, err := inspect(ctx, p, pr.Base, &review)
	if err != nil {
		return IntegrityRecord{}, PullReview{}, err
	}
	return record, review, nil
}

func stopRequests(gap string) bool {
	return gap == "ci_http_401" || gap == "ci_http_403" || gap == "ci_http_429"
}

func (r *PullReview) collect(ctx context.Context, p Provider, head *Hosted) error {
	if stopRequests(head.Gap) {
		return fmt.Errorf("GitHub checks unavailable (%s)", head.Gap)
	}
	base := p.fetch(ctx, Snapshot{Head: r.Base}, time.Now().UTC())
	if stopRequests(base.Gap) {
		return fmt.Errorf("GitHub base checks unavailable (%s)", base.Gap)
	}
	latest, err := readPull(ctx, r.Repo, r.Number)
	if err != nil {
		return err
	}
	if latest != r.PullRequest {
		return errors.New("GitHub pull request changed while reading checks")
	}
	r.Checked = time.Now().UTC()
	r.compare(p, base, head)
	return nil
}
