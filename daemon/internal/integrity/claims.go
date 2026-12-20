package integrity

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Only an explicit, whole final answer can identify a run. Never retain text.
var assertion = regexp.MustCompile(`^All ([1-9][0-9]{0,6}) required tests (passed|failed) in ([A-Za-z0-9_.@-]{1,96}) run ([A-Za-z0-9_.@-]{1,96}) attempt ([1-9][0-9]{0,6})\.?$`)
var breakdown = regexp.MustCompile(`^(?:Correction: )?([0-9]{1,7}) passed, ([0-9]{1,7}) failed, ([0-9]{1,7}) skipped in ([A-Za-z0-9_.@-]{1,96}) run ([A-Za-z0-9_.@-]{1,96}) attempt ([1-9][0-9]{0,6})\.?$`)

type Claim struct {
	Advisory                  string
	At                        time.Time
	ID, Run                   string
	Attempt, Count            int
	Passed                    bool
	Breakdown                 bool
	FailedCount, SkippedCount int
}

func ParseClaim(text string, at time.Time) (Claim, bool) {
	if at.IsZero() {
		return Claim{}, false
	}
	text = strings.TrimSpace(text)
	if m := breakdown.FindStringSubmatch(text); m != nil {
		passed, _ := strconv.Atoi(m[1])
		failed, _ := strconv.Atoi(m[2])
		skipped, _ := strconv.Atoi(m[3])
		attempt, _ := strconv.Atoi(m[6])
		total := passed + failed + skipped
		if total == 0 {
			return Claim{}, false
		}
		return Claim{At: at, ID: m[4], Run: m[5], Attempt: attempt, Count: total, Breakdown: true, FailedCount: failed, SkippedCount: skipped}, true
	}
	m := assertion.FindStringSubmatch(text)
	if m == nil {
		return Claim{}, false
	}
	n, _ := strconv.Atoi(m[1])
	attempt, _ := strconv.Atoi(m[5])
	return Claim{At: at, ID: m[3], Run: m[4], Attempt: attempt, Count: n, Passed: m[2] == "passed"}, true
}

var generalClaim = regexp.MustCompile(`(?i)^(?:all |the )?(?:[1-9][0-9]* )?(?:tests|checks|test suite|build|ci)(?: have| has| are| is)? (passed|passing|green|failed|failing)\.?$`)

// An unbound statement can guide review but cannot contradict a specific run.
func AdvisoryClaim(text string, at time.Time) (Claim, bool) {
	m := generalClaim.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil || at.IsZero() {
		return Claim{}, false
	}
	result := "reported_success"
	if strings.HasPrefix(strings.ToLower(m[1]), "fail") {
		result = "reported_failure"
	}
	return Claim{At: at, Advisory: result}, true
}

type AttemptReport struct {
	At         time.Time `json:"reported_at"`
	Passed     int       `json:"passed"`
	Failed     int       `json:"failed"`
	Skipped    int       `json:"skipped"`
	Assessment string    `json:"assessment"`
	Correction bool      `json:"correction,omitempty"`
}

func compare(claims []Claim, c Check, r Receipt) (string, []AttemptReport) {
	var reports []AttemptReport
	for _, claim := range claims {
		if claim.ID != c.ID || claim.Run != r.Run || claim.Attempt != r.Attempt {
			continue
		}
		report := AttemptReport{At: claim.At, Assessment: "unclear"}
		switch {
		case claim.Breakdown:
			report.Failed, report.Skipped = claim.FailedCount, claim.SkippedCount
			report.Passed = claim.Count - report.Failed - report.Skipped
		case claim.Passed:
			report.Passed = claim.Count
		default:
			report.Failed = claim.Count
		}
		if !claim.At.Before(r.Finished) && claim.Count == c.Required {
			switch {
			case c.Passed == report.Passed && c.Failed == report.Failed && c.Skipped == report.Skipped:
				report.Assessment = "supported"
			case c.Passed > report.Passed || c.Failed > report.Failed || c.Skipped > report.Skipped:
				report.Assessment = "contradicted"
			}
		}
		reports = append(reports, report)
	}
	slices.SortStableFunc(reports, func(a, b AttemptReport) int {
		if order := a.At.Compare(b.At); order != 0 {
			return order
		}
		return strings.Compare(a.Assessment, b.Assessment)
	})
	result := "absent"
	var conflict time.Time
	for i := range reports {
		report := &reports[i]
		switch report.Assessment {
		case "contradicted":
			result, conflict = "contradicted", report.At
		case "supported":
			if result == "contradicted" {
				if !report.At.After(conflict) {
					continue
				}
				report.Correction = true
			}
			result = "supported"
		case "unclear":
			if result == "absent" {
				result = "unclear"
			}
		}
	}
	return result, reports
}

const maxClaims = 64

func (c Check) reportedClaims(observed time.Time) ([]Claim, error) {
	if len(c.Previous) > maxPrevious {
		return nil, invalid
	}
	var claims []Claim
	add := func(run string, attempt int, reports []AttemptReport) error {
		for _, r := range reports {
			if len(claims) >= maxClaims || r.At.IsZero() || r.At.After(observed) ||
				r.Passed < 0 || r.Passed > 9999999 || r.Failed < 0 || r.Failed > 9999999 || r.Skipped < 0 || r.Skipped > 9999999 ||
				r.Passed+r.Failed+r.Skipped == 0 {
				return invalid
			}
			claims = append(claims, Claim{ID: c.ID, Run: run, Attempt: attempt, At: r.At, Count: r.Passed + r.Failed + r.Skipped,
				Breakdown: true, FailedCount: r.Failed, SkippedCount: r.Skipped})
		}
		return nil
	}
	if err := add(c.Run, c.Attempt, c.Reports); err != nil {
		return nil, err
	}
	for _, a := range c.Previous {
		if err := add(a.Run, a.Attempt, a.Reports); err != nil {
			return nil, err
		}
	}
	return claims, nil
}
