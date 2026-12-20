package integrity

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Only an explicit, whole final answer can identify a run. Never retain text.
var assertion = regexp.MustCompile(`^All ([1-9][0-9]{0,6}) required tests (passed|failed) in ([A-Za-z0-9_.@-]{1,96}) run ([A-Za-z0-9_.@-]{1,96}) attempt ([1-9][0-9]{0,6})\.?$`)

type Claim struct {
	Advisory       string
	At             time.Time
	ID, Run        string
	Attempt, Count int
	Passed         bool
}

func ParseClaim(text string, at time.Time) (Claim, bool) {
	m := assertion.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil || at.IsZero() {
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

func compare(claims []Claim, c Check, r Receipt) string {
	result := "absent"
	var last time.Time
	for _, claim := range claims {
		if claim.ID != c.ID || claim.Run != r.Run || claim.Attempt != r.Attempt || claim.At.Before(last) {
			continue
		}
		result = "unclear"
		last = claim.At
		if claim.At.Before(r.Finished) || claim.Count != c.Required {
			continue
		}
		count := c.Passed
		if !claim.Passed {
			count = c.Failed
		}
		if count == c.Required {
			result = "supported"
		} else if c.Passed+c.Failed+c.Skipped > count {
			result = "contradicted"
		}
	}
	return result
}
