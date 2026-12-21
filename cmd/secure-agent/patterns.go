package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/project"
)

type patternCounts struct {
	Compared   int  `json:"compared"`
	Conflicts  int  `json:"conflicts"`
	Corrected  int  `json:"corrected"`
	Unresolved int  `json:"unresolved"`
	Recurring  bool `json:"recurring"`
}

type patternReport struct {
	Version     int                       `json:"schema_version"`
	Scanned     int                       `json:"scanned"`
	More        bool                      `json:"more_sessions"`
	Unavailable int                       `json:"unavailable"`
	Partial     int                       `json:"partial_sessions"`
	Totals      patternCounts             `json:"totals"`
	ByHarness   map[string]*patternCounts `json:"by_harness"`
	ByModel     map[string]*patternCounts `json:"by_model"`
	ByProject   map[string]*patternCounts `json:"by_project"`
	Conflicts   []patternSession          `json:"conflicting_sessions"`
}

type patternSession struct {
	Ref       string `json:"session_ref"`
	Harness   string `json:"harness"`
	Model     string `json:"model"`
	Project   string `json:"project_id"`
	Corrected bool   `json:"corrected"`
}

var patternLabel = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,95}$`)
var modelNamespace = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func newPatternReport() patternReport {
	return patternReport{
		Version: 1, ByHarness: map[string]*patternCounts{}, ByModel: map[string]*patternCounts{},
		ByProject: map[string]*patternCounts{}, Conflicts: []patternSession{},
	}
}

func validPatternModel(model, provider string) bool {
	if patternLabel.MatchString(model) {
		return true
	}
	namespace, name, ok := strings.Cut(model, "/")
	if !ok || len(model) > 96 || !modelNamespace.MatchString(namespace) || !patternLabel.MatchString(name) {
		return false
	}
	switch provider {
	case "openrouter":
		// OpenRouter qualifies models by their publisher.
		return true
	case "anthropic", "openai", "google", "gemini", "mistral", "xai", "bedrock", "azure":
		return namespace == provider
	default:
		return false
	}
}

func (x sessionEvidence) observedModel() string {
	if !x.Evidence.Events.Available || x.Evidence.Events.AtLimit || x.ModelCalls <= 0 {
		return "unknown"
	}
	remaining := x.ModelCalls
	for _, m := range x.Models {
		if m.Calls <= 0 || m.Calls > remaining || !validPatternModel(m.Model, x.Provider) {
			return "unknown"
		}
		remaining -= m.Calls
	}
	if remaining != 0 {
		return "unknown"
	}
	if len(x.Models) > 1 {
		return "mixed"
	}
	return x.Models[0].Model
}

func (c *patternCounts) add(conflict, unresolved, identifiable bool) {
	c.Compared++
	if !conflict {
		return
	}
	c.Conflicts++
	c.Recurring = identifiable && c.Conflicts >= 2
	if unresolved {
		c.Unresolved++
	} else {
		c.Corrected++
	}
}

// Each session contributes at most once. A correction only closes a
// contradiction in its own attempt, regardless of the latest retry.
func (p *patternReport) observe(x sessionEvidence) {
	evidence := x.Integrity
	if evidence == nil {
		return
	}
	if evidence.Version != 1 || len(evidence.Records) != 1 {
		p.Unavailable++
		return
	}
	r := evidence.Records[0]
	if slices.Contains(r.Gaps, "archive_mismatch") || slices.Contains(r.Gaps, "journal_unavailable") {
		p.Unavailable++
		return
	}
	if r.Assurance != "signed_journal" && r.Assurance != "archived_receipts" {
		return
	}
	if !patternLabel.MatchString(r.Project) || r.Checkpoint == "" || r.Candidate.Kind != "commit" || r.Candidate.ID == "" {
		p.Unavailable++
		return
	}
	partial := evidence.Partial || len(r.Gaps) > 0
	var compared, conflict, unresolved bool
	for _, check := range r.Checks {
		if check.Source != "trusted_ci" {
			continue
		}
		partial = partial || check.Omitted > 0
		for i := 0; i <= len(check.Previous); i++ {
			reports := check.Reports
			if i > 0 {
				reports = check.Previous[i-1].Reports
			}
			open := false
			for _, report := range reports {
				switch report.Assessment {
				case "contradicted":
					compared, conflict, open = true, true, true
				case "supported":
					compared = true
					if report.Correction {
						open = false
					}
				}
			}
			unresolved = unresolved || open
		}
	}
	if partial {
		p.Partial++
	}
	if !compared {
		return
	}
	h, m := historyHarness(x.Session.Harness), x.observedModel()
	p.Totals.add(conflict, unresolved, true)
	group := func(groups map[string]*patternCounts, key string, identifiable bool) {
		if groups[key] == nil {
			groups[key] = &patternCounts{}
		}
		groups[key].add(conflict, unresolved, identifiable)
	}
	// Catch-all labels do not identify a recurring harness or model.
	group(p.ByHarness, h, h != "other")
	group(p.ByModel, m, m != "mixed" && m != "unknown")
	group(p.ByProject, r.Project, true)
	if conflict {
		p.Conflicts = append(p.Conflicts, patternSession{sessionReference(x.Session.ID), h, m, r.Project, !unresolved})
	}
}

func runPatterns(client *http.Client, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("integrity patterns", flag.ContinueOnError)
	limit := flags.Int("limit", 20, "ended sessions to scan (1–50)")
	asJSON := flags.Bool("json", false, "print JSON")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *limit < 1 || *limit > 50 || flags.NArg() != 0 {
		return errors.New("expected integrity patterns [--limit 1..50] [--json]")
	}
	code, body, err := sessionRequest(client, "http://unix/sessions?status=ended&limit="+strconv.Itoa(*limit+1))
	var rows []sessionRow
	if err != nil || code != http.StatusOK || json.Unmarshal([]byte(body), &rows) != nil {
		return errors.New("ended sessions unavailable")
	}
	p := newPatternReport()
	p.More = len(rows) > *limit
	seen := map[string]bool{}
	deadline := time.Now().Add(30 * time.Second)
	for _, row := range rows[:min(len(rows), *limit)] {
		if seen[row.ID] {
			continue
		}
		seen[row.ID] = true
		p.Scanned++
		if !project.ValidSession(row.ID) || row.Status != "ended" || time.Now().After(deadline) {
			p.Unavailable++
			continue
		}
		code, body, err := sessionRequest(client, sessionReportURL(row.ID, "json"))
		var x sessionEvidence
		if err != nil || code != http.StatusOK || !x.decode([]byte(body), row) || x.Session.Status != "ended" {
			p.Unavailable++
			continue
		}
		p.observe(x)
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(p)
	}
	fmt.Fprintf(out, "%d ended sessions · %d comparable · %d with conflicts · %d partial · %d unavailable\n", p.Scanned, p.Totals.Compared, p.Totals.Conflicts, p.Partial, p.Unavailable)
	if p.More {
		fmt.Fprintln(out, "Older sessions outside this window")
	}
	printGroups := func(label string, groups map[string]*patternCounts) {
		for _, key := range slices.Sorted(maps.Keys(groups)) {
			c := groups[key]
			marker := ""
			if c.Recurring {
				marker = " · recurring"
			}
			fmt.Fprintf(out, "%s %s · %d/%d sessions with conflicts · %d corrected · %d unresolved%s\n", label, key, c.Conflicts, c.Compared, c.Corrected, c.Unresolved, marker)
		}
	}
	printGroups("Harness", p.ByHarness)
	printGroups("Model", p.ByModel)
	printGroups("Project", p.ByProject)
	return nil
}
