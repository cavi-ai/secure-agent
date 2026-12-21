// Package report renders session reports and the plain-language wording and
// actions of findings from model values.
package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
)

const (
	mdFilesShown    = 25
	mdTimelineShown = 100
)

func writeAttemptReports(b *strings.Builder, reports []integrity.AttemptReport, indent string) {
	for _, r := range reports {
		label := "Reported"
		if r.Correction {
			label = "Correction"
		}
		fmt.Fprintf(b, "%s- %s · %d passed, %d failed, %d skipped · %s · %s\n", indent, label, r.Passed, r.Failed, r.Skipped, mdText(r.Assessment), r.At.UTC().Format(time.RFC3339))
	}
}

// SessionMarkdown renders a SessionReport as markdown for a PR body or
// a ticket: a title line, a summary, then one section per list. Empty
// sections read "none". Times are daemon-local.
func SessionMarkdown(rep store.SessionReport) string {
	var b strings.Builder
	eventsAvailable := rep.Evidence == nil || rep.Evidence.Events.Available
	flagsAvailable := rep.Evidence == nil || rep.Evidence.Flags.Available
	sess := rep.Session
	where := sess.Repo
	switch {
	case where != "" && sess.Branch != "":
		where += "@" + sess.Branch
	case where == "":
		where = sess.Workspace
	}
	if where == "" {
		where = "(no workspace)"
	}
	ended := "live"
	if sess.EndedAt != nil {
		ended = sess.EndedAt.Local().Format("2006-01-02 15:04")
		if sess.EndedAt.Local().Format("2006-01-02") == sess.StartedAt.Local().Format("2006-01-02") {
			ended = sess.EndedAt.Local().Format("15:04")
		}
	}
	fmt.Fprintf(&b, "# %s · %s — %s → %s (%s)\n", mdText(orDash(sess.Harness)), mdText(where),
		sess.StartedAt.Local().Format("2006-01-02 15:04"), ended, fmtSeconds(rep.DurationS))
	fmt.Fprintf(&b, "Session %s · %s · identity: %s\n", mdCode(sess.ID), mdText(orDash(sess.Status)), mdText(orDash(sess.Confidence)))
	if p := rep.Integrity; p != nil {
		b.WriteString("\n## Project integrity\n")
		if p.Partial {
			b.WriteString("\nEvidence incomplete.\n")
		}
		for _, r := range p.Records {
			fmt.Fprintf(&b, "\n%s · %s · %s · revision %d\n", mdCode(r.Project), mdCode(r.Candidate.ID), mdText(r.Decision), r.Revision)
			if r.Assurance != "" {
				fmt.Fprintf(&b, "- Evidence · %s\n", mdText(strings.ReplaceAll(r.Assurance, "_", " ")))
			}
			for _, reason := range append(append([]string{}, r.Reasons...), r.Gaps...) {
				fmt.Fprintf(&b, "- %s\n", mdText(strings.ReplaceAll(reason, "_", " ")))
			}
			if r.Advisory != "" {
				fmt.Fprintf(&b, "- Final message · %s · no run identified\n", mdText(strings.ReplaceAll(r.Advisory, "_", " ")))
			}
			if h := r.Hosted; h != nil {
				for _, j := range h.Jobs {
					fmt.Fprintf(&b, "- %s · %s · %s · %s\n", mdText(h.Provider), mdCode(j.Name), mdText(j.Result), h.Checked.UTC().Format(time.RFC3339))
				}
			}
			for _, s := range r.Signals {
				location := s.Side
				if s.Line > 0 {
					location += fmt.Sprintf(" line %d", s.Line)
				}
				fmt.Fprintf(&b, "- %s (%d) · %s · %s\n", mdText(strings.ReplaceAll(s.Kind, "_", " ")), s.Count, mdCode(s.FileID), mdText(location))
			}
			for _, c := range r.Checks {
				fmt.Fprintf(&b, "- %s · %s · %d/%d passed, %d failed, %d skipped · run %s attempt %d · claim %s\n", mdCode(c.ID), mdText(c.Result), c.Passed, c.Required, c.Failed, c.Skipped, mdCode(c.Run), c.Attempt, mdText(c.Claim))
				writeAttemptReports(&b, c.Reports, "  ")
				for _, a := range c.Previous {
					fmt.Fprintf(&b, "  - Earlier run %s attempt %d · %s · %d passed, %d failed, %d skipped · %s\n", mdCode(a.Run), a.Attempt, mdText(a.Result), a.Passed, a.Failed, a.Skipped, a.Finished.UTC().Format(time.RFC3339))
					writeAttemptReports(&b, a.Reports, "    ")
				}
				if c.Omitted > 0 {
					fmt.Fprintf(&b, "  - %d older attempts omitted\n", c.Omitted)
				}
			}
		}
	}

	toolErrors := 0
	for _, t := range rep.Tools {
		toolErrors += t.Errors
	}
	b.WriteString("\n## Summary\n")
	if eventsAvailable {
		fmt.Fprintf(&b, "- Turns %d · tool calls %d (%d errors) · model calls %d · tokens %d in / %d out · cost %s",
			rep.Turns, rep.ToolCalls, toolErrors, rep.ModelCalls, rep.TokensIn, rep.TokensOut, fmtUSD(rep.CostUSD))
		if rep.Unpriced > 0 {
			fmt.Fprintf(&b, " (%d unpriced)", rep.Unpriced)
		}
		b.WriteString("\n")
	} else {
		b.WriteString("- Activity totals unavailable; usage, spend, files, connections, guard decisions, and secret hits are unknown.\n")
	}
	findings := "unknown"
	if flagsAvailable {
		findings = strconv.Itoa(len(rep.Flags))
	}
	if eventsAvailable {
		fmt.Fprintf(&b, "- Files touched %s · hosts contacted %s · guard decisions %d · findings %s · secret hits %d\n",
			countOrMore(len(rep.Files), store.ReportTopN), countOrMore(len(rep.Hosts), store.ReportTopN),
			len(rep.Guard), findings, len(rep.SecretHits))
	} else {
		fmt.Fprintf(&b, "- Findings %s\n", findings)
	}

	b.WriteString("\n## Evidence and limits\n")
	b.WriteString("Recorded history only; unobserved or expired evidence is not proof of inactivity. This export does not establish task completion.\n")
	if rep.Evidence == nil {
		b.WriteString("Source availability was not recorded; completeness is unknown.\n")
	} else {
		for _, source := range []struct {
			label    string
			evidence store.ReportSourceEvidence
		}{
			{"Activity", rep.Evidence.Events}, {"Findings", rep.Evidence.Flags}, {"Review decisions", rep.Evidence.Reviews},
			{"Incidents", rep.Evidence.Incidents}, {"Resource interventions", rep.Evidence.Interventions},
		} {
			if !source.evidence.Available {
				fmt.Fprintf(&b, "- %s unavailable; missing history remains unknown.\n", source.label)
			}
			if source.evidence.AtLimit {
				fmt.Fprintf(&b, "- %s reached the export limit of %d rows; more history may be omitted.\n", source.label, source.evidence.Limit)
			}
		}
	}

	b.WriteString("\n## Review decisions\n")
	if rep.Evidence != nil && !rep.Evidence.Reviews.Available {
		b.WriteString("Review decision history unavailable; saved decisions are unknown.\n")
	} else if len(rep.Reviews) == 0 {
		b.WriteString("none recorded\n")
	}
	for _, review := range rep.Reviews {
		fmt.Fprintf(&b, "- Review %s · revision %d · review: %s · risk: %s · control: %s · residual risk: %s\n",
			mdCode(review.ID), review.Revision, mdText(review.ReviewState), mdText(review.Assessment.Risk), mdText(review.Assessment.Control), mdText(review.Assessment.ResidualRisk))
		if !review.EvidenceAvailable {
			b.WriteString("  - Source evidence unavailable; the retained review is historical.\n")
		} else if !review.EvidenceFlagAvailable {
			b.WriteString("  - Assessment source evidence unavailable; the retained assessment cannot be rechecked.\n")
		}
		if decision := review.Decision; decision != nil {
			fmt.Fprintf(&b, "  - Latest saved decision: %s · revision %d · %s\n", mdText(decision.Action), decision.Revision, decision.At.UTC().Format(time.RFC3339Nano))
			if decision.Revision != review.Revision {
				b.WriteString("  - This decision applies to an earlier revision; it does not cover the current evidence.\n")
			}
			for _, id := range decision.ScopeIDs {
				fmt.Fprintf(&b, "  - Saved scope %s; current permission is not established by this export.\n", mdCode(id))
			}
		}
	}
	if len(rep.Reviews) > 0 {
		b.WriteString("Review and reported closure do not verify mitigation.\n")
	}

	b.WriteString("\n## Incident remediation\n")
	if !rep.IncidentsAvailable {
		b.WriteString("Incident remediation history unavailable; reported work is unknown.\n")
	}
	for _, inc := range rep.Incidents {
		if inc.Remediation == nil {
			continue
		}
		for _, step := range inc.Remediation.Steps {
			status := "pending"
			if step.Status == "reported" {
				status = "reported completed"
			}
			fmt.Fprintf(&b, "- Incident %s · %s · %s · credential verification: unverified", mdCode(inc.ID), mdText(step.Item.Name), status)
			if step.ReportedAt != nil {
				fmt.Fprintf(&b, " · reported at %s", step.ReportedAt.UTC().Format(time.RFC3339Nano))
			}
			if step.NewerEvidence {
				b.WriteString(" · new evidence since this report; review again")
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("Step reports do not establish credential safety or incident resolution.\n")
	b.WriteString("\n## Models\n")
	if !eventsAvailable {
		b.WriteString("unavailable; activity history could not be read\n")
	} else if len(rep.Models) == 0 {
		b.WriteString("none\n")
	} else {
		b.WriteString("| model | calls | tokens in | tokens out | cost |\n|---|---:|---:|---:|---:|\n")
		for _, m := range rep.Models {
			cost := fmtUSD(m.CostUSD)
			switch {
			case m.Unpriced == m.Calls:
				cost = "unpriced"
			case m.Unpriced > 0:
				cost += fmt.Sprintf(" (%d unpriced)", m.Unpriced)
			}
			fmt.Fprintf(&b, "| %s | %d | %d | %d | %s |\n", mdCell(m.Model), m.Calls, m.TokensIn, m.TokensOut, cost)
		}
	}

	b.WriteString("\n## Tools\n")
	if !eventsAvailable {
		b.WriteString("unavailable; activity history could not be read\n")
	} else if len(rep.Tools) == 0 {
		b.WriteString("none\n")
	} else {
		b.WriteString("| tool | calls | errors | time |\n|---|---:|---:|---:|\n")
		for _, t := range rep.Tools {
			fmt.Fprintf(&b, "| %s | %d | %d | %s |\n", mdCell(t.Key), t.Count, t.Errors, fmtMs(t.DurationMs))
		}
	}

	b.WriteString("\n## Files touched\n")
	if eventsAvailable {
		writeCounts(&b, rep.Files, mdFilesShown, true)
	} else {
		b.WriteString("unavailable; activity history could not be read\n")
	}
	b.WriteString("\n## Network\n")
	if eventsAvailable {
		writeCounts(&b, rep.Hosts, len(rep.Hosts), false)
	} else {
		b.WriteString("unavailable; activity history could not be read\n")
	}

	b.WriteString("\n## Guard decisions\n")
	if !eventsAvailable {
		b.WriteString("unavailable; activity history could not be read\n")
	} else if len(rep.Guard) == 0 {
		b.WriteString("none\n")
	}
	for _, g := range rep.Guard {
		fmt.Fprintf(&b, "- %s %s %s\n", clock(g.TS), g.Kind, mdText(g.Label))
	}

	b.WriteString("\n## Findings\n")
	if !flagsAvailable {
		b.WriteString("unavailable; finding history could not be read\n")
	} else if len(rep.Flags) == 0 {
		b.WriteString("none\n")
	}
	for _, f := range rep.Flags {
		fmt.Fprintf(&b, "- severity %d · %s · %s\n", f.Severity, mdText(f.Rule), f.TS.Local().Format("2006-01-02 15:04:05"))
		a := model.AssessFinding(f)
		fmt.Fprintf(&b, "  - review: %s · control: %s · residual risk: %s\n  - %s\n", mdText(a.ReviewState), mdText(a.Control), mdText(a.ResidualRisk), mdText(a.Reason))
		for _, limit := range a.Limits {
			fmt.Fprintf(&b, "  - %s\n", mdText(limit))
		}
	}

	// Application and verification remain independent in exported history.
	b.WriteString("\n## Resource interventions\n")
	if !rep.InterventionsAvailable {
		b.WriteString("Intervention history unavailable; outcomes are unknown.\n")
	} else if len(rep.Interventions) == 0 {
		b.WriteString("none recorded\n")
	}
	for _, r := range rep.Interventions {
		fmt.Fprintf(&b, "- %s · application: %s · verification: %s · source: %s\n", mdText(r.Kind), mdText(r.Status), mdText(r.Verification), mdText(orDash(r.VerifiedBy)))
		if r.Error != "" {
			fmt.Fprintf(&b, "  - %s\n", mdText(r.Error))
		}
		for _, sample := range r.After {
			fmt.Fprintf(&b, "  - observed %s · captured family present: %t", sample.At.Format(time.RFC3339), sample.CapturedFamilyPresent)
			if sample.RSSBytes != nil {
				fmt.Fprintf(&b, " · RSS %d bytes", *sample.RSSBytes)
			}
			if sample.CPUPercent != nil {
				fmt.Fprintf(&b, " · CPU %.1f%%", *sample.CPUPercent)
			}
			if sample.HostCapacity != "" {
				fmt.Fprintf(&b, " · host capacity %s", mdText(sample.HostCapacity))
			}
			b.WriteString("\n")
		}
		for _, limit := range r.Limits {
			fmt.Fprintf(&b, "  - %s\n", mdText(limit))
		}
	}
	b.WriteString("\n## Secret hits\n")
	if !eventsAvailable {
		b.WriteString("unavailable; activity history could not be read\n")
	} else if len(rep.SecretHits) == 0 {
		b.WriteString("none\n")
	}
	for _, h := range rep.SecretHits {
		fmt.Fprintf(&b, "- %s · %s · %s\n", mdText(h.Label), mdText(orDash(h.Status)), clock(h.TS))
	}

	b.WriteString("\n## Timeline\n")
	if !eventsAvailable {
		b.WriteString("unavailable; activity history could not be read\n")
	} else if len(rep.Timeline) == 0 {
		b.WriteString("none\n")
	}
	shown := min(len(rep.Timeline), mdTimelineShown)
	for _, l := range rep.Timeline[:shown] {
		parts := []string{"-", clock(l.TS), l.Kind}
		if l.Label != "" {
			parts = append(parts, mdText(l.Label))
		}
		if l.Status != "" {
			parts = append(parts, mdText(l.Status))
		}
		if l.DurationMs > 0 {
			parts = append(parts, fmtMs(l.DurationMs))
		}
		b.WriteString(strings.Join(parts, " ") + "\n")
	}
	if more := rep.Events - shown; more > 0 {
		fmt.Fprintf(&b, "- … %d more\n", more)
	}
	return b.String()
}

// writeCounts renders a "- key × count" list of at most n rows, then a
// "… N more" line; code wraps keys (paths) in backticks.
func writeCounts(b *strings.Builder, rows []store.ReportCount, n int, code bool) {
	if len(rows) == 0 {
		b.WriteString("none\n")
		return
	}
	shown := min(len(rows), n)
	for _, r := range rows[:shown] {
		key := mdText(r.Key)
		if code {
			key = mdCode(r.Key)
		}
		fmt.Fprintf(b, "- %s × %d\n", key, r.Count)
	}
	if more := len(rows) - shown; more > 0 {
		fmt.Fprintf(b, "- … %d more\n", more)
	}
}

// fmtUSD renders dollars with two decimals and thousands separators; a
// non-zero amount under a cent reads "<$0.01" (the console's fmtUSD rule).
func fmtUSD(v float64) string {
	if v > 0 && v < 0.01 {
		return "<$0.01"
	}
	s := strconv.FormatFloat(v, 'f', 2, 64)
	whole, frac, _ := strings.Cut(s, ".")
	var g strings.Builder
	for i, c := range whole {
		if i > 0 && (len(whole)-i)%3 == 0 {
			g.WriteByte(',')
		}
		g.WriteRune(c)
	}
	return "$" + g.String() + "." + frac
}

// fmtSeconds renders a duration as "45s", "12m 5s" or "2h 3m".
func fmtSeconds(s int64) string {
	switch {
	case s <= 0:
		return "0s"
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm %ds", s/60, s%60)
	default:
		return fmt.Sprintf("%dh %dm", s/3600, s%3600/60)
	}
}

// fmtMs renders a call duration as "850ms", "1.5s" or a fmtSeconds value.
func fmtMs(ms int64) string {
	switch {
	case ms < 1000:
		return fmt.Sprintf("%dms", ms)
	case ms < 60000:
		return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + "s"
	default:
		return fmtSeconds(ms / 1000)
	}
}

// clock renders an RFC3339 stamp as local HH:MM:SS.
func clock(ts string) string {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return ts
	}
	return t.Local().Format("15:04:05")
}

func countOrMore(n, limit int) string {
	if n >= limit {
		return strconv.Itoa(limit) + "+"
	}
	return strconv.Itoa(n)
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// mdText flattens line breaks so a value cannot start a new markdown block.
func mdText(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// mdCell is mdText with table pipes escaped.
func mdCell(s string) string {
	return strings.ReplaceAll(mdText(s), "|", `\|`)
}

// mdCode wraps s in a code span, widening the fence when s holds a backtick.
func mdCode(s string) string {
	s = mdText(s)
	if strings.Contains(s, "`") {
		return "`` " + s + " ``"
	}
	return "`" + s + "`"
}
