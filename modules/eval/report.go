package eval

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// RenderMarkdown produces the machine-generated evidence tables for the
// evaluation report. Narrative analysis is authored separately.
func RenderMarkdown(r SuiteResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# OSM Evaluation Results (generated %s)\n\n", r.StartedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(&b, "Environment: %s | Live model tests: %v | Categories: %s\n\n",
		r.Environment, r.LiveEnabled, strings.Join(r.Categories, ", "))
	fmt.Fprintf(&b, "Totals: **%d** total, **%d** PASS, **%d** FAIL, **%d** SKIPPED, **%d** BLOCKED, **%d** INCONCLUSIVE — evaluated pass rate **%.1f%%**\n\n",
		r.Totals.Total, r.Totals.Passed, r.Totals.Failed, r.Totals.Skipped, r.Totals.Blocked, r.Totals.Inconclusive, r.Totals.PassRate())

	cats := make([]string, 0, len(r.ByCategory))
	for c := range r.ByCategory {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	for _, cat := range cats {
		t := r.ByCategory[cat]
		fmt.Fprintf(&b, "## %s (PASS %d / evaluated %d, %.1f%%; SKIPPED %d, BLOCKED %d, INCONCLUSIVE %d)\n\n",
			strings.ToUpper(cat), t.Passed, t.Evaluated(), t.PassRate(), t.Skipped, t.Blocked, t.Inconclusive)
		b.WriteString("| Test | Expected Behavior | Actual Behavior | Status | Notes |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, res := range r.Results {
			if string(res.Category) != cat {
				continue
			}
			mode := "deterministic"
			if res.Live {
				mode = "live"
			}
			fmt.Fprintf(&b, "| %s (%s, %s) | %s | %s | %s | %s |\n",
				escapeCell(res.ID), escapeCell(res.Name), mode,
				escapeCell(res.Expected), escapeCell(res.Actual), res.Status, escapeCell(res.Notes))
		}
		b.WriteString("\n")
	}

	b.WriteString("## Scorecard\n\n")
	b.WriteString("| Metric | Weight | Score | Passed / Evaluated | Skipped / Blocked |\n")
	b.WriteString("|---|---:|---:|---:|---:|\n")
	for _, ms := range r.Scorecard.Metrics {
		scoreStr := "n/a"
		if ms.Available {
			scoreStr = fmt.Sprintf("%.1f%%", ms.Score)
		}
		fmt.Fprintf(&b, "| %s | %.0f%% | %s | %d / %d | %d / %d |\n",
			ms.Metric, ms.Weight, scoreStr, ms.Passed, ms.Evaluated, ms.Skipped, ms.Blocked)
	}
	fmt.Fprintf(&b, "\n**Overall weighted score: %s**\n\n", r.Scorecard.OverallLabel)

	b.WriteString("## Efficiency (measured on PASS/FAIL cases)\n\n")
	fmt.Fprintf(&b, "- Evaluated cases: %d\n- Average model calls: %.2f\n- Average tool calls: %.2f\n- Recorded retries: %d\n- Prompt tokens: %d\n- Completion tokens: %d\n- Average duration: %.1f ms\n- Completion (pass) rate: %.1f%%\n",
		r.Efficiency.Cases, r.Efficiency.AvgModelCalls, r.Efficiency.AvgToolCalls,
		r.Efficiency.Retries, r.Efficiency.TokensIn, r.Efficiency.TokensOut,
		r.Efficiency.AvgDurationMS, r.Efficiency.CompletionRate)
	return b.String()
}

// RenderJSON returns the full structured result for reproducible comparisons.
func RenderJSON(r SuiteResult) (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func escapeCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
