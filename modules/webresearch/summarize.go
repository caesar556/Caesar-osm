package webresearch

import (
	"fmt"
	"strings"
)

func SummarizeForPrompt(correlations []Correlation, findings []Finding, maxItems int) string {
	if len(correlations) == 0 {
		return ""
	}
	if maxItems <= 0 {
		maxItems = 5
	}
	findingByID := map[string]Finding{}
	for _, f := range findings {
		findingByID[f.ID] = f
	}
	var b strings.Builder
	b.WriteString("[Web research context (public sources, not target-validated)]\n")
	b.WriteString("Applicability assessment only. Never treat version match as confirmed vulnerability/exploitability.\n")
	n := 0
	for _, c := range correlations {
		if n >= maxItems {
			break
		}
		f := findingByID[c.FindingID]
		label := f.Technology
		if label == "" && len(f.CVEs) > 0 {
			label = strings.Join(f.CVEs, ",")
		}
		if label == "" {
			label = c.ObservedTechnology
		}
		state := string(c.Applicability.State)
		if state == "" {
			state = string(c.Status)
		}
		fmt.Fprintf(&b, "- %s [%s conf=%.2f]\n", label, state, c.Confidence)
		if len(c.Applicability.AffectedRanges) > 0 {
			fmt.Fprintf(&b, "  affected: %s\n", formatRanges(c.Applicability.AffectedRanges))
		} else if len(f.AffectedVersions) > 0 {
			fmt.Fprintf(&b, "  affected: %s\n", strings.Join(f.AffectedVersions, ", "))
		}
		if len(c.Applicability.FixedVersions) > 0 {
			fmt.Fprintf(&b, "  fixed: %s\n", strings.Join(c.Applicability.FixedVersions, ", "))
		}
		if len(c.Applicability.KnownTargetEvidence) > 0 {
			fmt.Fprintf(&b, "  known_target_evidence: %s\n", strings.Join(limitStrings(c.Applicability.KnownTargetEvidence, 6), "; "))
		}
		if len(c.Applicability.RequiredPrerequisites) > 0 {
			fmt.Fprintf(&b, "  required_prerequisites: %s\n", strings.Join(limitStrings(c.Applicability.RequiredPrerequisites, 6), "; "))
		}
		if len(c.Applicability.MissingEvidence) > 0 {
			fmt.Fprintf(&b, "  missing_evidence: %s\n", strings.Join(limitStrings(c.Applicability.MissingEvidence, 6), "; "))
		}
		if len(c.Applicability.Conflicts) > 0 {
			fmt.Fprintf(&b, "  conflicts: %s\n", strings.Join(limitStrings(c.Applicability.Conflicts, 3), "; "))
		}
		if c.Rationale != "" {
			fmt.Fprintf(&b, "  reasoning: %s\n", c.Rationale)
		}
		if c.NextStep != "" {
			fmt.Fprintf(&b, "  next_safe_step: %s\n", c.NextStep)
		}
		if f.URL != "" {
			fmt.Fprintf(&b, "  source: %s\n", f.URL)
		}
		n++
	}
	return strings.TrimSpace(b.String())
}

func formatRanges(rs []VersionConstraint) string {
	out := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.Raw != "" {
			out = append(out, r.Raw)
			continue
		}
		if r.Introduced != "" || r.Fixed != "" || r.LastAffected != "" {
			out = append(out, fmt.Sprintf("introduced=%s fixed=%s last_affected=%s", r.Introduced, r.Fixed, r.LastAffected))
		}
	}
	out = uniqueSorted(out)
	return strings.Join(out, "; ")
}
