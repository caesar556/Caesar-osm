package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"caesar-osm/modules/webresearch"
)

// ResearchRecord summarizes a public research correlation for reporting.
type ResearchRecord struct {
	Title         string   `json:"title"`
	URL           string   `json:"url"`
	Status        string   `json:"status"`
	Applicability string   `json:"applicability,omitempty"`
	Confidence    float64  `json:"confidence"`
	Rationale     string   `json:"rationale"`
	NextStep      string   `json:"next_step"`
	FixedVersions []string `json:"fixed_versions,omitempty"`
	Missing       []string `json:"missing_evidence,omitempty"`
	Conflicts     []string `json:"conflicts,omitempty"`
}

// ResearchFromRun reads stored web research correlations for a run directory.
func ResearchFromRun(runDir string) ([]ResearchRecord, error) {
	store := webresearch.NewStore(runDir)
	corrs, err := store.LoadCorrelations()
	if err != nil {
		return nil, err
	}
	findings := map[string]webresearch.Finding{}
	b, err := store.ReadArtifact(store.Dir + "/findings.jsonl")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var f webresearch.Finding
			if err := json.Unmarshal([]byte(line), &f); err == nil {
				findings[f.ID] = f
			}
		}
	}
	out := make([]ResearchRecord, 0, len(corrs))
	for _, c := range corrs {
		f := findings[c.FindingID]
		title := f.Technology
		if title == "" && len(f.CVEs) > 0 {
			title = strings.Join(f.CVEs, ", ")
		}
		if title == "" {
			title = c.ObservedTechnology
		}
		if title == "" {
			title = "research finding"
		}
		out = append(out, ResearchRecord{
			Title:         title,
			URL:           f.URL,
			Status:        string(c.Status),
			Applicability: string(c.Applicability.State),
			Confidence:    c.Confidence,
			Rationale:     c.Rationale,
			NextStep:      c.NextStep,
			FixedVersions: append([]string(nil), c.Applicability.FixedVersions...),
			Missing:       append([]string(nil), c.Applicability.MissingEvidence...),
			Conflicts:     append([]string(nil), c.Applicability.Conflicts...),
		})
	}
	return out, nil
}

// ResearchMarkdown renders stored research as a markdown section.
func ResearchMarkdown(runDir string) string {
	recs, err := ResearchFromRun(runDir)
	if err != nil || len(recs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Web Research (public, unverified)\n\n")
	b.WriteString("These are public research correlations, not confirmed target vulnerabilities.\n\n")
	for _, r := range recs {
		state := r.Applicability
		if state == "" {
			state = r.Status
		}
		fmt.Fprintf(&b, "- **%s** [%s, conf=%.2f]\n", r.Title, state, r.Confidence)
		if r.URL != "" {
			fmt.Fprintf(&b, "  - source: %s\n", r.URL)
		}
		if len(r.FixedVersions) > 0 {
			fmt.Fprintf(&b, "  - fixed: %s\n", strings.Join(r.FixedVersions, ", "))
		}
		if len(r.Missing) > 0 {
			fmt.Fprintf(&b, "  - missing evidence: %s\n", strings.Join(r.Missing, "; "))
		}
		if len(r.Conflicts) > 0 {
			fmt.Fprintf(&b, "  - conflicts: %s\n", strings.Join(r.Conflicts, "; "))
		}
		if r.Rationale != "" {
			fmt.Fprintf(&b, "  - reasoning: %s\n", r.Rationale)
		}
		if r.NextStep != "" {
			fmt.Fprintf(&b, "  - next: %s\n", r.NextStep)
		}
	}
	return b.String()
}
