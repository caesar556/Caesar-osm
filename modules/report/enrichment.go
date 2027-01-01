package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"caesar-osm/modules/events"
)

// TimelineEntry is a single chronological entry in an investigation timeline.
type TimelineEntry struct {
	Timestamp time.Time `json:"timestamp"`
	Type      string    `json:"type"`
	Source    string    `json:"source"`
	TaskID    string    `json:"task_id,omitempty"`
	Message   string    `json:"message"`
}

// UnresolvedHypothesis records an open/unconfirmed hypothesis in the report.
type UnresolvedHypothesis struct {
	ID                       string   `json:"id"`
	Statement                string   `json:"statement"`
	Status                   string   `json:"status"`
	SupportingEvidenceIDs    []string `json:"supporting_evidence_ids,omitempty"`
	ContradictingEvidenceIDs []string `json:"contradicting_evidence_ids,omitempty"`
}

// EnvironmentInfo records resolved capabilities, tool versions, and sandbox mode.
type EnvironmentInfo struct {
	SandboxMode          string            `json:"sandbox_mode,omitempty"`
	ResolvedCapabilities map[string]string `json:"resolved_capabilities,omitempty"`
	ToolVersions         map[string]string `json:"tool_versions,omitempty"`
}

// BuildTimelineFromEvents converts canonical events into a chronologically
// sorted report timeline.
func BuildTimelineFromEvents(evs []events.Event) []TimelineEntry {
	out := make([]TimelineEntry, 0, len(evs))
	for _, ev := range evs {
		out = append(out, TimelineEntry{
			Timestamp: ev.Timestamp,
			Type:      string(ev.Type),
			Source:    ev.Source,
			TaskID:    ev.TaskID,
			Message:   ev.Message,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Timestamp.Before(out[j].Timestamp)
	})
	return out
}

// RenderAppendixMarkdown renders clearly separated sections for Unverified
// Observations, Unresolved Hypotheses, Investigation Timeline, Tool &
// Environment Details, and External Research References.
func RenderAppendixMarkdown(
	unverified []string,
	unresolved []UnresolvedHypothesis,
	timeline []TimelineEntry,
	env EnvironmentInfo,
	refs []ResearchRecord,
) string {
	var b strings.Builder

	b.WriteString("## Unverified Observations\n\n")
	if len(unverified) == 0 {
		b.WriteString("_None recorded._\n\n")
	} else {
		for _, obs := range unverified {
			fmt.Fprintf(&b, "- %s\n", obs)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Unresolved Hypotheses\n\n")
	if len(unresolved) == 0 {
		b.WriteString("_None remaining._\n\n")
	} else {
		for _, h := range unresolved {
			fmt.Fprintf(&b, "- **%s** (`%s`): %s", h.ID, h.Status, h.Statement)
			if len(h.SupportingEvidenceIDs) > 0 {
				fmt.Fprintf(&b, " | supporting: %s", strings.Join(h.SupportingEvidenceIDs, ", "))
			}
			if len(h.ContradictingEvidenceIDs) > 0 {
				fmt.Fprintf(&b, " | contradicting: %s", strings.Join(h.ContradictingEvidenceIDs, ", "))
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("## Investigation Timeline\n\n")
	if len(timeline) == 0 {
		b.WriteString("_No timeline events recorded._\n\n")
	} else {
		for _, entry := range timeline {
			ts := entry.Timestamp.UTC().Format(time.RFC3339)
			fmt.Fprintf(&b, "- `%s` **%s** (%s): %s\n", ts, entry.Type, entry.Source, entry.Message)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Tool & Environment Details\n\n")
	if env.SandboxMode != "" {
		fmt.Fprintf(&b, "- **Sandbox Mode:** `%s`\n", env.SandboxMode)
	}
	if len(env.ResolvedCapabilities) > 0 {
		keys := make([]string, 0, len(env.ResolvedCapabilities))
		for capName := range env.ResolvedCapabilities {
			keys = append(keys, capName)
		}
		sort.Strings(keys)
		for _, capName := range keys {
			tool := env.ResolvedCapabilities[capName]
			ver := env.ToolVersions[tool]
			if ver != "" {
				fmt.Fprintf(&b, "- `%s` → `%s` (%s)\n", capName, tool, ver)
			} else {
				fmt.Fprintf(&b, "- `%s` → `%s`\n", capName, tool)
			}
		}
	}
	b.WriteString("\n")

	b.WriteString("## Research References (Non-Target Evidence)\n\n")
	if len(refs) == 0 {
		b.WriteString("_No external research references recorded._\n")
	} else {
		for _, r := range refs {
			fmt.Fprintf(&b, "- %s (%s)\n", r.URL, r.Status)
		}
	}
	return b.String()
}
