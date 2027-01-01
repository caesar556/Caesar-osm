package report

import (
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/events"
)

func TestBuildTimelineAndAppendixMarkdown(t *testing.T) {
	now := time.Now().UTC()
	tl := BuildTimelineFromEvents([]events.Event{
		{Timestamp: now.Add(time.Second), Type: events.VerificationCompleted, Source: "reverse", Message: "verified"},
		{Timestamp: now, Type: events.InvestigationStarted, Source: "loop", Message: "started"},
	})
	if len(tl) != 2 {
		t.Fatalf("expected 2 timeline entries, got %d", len(tl))
	}
	if tl[0].Type != string(events.InvestigationStarted) || tl[1].Type != string(events.VerificationCompleted) {
		t.Fatalf("expected timeline sorted chronologically, got %+v", tl)
	}

	md := RenderAppendixMarkdown(
		[]string{"raw banner observed"},
		[]UnresolvedHypothesis{{ID: "h1", Statement: "possible SSRF", Status: "unresolved", SupportingEvidenceIDs: []string{"ev-1"}}},
		tl,
		EnvironmentInfo{
			SandboxMode:          "bwrap",
			ResolvedCapabilities: map[string]string{"elf-inspection": "readelf"},
			ToolVersions:         map[string]string{"readelf": "2.42"},
		},
		[]ResearchRecord{{Title: "CVE-2024-0001", URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", Status: "relevant_needs_validation"}},
	)

	for _, heading := range []string{
		"## Unverified Observations",
		"## Unresolved Hypotheses",
		"## Investigation Timeline",
		"## Tool & Environment Details",
		"## Research References (Non-Target Evidence)",
	} {
		if !strings.Contains(md, heading) {
			t.Fatalf("appendix markdown missing heading %q:\n%s", heading, md)
		}
	}
}
