package webresearch

import "testing"

func TestCorrelateFinding_VersionMatchNeedsValidation(t *testing.T) {
	f := Finding{ID: "f1", Technology: "Next.js", AffectedVersions: []string{"14.1.0", "14.1.1"}, CVEs: []string{"CVE-2024-1234"}}
	snap := TargetSnapshot{InvestigationID: "inv1", Technologies: []TechObservation{{Product: "Next.js", Version: "14.1.0"}}}
	c := CorrelateFinding(f, snap)
	if c.Status != CorrelationRelevantNeedsValidation {
		t.Fatalf("status=%s rationale=%s", c.Status, c.Rationale)
	}
	if c.Validated {
		t.Fatalf("must not be validated")
	}
}

func TestCorrelateFinding_VersionMismatchNotApplicable(t *testing.T) {
	f := Finding{ID: "f1", Technology: "Next.js", AffectedVersions: []string{"13.5.0"}}
	snap := TargetSnapshot{InvestigationID: "inv1", Technologies: []TechObservation{{Product: "Next.js", Version: "14.1.0"}}}
	c := CorrelateFinding(f, snap)
	if c.Status != CorrelationNotApplicable {
		t.Fatalf("status=%s rationale=%s", c.Status, c.Rationale)
	}
}

func TestCorrelateFinding_UnknownVersionNeedsEvidence(t *testing.T) {
	f := Finding{ID: "f1", Technology: "Next.js", AffectedVersions: []string{"14.1.0"}}
	snap := TargetSnapshot{InvestigationID: "inv1", Technologies: []TechObservation{{Product: "Next.js", Version: ""}}}
	c := CorrelateFinding(f, snap)
	if c.Status != CorrelationRelevantNeedsValidation || c.VersionMatch != "unknown" {
		t.Fatalf("status=%s version=%s rationale=%s", c.Status, c.VersionMatch, c.Rationale)
	}
	if len(c.MissingEvidence) == 0 {
		t.Fatalf("expected missing evidence")
	}
}
