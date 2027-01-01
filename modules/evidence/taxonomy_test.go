package evidence

import "testing"

func TestTaxonomyTrustBoundary(t *testing.T) {
	obs := Record{ID: "e1", Category: CategoryObservation, Trust: TrustRawObservation}
	if !obs.CanProveTargetClaim() {
		t.Fatal("raw observation should be eligible")
	}
	ref := Record{ID: "r1", Category: CategoryResearchReference, Trust: TrustExternalRef}
	if ref.CanProveTargetClaim() {
		t.Fatal("research reference must never prove a target claim")
	}
	hyp := Record{ID: "h1", Category: CategoryHypothesis, Trust: TrustVerifiedTarget}
	if hyp.CanProveTargetClaim() {
		t.Fatal("hypothesis must never prove a target claim")
	}
}

func TestPolicyForClaim(t *testing.T) {
	if got := PolicyForClaim("flag{abc123}"); got.AllowInputEcho {
		t.Fatalf("expected strict policy for flag, got %+v", got)
	}
	if got := PolicyForClaim("/etc/passwd"); !got.AllowInputEcho || got.Name != "system_path" {
		t.Fatalf("expected system_path policy, got %+v", got)
	}
	if got := PolicyForClaim("CVE-2024-12345"); !got.AllowInputEcho || got.Name != "cve" {
		t.Fatalf("expected cve policy, got %+v", got)
	}
}
