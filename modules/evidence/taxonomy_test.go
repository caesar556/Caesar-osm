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
	// Compound claims containing OS paths or CVE prefixes must stay strict.
	if got := PolicyForClaim("flag{secret} from /etc/passwd"); got.AllowInputEcho {
		t.Fatalf("expected strict policy for compound path claim, got %+v", got)
	}
	if got := PolicyForClaim("CVE-2024-12345 flag{secret}"); got.AllowInputEcho {
		t.Fatalf("expected strict policy for compound CVE claim, got %+v", got)
	}
	if got := PolicyForClaim("cve-not-a-real-id"); got.AllowInputEcho {
		t.Fatalf("expected strict policy for malformed CVE claim, got %+v", got)
	}
}
