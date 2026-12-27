package webresearch

import (
	"strings"
	"testing"
)

func TestApplicability_VersionMatchAloneNotConfirmed(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", CVEs: []string{"CVE-2024-0001"}, AffectedRanges: []VersionConstraint{{Raw: "before 8.1.27", Fixed: "8.1.27"}}, FixedVersions: []string{"8.1.27"}}
	snap := TargetSnapshot{InvestigationID: "inv1", Technologies: []TechObservation{{Product: "PHP", Version: "8.1.20"}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityPotentiallyAffected && c.Applicability.State != ApplicabilityConfirmedAffectedVersion {
		t.Fatalf("state=%s rationale=%s", c.Applicability.State, c.Rationale)
	}
	if c.Validated {
		t.Fatalf("must not be validated")
	}
	if c.Applicability.State == ApplicabilityConfirmedAffectedVersion {
		// allowed only as version/applicability evidence, but reasoning must say not confirmed exploitability
		if !containsAny(c.Rationale, "not confirmed exploitability", "version evidence only") {
			t.Fatalf("must not imply confirmed exploitability: %s", c.Rationale)
		}
	}
}

func TestApplicability_FixedVersionNotAffected(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", AffectedRanges: []VersionConstraint{{Raw: "before 8.1.27", Fixed: "8.1.27"}}, FixedVersions: []string{"8.1.27"}}
	snap := TargetSnapshot{Technologies: []TechObservation{{Product: "PHP", Version: "8.1.27"}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityNotAffectedVersion {
		t.Fatalf("state=%s rationale=%s", c.Applicability.State, c.Rationale)
	}
}

func TestApplicability_PlatformMismatch_ModPHPvsFPM(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", AffectedRanges: []VersionConstraint{{Raw: "before 8.2.0", Fixed: "8.2.0"}}, Conditions: AdvisoryConditions{SAPIs: []string{"mod_php"}}}
	snap := TargetSnapshot{Technologies: []TechObservation{{Product: "PHP", Version: "8.1.20", SAPI: "php-fpm"}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityPlatformMismatch {
		t.Fatalf("state=%s reasoning=%v", c.Applicability.State, c.Applicability.Reasoning)
	}
}

func TestApplicability_PlatformMismatch_WindowsOnly(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", AffectedRanges: []VersionConstraint{{Raw: "before 8.2.0", Fixed: "8.2.0"}}, Conditions: AdvisoryConditions{OS: []string{"windows"}}}
	snap := TargetSnapshot{Technologies: []TechObservation{{Product: "PHP", Version: "8.1.20", OS: "linux"}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityPlatformMismatch {
		t.Fatalf("state=%s reasoning=%v", c.Applicability.State, c.Applicability.Reasoning)
	}
}

func TestApplicability_MissingConfigEvidence_Insufficient(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", AffectedRanges: []VersionConstraint{{Raw: "before 8.2.0", Fixed: "8.2.0"}}, Conditions: AdvisoryConditions{RequiredFunctions: []string{"setlocale"}, RequiredConfig: map[string]string{"allow_url_include": "on"}}}
	snap := TargetSnapshot{Technologies: []TechObservation{{Product: "PHP", Version: "8.1.20", OS: "linux", SAPI: "php-fpm"}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityPotentiallyAffected && c.Applicability.State != ApplicabilityInsufficientEvidence {
		t.Fatalf("state=%s missing=%v", c.Applicability.State, c.Applicability.MissingEvidence)
	}
	if len(c.Applicability.MissingEvidence) == 0 {
		t.Fatalf("expected missing evidence")
	}
}

func TestApplicability_ConfigMismatch(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", AffectedRanges: []VersionConstraint{{Raw: "before 8.2.0", Fixed: "8.2.0"}}, Conditions: AdvisoryConditions{RequiredConfig: map[string]string{"allow_url_include": "on"}}}
	snap := TargetSnapshot{Technologies: []TechObservation{{Product: "PHP", Version: "8.1.20", Config: map[string]string{"allow_url_include": "off"}}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityConfigurationMismatch {
		t.Fatalf("state=%s reasoning=%v", c.Applicability.State, c.Applicability.Reasoning)
	}
}

func TestApplicability_ConflictingAdvisories(t *testing.T) {
	f := Finding{ID: "f1", Technology: "php", FixedVersions: []string{"8.1.27", "8.1.28"}, AffectedRanges: []VersionConstraint{{Raw: "before 8.1.27", Fixed: "8.1.27"}, {Raw: "before 8.1.28", Fixed: "8.1.28"}}}
	snap := TargetSnapshot{Technologies: []TechObservation{{Product: "PHP", Version: "8.1.20"}}}
	c := CorrelateFindingDetailed(f, snap)
	if c.Applicability.State != ApplicabilityInsufficientEvidence {
		t.Fatalf("state=%s conflicts=%v", c.Applicability.State, c.Applicability.Conflicts)
	}
	if len(c.Applicability.Conflicts) == 0 {
		t.Fatalf("expected conflicts")
	}
}

func containsAny(s string, subs ...string) bool {
	ls := strings.ToLower(s)
	for _, sub := range subs {
		if strings.Contains(ls, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}
