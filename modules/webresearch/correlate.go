package webresearch

import (
	"fmt"
	"strings"
	"time"
)

type TargetSnapshot struct {
	InvestigationID string
	Scope           []string
	Technologies    []TechObservation
	EvidenceRefs    []TargetEvidenceRef
}

func CorrelateFinding(f Finding, snap TargetSnapshot) Correlation {
	return CorrelateFindingDetailed(f, snap)
}

func CorrelateFindingDetailed(f Finding, snap TargetSnapshot) Correlation {
	assessment := AssessApplicability(f, snap)
	c := Correlation{
		ID:              newID("corr"),
		FindingID:       f.ID,
		InvestigationID: snap.InvestigationID,
		Status:          statusFromApplicability(assessment.State),
		Confidence:      confidenceFromAssessment(assessment),
		VersionMatch:    assessment.VersionMatch,
		MissingEvidence: append([]string(nil), assessment.MissingEvidence...),
		Rationale:       strings.Join(assessment.Reasoning, "; "),
		NextStep:        assessment.SafeNextStep,
		CreatedAt:       time.Now().UTC(),
		TargetEvidence:  append([]TargetEvidenceRef(nil), snap.EvidenceRefs...),
		ObservedVersion: assessment.TargetVersion,
		AdvisoryIDs:     append([]string(nil), f.CVEs...),
		Applicability:   assessment,
	}
	if assessment.ProductMatch == "match" {
		for _, t := range snap.Technologies {
			if productMatches(f, t) {
				c.ObservedTechnology = t.Product
				break
			}
		}
	}
	if len(assessment.Conflicts) > 0 {
		c.Contradictions = append(c.Contradictions, assessment.Conflicts...)
	}
	if c.Rationale == "" {
		c.Rationale = "insufficient evidence for applicability assessment"
	}
	// Hard guard: never mark validated/confirmed exploitable from public research.
	c.Validated = false
	return c
}

func AssessApplicability(f Finding, snap TargetSnapshot) ApplicabilityAssessment {
	a := ApplicabilityAssessment{State: ApplicabilityUnknown, ProductMatch: "unknown", VersionMatch: "unknown", PlatformMatch: "unknown", ConfigMatch: "unknown", ExploitPrereqMatch: "unknown"}
	a.AffectedRanges = append([]VersionConstraint(nil), f.AffectedRanges...)
	a.FixedVersions = append([]string(nil), f.FixedVersions...)
	a.Sources = append([]string(nil), f.References...)
	if f.URL != "" {
		a.Sources = uniqueSorted(append(a.Sources, f.URL))
	}
	a.RequiredPrerequisites = collectRequiredPrereqs(f)
	if len(f.Prerequisites) > 0 {
		a.RequiredPrerequisites = uniqueSorted(append(a.RequiredPrerequisites, f.Prerequisites...))
	}
	if len(f.ExploitConditions) > 0 {
		a.RequiredPrerequisites = uniqueSorted(append(a.RequiredPrerequisites, f.ExploitConditions...))
	}
	if len(uniqueSorted(nonEmptyStrings(f.FixedVersions))) > 1 {
		a.Conflicts = append(a.Conflicts, "conflicting fixed versions: "+strings.Join(uniqueSorted(nonEmptyStrings(f.FixedVersions)), ", "))
	}
	// conflicting affected ranges with different fixed points
	fixedFromRanges := []string{}
	for _, r := range f.AffectedRanges {
		if strings.TrimSpace(r.Fixed) != "" {
			fixedFromRanges = append(fixedFromRanges, normalizeVersion(r.Fixed))
		}
	}
	fixedFromRanges = uniqueSorted(nonEmptyStrings(fixedFromRanges))
	if len(fixedFromRanges) > 1 {
		a.Conflicts = append(a.Conflicts, "conflicting fixed versions in ranges: "+strings.Join(fixedFromRanges, ", "))
	}

	matchedTech, matched := findMatchingTech(f, snap.Technologies)
	if !matched {
		// product unknown/mismatch
		if strings.TrimSpace(f.Technology) != "" || strings.TrimSpace(f.ProductNormalized) != "" {
			a.ProductMatch = "unknown"
			a.State = ApplicabilityInsufficientEvidence
			a.MissingEvidence = append(a.MissingEvidence, "target product/version evidence matching "+displayProduct(f))
			a.Reasoning = append(a.Reasoning, "No target technology evidence matched the advisory product; product applicability is unknown.")
			a.SafeNextStep = "Identify the target product and exact version from authorized evidence before using this advisory."
			return finalizeAssessment(a)
		}
		a.State = ApplicabilityUnknown
		a.Reasoning = append(a.Reasoning, "Advisory has no clear product mapping to target evidence.")
		a.MissingEvidence = append(a.MissingEvidence, "target product identification", "target version")
		a.SafeNextStep = "Collect target product/version evidence first."
		return finalizeAssessment(a)
	}

	a.ProductMatch = "match"
	a.TargetVersion = matchedTech.Version
	a.KnownTargetEvidence = append(a.KnownTargetEvidence, "product: "+matchedTech.Product)
	if matchedTech.Version != "" {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "version: "+matchedTech.Version)
	}
	if matchedTech.OS != "" {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "os: "+matchedTech.OS)
	}
	if matchedTech.WebServer != "" {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "web_server: "+matchedTech.WebServer)
	}
	if matchedTech.SAPI != "" {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "sapi: "+matchedTech.SAPI)
	}
	if matchedTech.ThreadSafety != "" {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "thread_safety: "+matchedTech.ThreadSafety)
	}
	for _, e := range matchedTech.Extensions {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "extension: "+e)
	}
	for _, fn := range matchedTech.Functions {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "function: "+fn)
	}
	for k, v := range matchedTech.Config {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "config: "+k+"="+v)
	}
	if matchedTech.Locale != "" {
		a.KnownTargetEvidence = append(a.KnownTargetEvidence, "locale: "+matchedTech.Locale)
	}

	// Version dimension
	a.VersionMatch = evaluateVersionDimension(matchedTech.Version, f)
	switch a.VersionMatch {
	case "fixed":
		a.State = ApplicabilityNotAffectedVersion
		a.Reasoning = append(a.Reasoning, fmt.Sprintf("Target version %q is outside affected range / fixed for %s.", matchedTech.Version, displayProduct(f)))
		a.SafeNextStep = "Do not pursue this CVE for this target version; look for other advisories matching the confirmed version."
		return finalizeAssessment(a)
	case "mismatch":
		a.State = ApplicabilityNotAffectedVersion
		a.Reasoning = append(a.Reasoning, fmt.Sprintf("Target version %q does not match affected versions for %s.", matchedTech.Version, displayProduct(f)))
		a.SafeNextStep = "Do not pursue this CVE unless different version evidence is found."
		return finalizeAssessment(a)
	case "affected":
		a.Reasoning = append(a.Reasoning, fmt.Sprintf("Target version %q appears affected by the advisory range for %s (version evidence only).", matchedTech.Version, displayProduct(f)))
	case "unknown":
		a.MissingEvidence = append(a.MissingEvidence, "exact target version")
		a.Reasoning = append(a.Reasoning, fmt.Sprintf("Product matches (%s) but target version is missing or could not be safely compared to affected/fixed ranges.", matchedTech.Product))
	}

	// Platform dimension
	a.PlatformMatch, a = evaluatePlatformDimension(a, f, matchedTech)
	if a.PlatformMatch == "mismatch" {
		a.State = ApplicabilityPlatformMismatch
		a.SafeNextStep = "Do not treat this CVE as applicable; confirm platform/SAPI/runtime details if evidence may be wrong."
		return finalizeAssessment(a)
	}

	// Configuration dimension
	a.ConfigMatch, a = evaluateConfigDimension(a, f, matchedTech)
	if a.ConfigMatch == "mismatch" {
		a.State = ApplicabilityConfigurationMismatch
		a.SafeNextStep = "Do not treat this CVE as applicable; configuration/runtime prerequisites contradict the advisory."
		return finalizeAssessment(a)
	}

	// Exploit prerequisites
	a.ExploitPrereqMatch = evaluateExploitPrereqDimension(f, matchedTech)
	if a.ExploitPrereqMatch == "unknown" && len(a.RequiredPrerequisites) > 0 {
		a.MissingEvidence = append(a.MissingEvidence, "exploit/prerequisite evidence: "+strings.Join(limitStrings(a.RequiredPrerequisites, 5), "; "))
	}

	// Conflicts force caution
	if len(a.Conflicts) > 0 {
		a.State = ApplicabilityInsufficientEvidence
		a.Reasoning = append(a.Reasoning, "Conflicting advisory records exist; cannot safely choose one without verification.")
		a.SafeNextStep = "Cross-check official vendor/PHP/NVD/OSV records and confirm target version/platform/config evidence."
		return finalizeAssessment(a)
	}

	// Overall state
	switch {
	case a.VersionMatch == "affected" && a.PlatformMatch == "match" && a.ConfigMatch == "match" && a.ExploitPrereqMatch == "satisfied":
		// Version and known prerequisites match, but this is still not confirmed exploitable.
		a.State = ApplicabilityConfirmedAffectedVersion
		a.Reasoning = append(a.Reasoning, "Version and known platform/config prerequisites match the advisory; this is version/applicability evidence, not confirmed exploitability.")
		a.SafeNextStep = "Validate the affected code path/configuration in authorized scope with a non-destructive check; do not claim confirmed exploitable from version alone."
	case a.VersionMatch == "affected" && (a.PlatformMatch == "unknown" || a.ConfigMatch == "unknown" || a.ExploitPrereqMatch == "unknown"):
		a.State = ApplicabilityPotentiallyAffected
		a.Reasoning = append(a.Reasoning, "Version appears affected, but platform/config/prerequisite evidence is incomplete; version match alone is not enough.")
		a.SafeNextStep = "Collect missing platform/SAPI/config/prerequisite evidence and confirm the affected code path in authorized scope."
	case a.VersionMatch == "unknown" && (a.PlatformMatch == "mismatch" || a.ConfigMatch == "mismatch"):
		// already handled mismatch above; keep for completeness
		a.State = ApplicabilityInsufficientEvidence
		a.SafeNextStep = "Confirm target version and reconcile platform/config evidence."
	case a.VersionMatch == "unknown":
		a.State = ApplicabilityInsufficientEvidence
		a.SafeNextStep = "Confirm exact target version and required platform/config prerequisites."
	default:
		a.State = ApplicabilityPotentiallyAffected
		a.SafeNextStep = "Collect missing evidence before any validation."
	}

	return finalizeAssessment(a)
}

func finalizeAssessment(a ApplicabilityAssessment) ApplicabilityAssessment {
	a.MissingEvidence = uniqueSorted(a.MissingEvidence)
	a.KnownTargetEvidence = uniqueSorted(a.KnownTargetEvidence)
	a.RequiredPrerequisites = uniqueSorted(a.RequiredPrerequisites)
	a.Conflicts = uniqueSorted(a.Conflicts)
	a.Sources = uniqueSorted(a.Sources)
	if a.SafeNextStep == "" {
		a.SafeNextStep = "Collect missing evidence before validation; do not treat version match as confirmed vulnerability."
	}
	if a.State == "" {
		a.State = ApplicabilityUnknown
	}
	return a
}

func statusFromApplicability(s ApplicabilityState) CorrelationStatus {
	switch s {
	case ApplicabilityConfirmedAffectedVersion, ApplicabilityPotentiallyAffected, ApplicabilityInsufficientEvidence:
		return CorrelationRelevantNeedsValidation
	case ApplicabilityNotAffectedVersion, ApplicabilityPlatformMismatch, ApplicabilityConfigurationMismatch:
		return CorrelationNotApplicable
	case ApplicabilityUnknown:
		return CorrelationWeakMatch
	default:
		return CorrelationWeakMatch
	}
}

func confidenceFromAssessment(a ApplicabilityAssessment) float64 {
	switch a.State {
	case ApplicabilityConfirmedAffectedVersion:
		return 0.7
	case ApplicabilityPotentiallyAffected:
		return 0.55
	case ApplicabilityNotAffectedVersion:
		return 0.8
	case ApplicabilityPlatformMismatch, ApplicabilityConfigurationMismatch:
		return 0.85
	case ApplicabilityInsufficientEvidence:
		return 0.35
	default:
		return 0.2
	}
}

func collectRequiredPrereqs(f Finding) []string {
	var out []string
	out = append(out, f.Conditions.AttackPrereqs...)
	out = append(out, f.Conditions.RequiredBehavior...)
	for _, v := range f.Conditions.SAPIs {
		out = append(out, "SAPI: "+v)
	}
	for _, v := range f.Conditions.ThreadSafety {
		out = append(out, "thread_safety: "+v)
	}
	for _, v := range f.Conditions.OS {
		out = append(out, "OS: "+v)
	}
	for _, v := range f.Conditions.Platforms {
		out = append(out, "platform: "+v)
	}
	for _, v := range f.Conditions.RequiredExtensions {
		out = append(out, "extension: "+v)
	}
	for _, v := range f.Conditions.RequiredFunctions {
		out = append(out, "function: "+v)
	}
	for k, v := range f.Conditions.RequiredConfig {
		out = append(out, "config: "+k+"="+v)
	}
	for _, v := range f.Conditions.RequiredLocale {
		out = append(out, "locale: "+v)
	}
	return uniqueSorted(out)
}

func findMatchingTech(f Finding, techs []TechObservation) (TechObservation, bool) {
	product := strings.ToLower(strings.TrimSpace(firstNonEmpty(f.ProductNormalized, f.Technology)))
	if product == "" {
		return TechObservation{}, false
	}
	for _, t := range techs {
		if productMatches(f, t) {
			return t, true
		}
	}
	// fallback to old contains match
	for _, t := range techs {
		tp := strings.ToLower(strings.TrimSpace(t.Product))
		if tp == "" {
			continue
		}
		if tp == product || strings.Contains(tp, product) || strings.Contains(product, tp) {
			return t, true
		}
	}
	return TechObservation{}, false
}

func productMatches(f Finding, t TechObservation) bool {
	p := strings.ToLower(strings.TrimSpace(firstNonEmpty(f.ProductNormalized, f.Technology)))
	tp := strings.ToLower(strings.TrimSpace(t.Product))
	if p == "" || tp == "" {
		return false
	}
	if p == tp {
		return true
	}
	aliases := map[string][]string{
		"php":          {"php", "mod_php", "php-fpm"},
		"apache":       {"apache", "httpd", "apache httpd"},
		"apache httpd": {"apache", "httpd", "apache httpd"},
		"next.js":      {"next.js", "nextjs", "next"},
	}
	for canon, vals := range aliases {
		if p == canon || containsStr(vals, p) {
			if tp == canon || containsStr(vals, tp) {
				return true
			}
		}
	}
	return strings.Contains(tp, p) || strings.Contains(p, tp)
}

func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

func displayProduct(f Finding) string {
	return firstNonEmpty(f.ProductNormalized, f.Technology, "advisory product")
}
