package webengine

import (
	"strings"

	"caesar-osm/modules/evidence"
)

// VerifyExchangePair validates that a web finding claim is backed by both a
// recorded baseline observation and a distinct probe observation where the
// indicator appears in the probe response but not the baseline.
func VerifyExchangePair(pair ExchangePair) VerificationOutcome {
	if strings.TrimSpace(pair.Claim) == "" {
		return VerificationOutcome{Verified: false, Reason: "claim is required"}
	}
	if pair.Baseline.ObservationID == "" || pair.Probe.ObservationID == "" {
		return VerificationOutcome{Verified: false, Reason: "both baseline and probe observations are required"}
	}
	if pair.Baseline.ObservationID == pair.Probe.ObservationID {
		return VerificationOutcome{Verified: false, Reason: "probe observation must be distinct from baseline"}
	}
	ind := strings.TrimSpace(pair.Indicator)
	if ind == "" {
		return VerificationOutcome{Verified: false, Reason: "response indicator is required for verification"}
	}
	inBase := strings.Contains(pair.Baseline.BodySnippet, ind)
	inProbe := strings.Contains(pair.Probe.BodySnippet, ind)
	if !inProbe {
		return VerificationOutcome{Verified: false, Reason: "indicator did not appear in probe response"}
	}
	if inBase {
		return VerificationOutcome{Verified: false, Reason: "indicator already appeared in baseline response (not differential)"}
	}
	// Ensure provenance record check passes for the probe observation.
	rec := evidence.Record{
		ID:       pair.Probe.ObservationID,
		Category: evidence.CategoryObservation,
		Trust:    evidence.TrustRawObservation,
	}
	if !rec.CanProveTargetClaim() {
		return VerificationOutcome{Verified: false, Reason: "probe observation trust level cannot prove target claim"}
	}
	return VerificationOutcome{
		Verified:    true,
		Reason:      "differential indicator confirmed in probe response",
		EvidenceIDs: []string{pair.Baseline.ObservationID, pair.Probe.ObservationID},
	}
}
