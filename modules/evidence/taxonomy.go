package evidence

import "time"

// Category classifies an evidence record in the provenance graph (§8.1).
type Category string

const (
	CategoryObservation        Category = "observation"
	CategoryDerivedData        Category = "derived_data"
	CategoryHypothesis         Category = "hypothesis"
	CategoryFinding            Category = "finding"
	CategoryVerificationResult Category = "verification_result"
	CategoryResearchReference  Category = "research_reference"
)

// TrustLevel classifies how strongly a record may support a finding.
type TrustLevel string

const (
	TrustVerifiedTarget TrustLevel = "verified_target"
	TrustRawObservation TrustLevel = "raw_observation"
	TrustDerived        TrustLevel = "derived"
	TrustUnverified     TrustLevel = "unverified"
	TrustExternalRef    TrustLevel = "external_reference"
)

// Record represents a provenance-tracked evidence artifact (§8.2).
type Record struct {
	ID              string     `json:"id"`
	InvestigationID string     `json:"investigation_id,omitempty"`
	TaskID          string     `json:"task_id,omitempty"`
	Category        Category   `json:"category"`
	Source          string     `json:"source"`
	ExecutionID     string     `json:"execution_id,omitempty"`
	ParentIDs       []string   `json:"parent_ids,omitempty"`
	ContentHash     string     `json:"content_hash,omitempty"`
	Transform       string     `json:"transform,omitempty"`
	ScopeRef        string     `json:"scope_ref,omitempty"`
	Trust           TrustLevel `json:"trust"`
	RejectionReason string     `json:"rejection_reason,omitempty"`
	Timestamp       time.Time  `json:"timestamp"`
}

// CanProveTargetClaim reports whether a record is eligible to prove a finding
// against the target. Research references and unverified records never prove
// target claims (§8.2, §10.2).
func (r Record) CanProveTargetClaim() bool {
	if r.Category == CategoryResearchReference || r.Category == CategoryHypothesis {
		return false
	}
	return r.Trust == TrustVerifiedTarget || r.Trust == TrustRawObservation
}
