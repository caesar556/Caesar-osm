package webresearch

// ContextKind separates authorized target interaction from public research.
// They must not be mixed in execution paths, logging, or policy decisions.
type ContextKind string

const (
	// ContextTargetScope is for authorized target interaction only.
	// All actions in this context must pass through scope.Policy target checks.
	ContextTargetScope ContextKind = "target_scope"

	// ContextPublicResearch is for public information retrieval (docs, advisories,
	// articles, CVEs). It must not use target credentials and must not bypass or
	// expand target scope.
	ContextPublicResearch ContextKind = "public_research"
)

// ResearchContext carries the investigation identity for research records.
// It intentionally contains no target credentials or session cookies.
type ResearchContext struct {
	Kind            ContextKind `json:"kind"`
	InvestigationID string      `json:"investigation_id,omitempty"`
	RunID           string      `json:"run_id,omitempty"`
	// TargetScope is a read-only snapshot string for correlation context only.
	// It is not an authorization grant for public research destinations.
	TargetScope string `json:"target_scope,omitempty"`
}
