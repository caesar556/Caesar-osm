// Package webengine implements the Web Security Engine behind runtime.Engine.
// It structures web testing into explicit stages and requires baseline-vs-probe
// request/response observation pairs before any claim is promoted to a finding.
package webengine

import "time"

// Stage identifies an explicit phase of a web security workflow (§5.2).
type Stage string

const (
	StageNormalize  Stage = "http_normalization"
	StageConfig     Stage = "tech_and_config_analysis"
	StageAuth       Stage = "auth_session_authz"
	StageInput      Stage = "input_handling_and_injection"
	StageValidation Stage = "controlled_validation"
)

// Endpoint is a normalized in-scope HTTP endpoint.
type Endpoint struct {
	Method string `json:"method"`
	URL    string `json:"url"`
	Source string `json:"source,omitempty"`
}

// Exchange represents one captured HTTP request/response observation.
type Exchange struct {
	ObservationID string    `json:"observation_id"`
	Method        string    `json:"method"`
	URL           string    `json:"url"`
	StatusCode    int       `json:"status_code"`
	BodySnippet   string    `json:"body_snippet,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// ExchangePair links a baseline response to a probe response for reproducible
// web vulnerability verification.
type ExchangePair struct {
	Claim     string   `json:"claim"`
	Target    string   `json:"target"`
	Baseline  Exchange `json:"baseline"`
	Probe     Exchange `json:"probe"`
	Indicator string   `json:"indicator"`
}

// VerificationOutcome summarizes whether an ExchangePair supports its claim.
type VerificationOutcome struct {
	Verified    bool     `json:"verified"`
	Reason      string   `json:"reason"`
	EvidenceIDs []string `json:"evidence_ids,omitempty"`
}
