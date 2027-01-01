package intel

import (
	"errors"
	"time"
)

var (
	// ErrUntrustedMemoryWrite is returned when untrusted target content attempts
	// to modify user preferences, instructions, or trusted memory rules.
	ErrUntrustedMemoryWrite = errors.New("intel: untrusted target content cannot modify user preferences or trusted instructions")

	// ErrMissingEvidence is returned when attempting to record a confirmed finding
	// without actual execution evidence references.
	ErrMissingEvidence = errors.New("intel: confirmed finding requires at least one execution evidence reference")

	// ErrInvalidPath is returned when a path or segment fails sanitization.
	ErrInvalidPath = errors.New("intel: invalid or unsafe path")

	// ErrInvalidScope is returned when a domain or target is empty or invalid.
	ErrInvalidScope = errors.New("intel: invalid domain or target")
)

// MemorySection separates user preferences/constraints from technical security knowledge.
type MemorySection string

const (
	SectionUserPreferences      MemorySection = "user_preferences"
	SectionTestingApproaches    MemorySection = "testing_approaches"
	SectionUserConstraints      MemorySection = "user_constraints"
	SectionVulnerabilities      MemorySection = "vulnerabilities"
	SectionMistakes             MemorySection = "mistakes"
	SectionSuccessfulTechniques MemorySection = "successful_techniques"
	SectionUnsuccessfulTechs    MemorySection = "unsuccessful_techniques"
	SectionLessonsLearned       MemorySection = "lessons_learned"
)

// IsUserPreferenceSection reports whether the section holds user-controlled
// preferences, working style, or instructions.
func (s MemorySection) IsUserPreferenceSection() bool {
	switch s {
	case SectionUserPreferences, SectionTestingApproaches, SectionUserConstraints:
		return true
	default:
		return false
	}
}

// MemorySource identifies where a memory entry originated.
type MemorySource string

const (
	SourceUserFeedback       MemorySource = "user_feedback"
	SourceUserInstruction    MemorySource = "user_instruction"
	SourceEngagementVerified MemorySource = "engagement_verified"
	SourceExecutionFailure   MemorySource = "execution_failure"
	SourceTargetObservation  MemorySource = "target_observation"
)

// Polarity indicates whether an entry recommends or discourages an approach.
type Polarity string

const (
	PolarityNeutral Polarity = ""
	PolarityPrefer  Polarity = "prefer"
	PolarityAvoid   Polarity = "avoid"
)

// LessonProvenance captures full failure-lesson metadata so lessons can be
// persisted safely and retrieved strictly as contextual suggestions (never
// auto-executed instructions).
type LessonProvenance struct {
	Description         string   `json:"description"`
	Context             string   `json:"context,omitempty"`
	TaskType            string   `json:"task_type,omitempty"`
	RootCause           string   `json:"root_cause,omitempty"`
	AttemptedApproaches []string `json:"attempted_approaches,omitempty"`
	CorrectiveTechnique string   `json:"corrective_technique,omitempty"`
	VerificationStatus  string   `json:"verification_status,omitempty"`
	Source              string   `json:"source,omitempty"`
	Confidence          float64  `json:"confidence,omitempty"`
}

// MemoryEntry is a single persistent knowledge item stored in MEMORY.md / memory.json.
type MemoryEntry struct {
	ID             string            `json:"id"`
	Section        MemorySection     `json:"section"`
	Source         MemorySource      `json:"source"`
	TopicKey       string            `json:"topic_key"`
	Polarity       Polarity          `json:"polarity,omitempty"`
	Title          string            `json:"title"`
	Content        string            `json:"content"`
	Tags           []string          `json:"tags,omitempty"`
	Domain         string            `json:"domain,omitempty"`
	Technologies   []string          `json:"technologies,omitempty"`
	Tools          []string          `json:"tools,omitempty"`
	EvidenceRef    string            `json:"evidence_ref,omitempty"`
	Lesson         *LessonProvenance `json:"lesson,omitempty"`
	Temporary      bool              `json:"temporary,omitempty"`
	Reinforcements int               `json:"reinforcements"`
	SupersededBy   string            `json:"superseded_by,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// MemoryQuery specifies context for retrieving relevant memory and lessons.
type MemoryQuery struct {
	Domain       string
	Target       string
	Technologies []string
	Tools        []string
	Keywords     []string
}

// UserFeedback represents explicit user correction, preference, or constraint.
type UserFeedback struct {
	Section      MemorySection `json:"section"`
	TopicKey     string        `json:"topic_key"`
	Polarity     Polarity      `json:"polarity,omitempty"`
	Title        string        `json:"title"`
	Content      string        `json:"content"`
	Tags         []string      `json:"tags,omitempty"`
	Technologies []string      `json:"technologies,omitempty"`
	Tools        []string      `json:"tools,omitempty"`
}

// MistakeRecord captures an unsuccessful approach or agent mistake for local learning.
type MistakeRecord struct {
	TopicKey     string   `json:"topic_key"`
	Title        string   `json:"title"`
	WhatFailed   string   `json:"what_failed"`
	WhyFailed    string   `json:"why_failed"`
	Lesson       string   `json:"lesson"`
	Domain       string   `json:"domain,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	Tools        []string `json:"tools,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	ExecID       string   `json:"exec_id,omitempty"`
}

// TechniqueRecord captures a successful investigation technique for local learning.
type TechniqueRecord struct {
	TopicKey     string   `json:"topic_key"`
	Title        string   `json:"title"`
	Description  string   `json:"description"`
	Domain       string   `json:"domain,omitempty"`
	Technologies []string `json:"technologies,omitempty"`
	Tools        []string `json:"tools,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	ExecID       string   `json:"exec_id,omitempty"`
}

// StorageTier classifies how a tool output should be stored.
type StorageTier string

const (
	TierPreserve StorageTier = "preserve"
	TierSummary  StorageTier = "summary"
	TierDiscard  StorageTier = "discard"
)

// ToolOutputRecord represents a tool execution to be evaluated and recorded.
type ToolOutputRecord struct {
	ExecID    string    `json:"exec_id"`
	Tool      string    `json:"tool"`
	Target    string    `json:"target"`
	Input     string    `json:"input"`
	Output    string    `json:"output"`
	Ran       bool      `json:"ran"`
	Blocked   string    `json:"blocked,omitempty"`
	Error     string    `json:"error,omitempty"`
	Important bool      `json:"important,omitempty"`
	Temporary bool      `json:"temporary,omitempty"`
	CheckKey  string    `json:"check_key,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// ToolOutputMeta stores metadata and integrity hashes for a tool execution.
type ToolOutputMeta struct {
	ExecID       string      `json:"exec_id"`
	Tool         string      `json:"tool"`
	Target       string      `json:"target"`
	InputSummary string      `json:"input_summary"`
	Summary      string      `json:"summary"`
	Tier         StorageTier `json:"tier"`
	ArtifactPath string      `json:"artifact_path,omitempty"`
	RawSHA256    string      `json:"raw_sha256"`
	StoredSHA256 string      `json:"stored_sha256,omitempty"`
	Ran          bool        `json:"ran"`
	Blocked      string      `json:"blocked,omitempty"`
	Error        string      `json:"error,omitempty"`
	Redacted     bool        `json:"redacted,omitempty"`
	Timestamp    time.Time   `json:"timestamp"`
}

// EvidenceRef links a finding to a concrete tool execution and integrity hash.
type EvidenceRef struct {
	ExecID       string `json:"exec_id"`
	ArtifactPath string `json:"artifact_path,omitempty"`
	SHA256       string `json:"sha256"`
	Summary      string `json:"summary,omitempty"`
}

// ConfirmedFinding is a vulnerability backed by actual execution evidence.
type ConfirmedFinding struct {
	ID                string        `json:"id"`
	VulnerabilityType string        `json:"vulnerability_type"`
	AffectedTarget    string        `json:"affected_target"`
	Description       string        `json:"description"`
	ReproductionSteps []string      `json:"reproduction_steps"`
	EvidenceRefs      []EvidenceRef `json:"evidence_refs"`
	Impact            string        `json:"impact"`
	Confidence        string        `json:"confidence"`
	ValidationStatus  string        `json:"validation_status"`
	CreatedAt         time.Time     `json:"created_at"`
	UpdatedAt         time.Time     `json:"updated_at"`
}

// PotentialFinding is an unverified vulnerability hypothesis with next steps.
type PotentialFinding struct {
	ID                     string    `json:"id"`
	Title                  string    `json:"title"`
	AffectedTarget         string    `json:"affected_target"`
	SuspectedType          string    `json:"suspected_type"`
	WhySuspected           string    `json:"why_suspected"`
	SupportingObservations []string  `json:"supporting_observations"`
	TestsPerformed         []string  `json:"tests_performed"`
	MissingEvidence        []string  `json:"missing_evidence"`
	RecommendedNextSteps   []string  `json:"recommended_next_steps"`
	Confidence             string    `json:"confidence"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

// UnresolvedReason categorizes why an investigation could not be completed.
type UnresolvedReason string

const (
	ReasonToolFailed    UnresolvedReason = "tool_failed"
	ReasonBlocker       UnresolvedReason = "blocker"
	ReasonUntestable    UnresolvedReason = "untestable"
	ReasonInconclusive  UnresolvedReason = "inconclusive"
	ReasonHumanRequired UnresolvedReason = "human_required"
)

// UnresolvedLead records an investigation that could not be concluded.
type UnresolvedLead struct {
	ID                       string           `json:"id"`
	AffectedTarget           string           `json:"affected_target"`
	Reason                   UnresolvedReason `json:"reason"`
	WhatCouldNotBeDetermined string           `json:"what_could_not_be_determined"`
	AttemptedActions         []string         `json:"attempted_actions"`
	ToolErrors               []string         `json:"tool_errors,omitempty"`
	RecommendedUserAction    string           `json:"recommended_user_action"`
	Resolved                 bool             `json:"resolved"`
	CreatedAt                time.Time        `json:"created_at"`
	UpdatedAt                time.Time        `json:"updated_at"`
}

// Hypothesis tracks an investigation hypothesis and its supporting/rejecting evidence.
type Hypothesis struct {
	ID                 string    `json:"id"`
	Target             string    `json:"target"`
	Statement          string    `json:"statement"`
	Status             string    `json:"status"` // open, confirmed, rejected, inconclusive
	SupportingEvidence []string  `json:"supporting_evidence,omitempty"`
	RejectingEvidence  []string  `json:"rejecting_evidence,omitempty"`
	Reason             string    `json:"reason,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// HistoryEvent records a chronological step in the investigation.
type HistoryEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Target    string    `json:"target,omitempty"`
	Kind      string    `json:"kind"` // recon, tool, hypothesis, finding, potential, unresolved, resume, feedback
	Summary   string    `json:"summary"`
	ExecID    string    `json:"exec_id,omitempty"`
}

// ReconUpdate carries discoveries from reconnaissance or enumeration stages.
type ReconUpdate struct {
	Subdomains   []string
	Services     []string
	Technologies []string
	Endpoints    []string
	Parameters   []string
	Headers      []string
	Notes        []string
}

// TargetState holds per-target discoveries and status inside a domain workspace.
type TargetState struct {
	Name         string    `json:"name"`
	Profile      string    `json:"profile,omitempty"`
	Subdomains   []string  `json:"subdomains,omitempty"`
	Services     []string  `json:"services,omitempty"`
	Technologies []string  `json:"technologies,omitempty"`
	Endpoints    []string  `json:"endpoints,omitempty"`
	Parameters   []string  `json:"parameters,omitempty"`
	Headers      []string  `json:"headers,omitempty"`
	Notes        []string  `json:"notes,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// DomainState is the machine-readable state of a single domain engagement.
type DomainState struct {
	Domain            string                  `json:"domain"`
	ScopeSpec         string                  `json:"scope_spec"`
	CreatedAt         time.Time               `json:"created_at"`
	UpdatedAt         time.Time               `json:"updated_at"`
	Targets           map[string]*TargetState `json:"targets"`
	ToolOutputs       []ToolOutputMeta        `json:"tool_outputs"`
	Hypotheses        []Hypothesis            `json:"hypotheses"`
	ConfirmedFindings []ConfirmedFinding      `json:"confirmed_findings"`
	PotentialFindings []PotentialFinding      `json:"potential_findings"`
	UnresolvedLeads   []UnresolvedLead        `json:"unresolved_leads"`
	CompletedChecks   map[string]time.Time    `json:"completed_checks"`
	History           []HistoryEvent          `json:"history"`
	DiscardedCount    int                     `json:"discarded_count"`
}
