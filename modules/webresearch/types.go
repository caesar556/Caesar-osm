package webresearch

import "time"

// SourceKind classifies where a public document came from.
type SourceKind string

const (
	SourceVendorAdvisory SourceKind = "vendor_advisory"
	SourceNVD            SourceKind = "nvd"
	SourceCVE            SourceKind = "cve"
	SourceExploitDB      SourceKind = "exploit_db"
	SourceGitHub         SourceKind = "github"
	SourceOfficialDocs   SourceKind = "official_docs"
	SourceResearchBlog   SourceKind = "research_blog"
	SourceCommunity      SourceKind = "community"
	SourceOther          SourceKind = "other"
)

// ClaimKind distinguishes facts from claims/hypotheses.
type ClaimKind string

const (
	ClaimFact          ClaimKind = "fact"           // directly present in authoritative structured field/source
	ClaimResearch      ClaimKind = "research_claim" // article/researcher claim, not target-validated
	ClaimUnverifiedPoC ClaimKind = "unverified_poc"
	ClaimHypothesis    ClaimKind = "hypothesis" // agent correlation hypothesis, never auto-confirmed
)

// RetrievalStatus describes whether a document was actually retrieved.
type RetrievalStatus string

const (
	RetrievalFull    RetrievalStatus = "full"
	RetrievalPartial RetrievalStatus = "partial"
	RetrievalFailed  RetrievalStatus = "failed"
	RetrievalBlocked RetrievalStatus = "blocked"
)

// CorrelationStatus is the explicit relevance result for a finding.
type CorrelationStatus string

const (
	CorrelationRelevantSupported       CorrelationStatus = "relevant_supported"
	CorrelationRelevantNeedsValidation CorrelationStatus = "relevant_needs_validation"
	CorrelationWeakMatch               CorrelationStatus = "weak_match"
	CorrelationNotApplicable           CorrelationStatus = "not_applicable"
)

// ApplicabilityState is the CVE/applicability assessment state. It is never
// "vulnerable" based on version match alone.
type ApplicabilityState string

const (
	ApplicabilityConfirmedAffectedVersion ApplicabilityState = "confirmed_affected_version"
	ApplicabilityPotentiallyAffected      ApplicabilityState = "potentially_affected"
	ApplicabilityNotAffectedVersion       ApplicabilityState = "not_affected_version"
	ApplicabilityPlatformMismatch         ApplicabilityState = "platform_mismatch"
	ApplicabilityConfigurationMismatch    ApplicabilityState = "configuration_mismatch"
	ApplicabilityInsufficientEvidence     ApplicabilityState = "insufficient_evidence"
	ApplicabilityUnknown                  ApplicabilityState = "unknown"
)

// QueryIntent describes why a search is being made.
type QueryIntent string

const (
	IntentDocs             QueryIntent = "docs"
	IntentAdvisory         QueryIntent = "advisory"
	IntentExploitResearch  QueryIntent = "exploit_research"
	IntentTechnicalArticle QueryIntent = "technical_article"
	IntentTargetExposure   QueryIntent = "target_exposure"
)

// Query is an evidence-driven search query. A query record is not proof that
// any result was opened or read.
type Query struct {
	ID              string      `json:"id"`
	InvestigationID string      `json:"investigation_id,omitempty"`
	Text            string      `json:"text"`
	Intent          QueryIntent `json:"intent,omitempty"`
	EvidenceBasis   string      `json:"evidence_basis,omitempty"`
	ProviderHint    []string    `json:"provider_hint,omitempty"`
	Dork            bool        `json:"dork,omitempty"`
	CreatedAt       time.Time   `json:"created_at"`
}

// Hit is a search result discovered by a provider. A hit is not a retrieved document.
type Hit struct {
	ID           string    `json:"id"`
	QueryID      string    `json:"query_id,omitempty"`
	Provider     string    `json:"provider"`
	Title        string    `json:"title,omitempty"`
	URL          string    `json:"url"`
	Snippet      string    `json:"snippet,omitempty"`
	Domain       string    `json:"domain,omitempty"`
	Rank         int       `json:"rank,omitempty"`
	DiscoveredAt time.Time `json:"discovered_at"`
}

// CodeBlock is extracted technical content preserved from a document.
type CodeBlock struct {
	Language string `json:"language,omitempty"`
	Content  string `json:"content"`
	Context  string `json:"context,omitempty"`
}

// Document is an actual retrieved public page/resource.
type Document struct {
	ID              string          `json:"id"`
	HitID           string          `json:"hit_id,omitempty"`
	QueryID         string          `json:"query_id,omitempty"`
	URL             string          `json:"url"`
	FinalURL        string          `json:"final_url,omitempty"`
	Domain          string          `json:"domain,omitempty"`
	StatusCode      int             `json:"status_code,omitempty"`
	ContentType     string          `json:"content_type,omitempty"`
	RetrievedAt     time.Time       `json:"retrieved_at"`
	BodyHash        string          `json:"body_hash,omitempty"`
	ArtifactPath    string          `json:"artifact_path,omitempty"`
	ExtractedText   string          `json:"extracted_text,omitempty"`
	CodeBlocks      []CodeBlock     `json:"code_blocks,omitempty"`
	Links           []string        `json:"links,omitempty"`
	RetrievalStatus RetrievalStatus `json:"retrieval_status"`
	Error           string          `json:"error,omitempty"`
	Title           string          `json:"title,omitempty"`
	Truncated       bool            `json:"truncated,omitempty"`
}

type VersionConstraint struct {
	Raw          string   `json:"raw,omitempty"`
	Ecosystem    string   `json:"ecosystem,omitempty"`
	Package      string   `json:"package,omitempty"`
	Introduced   string   `json:"introduced,omitempty"`
	Fixed        string   `json:"fixed,omitempty"`
	LastAffected string   `json:"last_affected,omitempty"`
	Vulnerable   bool     `json:"vulnerable,omitempty"`
	CPEs         []string `json:"cpes,omitempty"`
}

type AdvisoryConditions struct {
	Platforms          []string          `json:"platforms,omitempty"`
	SAPIs              []string          `json:"sapis,omitempty"`         // mod_php, php-fpm, cgi, fastcgi
	ThreadSafety       []string          `json:"thread_safety,omitempty"` // zts, nts
	OS                 []string          `json:"os,omitempty"`            // linux, windows
	RequiredExtensions []string          `json:"required_extensions,omitempty"`
	RequiredFunctions  []string          `json:"required_functions,omitempty"`
	RequiredConfig     map[string]string `json:"required_config,omitempty"`
	RequiredLocale     []string          `json:"required_locale,omitempty"`
	RequiredBehavior   []string          `json:"required_behavior,omitempty"`
	AttackPrereqs      []string          `json:"attack_prereqs,omitempty"`
	Notes              []string          `json:"notes,omitempty"`
}

type ApplicabilityAssessment struct {
	State                 ApplicabilityState  `json:"state"`
	ProductMatch          string              `json:"product_match,omitempty"`        // match|mismatch|unknown
	VersionMatch          string              `json:"version_match,omitempty"`        // affected|fixed|unknown|mismatch
	PlatformMatch         string              `json:"platform_match,omitempty"`       // match|mismatch|unknown
	ConfigMatch           string              `json:"config_match,omitempty"`         // match|mismatch|unknown
	ExploitPrereqMatch    string              `json:"exploit_prereq_match,omitempty"` // satisfied|missing|unknown|mismatch
	TargetVersion         string              `json:"target_version,omitempty"`
	AffectedRanges        []VersionConstraint `json:"affected_ranges,omitempty"`
	FixedVersions         []string            `json:"fixed_versions,omitempty"`
	KnownTargetEvidence   []string            `json:"known_target_evidence,omitempty"`
	MissingEvidence       []string            `json:"missing_evidence,omitempty"`
	RequiredPrerequisites []string            `json:"required_prerequisites,omitempty"`
	Reasoning             []string            `json:"reasoning,omitempty"`
	SafeNextStep          string              `json:"safe_next_step,omitempty"`
	Conflicts             []string            `json:"conflicts,omitempty"`
	Sources               []string            `json:"sources,omitempty"`
}

// Finding is structured technical intelligence extracted from a retrieved document.
type Finding struct {
	ID                string              `json:"id"`
	DocumentID        string              `json:"document_id,omitempty"`
	URL               string              `json:"url,omitempty"`
	SourceKind        SourceKind          `json:"source_kind,omitempty"`
	ClaimKind         ClaimKind           `json:"claim_kind,omitempty"`
	Technology        string              `json:"technology,omitempty"`
	ProductNormalized string              `json:"product_normalized,omitempty"`
	Vendor            string              `json:"vendor,omitempty"`
	AffectedVersions  []string            `json:"affected_versions,omitempty"`
	FixedVersions     []string            `json:"fixed_versions,omitempty"`
	AffectedRanges    []VersionConstraint `json:"affected_ranges,omitempty"`
	Conditions        AdvisoryConditions  `json:"conditions,omitempty"`
	RootCause         string              `json:"root_cause,omitempty"`
	Prerequisites     []string            `json:"prerequisites,omitempty"`
	ExploitConditions []string            `json:"exploit_conditions,omitempty"`
	Impact            string              `json:"impact,omitempty"`
	Mitigation        string              `json:"mitigation,omitempty"`
	CVEs              []string            `json:"cves,omitempty"`
	References        []string            `json:"references,omitempty"`
	Confidence        float64             `json:"confidence,omitempty"`
	ExtractedAt       time.Time           `json:"extracted_at"`
}

// TargetEvidenceRef points to investigation evidence used for correlation.
type TargetEvidenceRef struct {
	Kind  string `json:"kind"` // asset|observation|finding|service|note
	ID    string `json:"id,omitempty"`
	Value string `json:"value,omitempty"`
}

// Correlation maps a public finding to target evidence.
type Correlation struct {
	ID                 string                  `json:"id"`
	FindingID          string                  `json:"finding_id,omitempty"`
	InvestigationID    string                  `json:"investigation_id,omitempty"`
	TargetEvidence     []TargetEvidenceRef     `json:"target_evidence,omitempty"`
	ObservedTechnology string                  `json:"observed_technology,omitempty"`
	ObservedVersion    string                  `json:"observed_version,omitempty"`
	Status             CorrelationStatus       `json:"status"`
	Confidence         float64                 `json:"confidence,omitempty"`
	VersionMatch       string                  `json:"version_match,omitempty"` // exact|range|unknown|mismatch
	MissingEvidence    []string                `json:"missing_evidence,omitempty"`
	Contradictions     []string                `json:"contradictions,omitempty"`
	Rationale          string                  `json:"rationale,omitempty"`
	NextStep           string                  `json:"next_step,omitempty"`
	Validated          bool                    `json:"validated,omitempty"`
	CreatedAt          time.Time               `json:"created_at"`
	AdvisoryIDs        []string                `json:"advisory_ids,omitempty"`
	Applicability      ApplicabilityAssessment `json:"applicability,omitempty"`
}

// TechObservation is a concrete technology signal observed on the target.
type TechObservation struct {
	Product      string            `json:"product"`
	Version      string            `json:"version,omitempty"`
	Vendor       string            `json:"vendor,omitempty"`
	Confidence   string            `json:"confidence,omitempty"`
	Source       string            `json:"source,omitempty"`
	CPE          string            `json:"cpe,omitempty"`
	Feature      string            `json:"feature,omitempty"`
	OS           string            `json:"os,omitempty"`            // linux|windows
	WebServer    string            `json:"web_server,omitempty"`    // apache|nginx|iis
	SAPI         string            `json:"sapi,omitempty"`          // mod_php|php-fpm|cgi|fastcgi|cli
	ThreadSafety string            `json:"thread_safety,omitempty"` // zts|nts
	Extensions   []string          `json:"extensions,omitempty"`
	Functions    []string          `json:"functions,omitempty"`
	Config       map[string]string `json:"config,omitempty"`
	Locale       string            `json:"locale,omitempty"`
}

// Evidence is the investigation evidence used to generate research queries.
type Evidence struct {
	InvestigationID string            `json:"investigation_id,omitempty"`
	TargetScope     []string          `json:"target_scope,omitempty"`
	Technologies    []TechObservation `json:"technologies,omitempty"`
	Endpoints       []string          `json:"endpoints,omitempty"`
	AuthSignals     []string          `json:"auth_signals,omitempty"`
	Errors          []string          `json:"errors,omitempty"`
	Hypotheses      []string          `json:"hypotheses,omitempty"`
	KnowledgeGap    string            `json:"knowledge_gap,omitempty"`
}

// QueryPlan is a bounded, evidence-driven set of search queries.
type QueryPlan struct {
	Gap            string   `json:"gap,omitempty"`
	Queries        []Query  `json:"queries,omitempty"`
	Rationale      string   `json:"rationale,omitempty"`
	StopConditions []string `json:"stop_conditions,omitempty"`
}
