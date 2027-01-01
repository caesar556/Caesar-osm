package evidence

// Obs represents one executed tool call.
type Obs struct {
	ID    string `json:"id"`
	Tool  string `json:"tool,omitempty"`
	Input string `json:"input"`
	// Args is the raw call arguments (e.g. full os_script source). It is used
	// only for provenance checks so self-authored flag literals cannot pass as
	// tool-discovered evidence.
	Args    string `json:"-"`
	Out     string `json:"out,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Ran     bool   `json:"ran,omitempty"`
	Blocked  bool       `json:"blocked,omitempty"`
	Scope    string     `json:"scope,omitempty"`
	Target   string     `json:"target,omitempty"`
	Category Category   `json:"category,omitempty"`
	Trust    TrustLevel `json:"trust,omitempty"`
}

// Claim is a structured vulnerability assertion submitted to the Evidence Gate.
type Claim struct {
	Kind      string            `json:"kind"`
	Statement string            `json:"statement"`
	Target    string            `json:"target,omitempty"`
	Scope     string            `json:"scope,omitempty"`
	Fields    map[string]string `json:"fields,omitempty"`
	ExecIDs   []string          `json:"exec_ids"`
}

// KindTemplate defines the required structured fields and evidence signals for a finding kind.
type KindTemplate struct {
	ID              string   `json:"id"`
	RequiredFields  []string `json:"required_fields,omitempty"`
	EvidenceFields  []string `json:"evidence_fields,omitempty"`
	RequiredSignals []string `json:"required_signals,omitempty"`
}

// Verdict represents the verification result.
type Verdict struct {
	Claim           string  `json:"claim"`
	Given           string  `json:"given,omitempty"`
	OK              bool    `json:"ok"`
	ExecID          string  `json:"exec_id,omitempty"`
	Reason          string  `json:"reason,omitempty"`
	Source          string  `json:"source,omitempty"`
	Confidence      float64 `json:"confidence,omitempty"`
	Freshness       string  `json:"freshness,omitempty"`
	Status          string  `json:"status,omitempty"`
	FindingID       string  `json:"finding_id,omitempty"`
	CorrelationID   string  `json:"correlation_id,omitempty"`
	CandidateStatus string  `json:"candidate_status,omitempty"`
	ObservedAt      string  `json:"observed_at,omitempty"`
}

// Finding represents a security finding submitted for verification.
type Finding struct {
	ID              string   `json:"id"`
	Type            string   `json:"type"`
	Target          string   `json:"target"`
	Scope           string   `json:"scope"`
	Title           string   `json:"title"`
	EvidenceIDs     []string `json:"evidence_ids"`
	RequiredSignals []string `json:"required_signals"`
}

// FindingResult contains the verification result and its evidence.
type FindingResult struct {
	FindingID         string   `json:"finding_id"`
	Title             string   `json:"title"`
	Status            string   `json:"status"`
	Confirmed         bool     `json:"confirmed"`
	Evidence          []string `json:"evidence"`
	Missing           []string `json:"missing"`
	Reason            string   `json:"reason"`
	EvidenceSatisfied bool     `json:"evidence_satisfied"`
}
