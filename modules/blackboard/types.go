package blackboard

import (
	"sync"
	"time"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/evidence"
)

// Exec is one recorded tool execution.
type Exec struct {
	ID             string    `json:"id"`
	ExecutionID    string    `json:"execution_id,omitempty"`
	Tool           string    `json:"tool"`
	Target         string    `json:"target,omitempty"`
	Input          string    `json:"input"`
	Args           string    `json:"args,omitempty"`
	Out            string    `json:"out"`
	SHA256         string    `json:"sha256"`
	Ran            bool      `json:"ran"`
	Scope          string    `json:"scope,omitempty"`
	ExitCode       int       `json:"exit_code,omitempty"`
	ExitKnown      bool      `json:"exit_known,omitempty"`
	DurationMS     int64     `json:"duration_ms,omitempty"`
	OutputCaptured bool      `json:"output_captured,omitempty"`
	TimedOut       bool      `json:"timed_out,omitempty"`
	Time           time.Time `json:"time"`
}

// Task is one step of the model's task list.
type Task struct {
	Text string `json:"text"`
	Done bool   `json:"done"`
}

// Failed is a blocked or refused tool attempt.
type Failed struct {
	Input  string `json:"input"`
	Reason string `json:"reason"`
}

// HypothesisRecord persists a hypothesis summary in blackboard state without creating package cycles.
type HypothesisRecord struct {
	ID              string    `json:"id"`
	CorrelationID   string    `json:"correlation_id,omitempty"`
	AssetRef        string    `json:"asset_ref"`
	ServiceIdentity string    `json:"service_identity,omitempty"`
	DiscoverySource string    `json:"discovery_source,omitempty"`
	VulnClass       string    `json:"vuln_class"`
	Statement       string    `json:"statement"`
	RequiredProof   string    `json:"required_proof"`
	Status          string    `json:"status"`
	Confidence      float64   `json:"confidence,omitempty"`
	Reason          string    `json:"reason,omitempty"`
	EvidenceIDs     []string  `json:"evidence_ids,omitempty"`
	LastChangedAt   time.Time `json:"last_changed_at,omitempty"`
}

func cloneHypotheses(in []HypothesisRecord) []HypothesisRecord {
	out := append([]HypothesisRecord(nil), in...)
	for i := range out {
		out[i].EvidenceIDs = append([]string(nil), in[i].EvidenceIDs...)
	}
	return out
}

// ResearchRecord persists a research provenance entry in blackboard state.
type ResearchRecord struct {
	Query      string  `json:"query"`
	Source     string  `json:"source"`
	URL        string  `json:"url"`
	Claim      string  `json:"claim"`
	Confidence float64 `json:"confidence"`
}

// PendingDestructive tracks an in-flight destructive action so a crashed/resumed
// session requires explicit human confirmation before retrying it.
type PendingDestructive struct {
	Tool        string    `json:"tool"`
	Input       string    `json:"input"`
	Target      string    `json:"target,omitempty"`
	RequestedAt time.Time `json:"requested_at"`
}

// State is the engagement state.
// All mutable fields are private and must be accessed through methods.
type State struct {
	task    string
	scope   string
	assets  []string
	attempt int
	steps   int
	status  string

	execs              []Exec
	findings           []evidence.Verdict
	failed             []Failed
	tasks              []Task
	graph              attackgraph.Snapshot
	coverage           []coverage.CoverageCell
	hypotheses         []HypothesisRecord
	research           []ResearchRecord
	pendingDestructive *PendingDestructive

	path string

	version uint64
	mu      sync.Mutex
	parent  *State
}

// stateJSON is the stable state.json wire format.
// Existing field names are kept for compatibility.
type stateJSON struct {
	SchemaVersion      int                     `json:"schema_version,omitempty"`
	IntegritySHA256    string                  `json:"integrity_sha256,omitempty"`
	Task               string                  `json:"task"`
	Scope              string                  `json:"scope"`
	Assets             []string                `json:"assets"`
	Attempt            int                     `json:"attempt"`
	Steps              int                     `json:"steps"`
	Status             string                  `json:"status"`
	Execs              []Exec                  `json:"execs"`
	Findings           []evidence.Verdict      `json:"findings"`
	Failed             []Failed                `json:"failed"`
	Tasks              []Task                  `json:"tasks,omitempty"`
	Graph              attackgraph.Snapshot    `json:"graph,omitempty"`
	Coverage           []coverage.CoverageCell `json:"coverage,omitempty"`
	Hypotheses         []HypothesisRecord      `json:"hypotheses,omitempty"`
	Research           []ResearchRecord        `json:"research,omitempty"`
	PendingDestructive *PendingDestructive     `json:"pending_destructive,omitempty"`
}

// Snapshot is an immutable copy for planner and analysis consumers.
type Snapshot struct {
	Task               string
	Scope              string
	Assets             []string
	Attempt            int
	Steps              int
	Status             string
	Execs              []Exec
	Findings           []evidence.Verdict
	Failed             []Failed
	Tasks              []Task
	Graph              attackgraph.Snapshot
	Coverage           []coverage.CoverageCell
	Hypotheses         []HypothesisRecord
	Research           []ResearchRecord
	PendingDestructive *PendingDestructive
	Version            uint64
}

// BlackboardSnapshot is the planner-facing snapshot name.
type BlackboardSnapshot = Snapshot
