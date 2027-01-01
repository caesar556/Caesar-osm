// Package runtime defines CAESAR OSM's shared Engine contract, EngineRegistry,
// and narrow Runtime interface through which specialized engines access tool
// resolution, controlled execution, scope checks, evidence recording, events,
// investigation context, and research (§2.2, §6.1, §14.1).
package runtime

import (
	"context"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/scope"
)

// ToolHandle is a validated tool resolved by capability through the Tool Manager.
type ToolHandle struct {
	Name        string            `json:"name"`
	Capability  string            `json:"capability"`
	Version     string            `json:"version,omitempty"`
	Executable  string            `json:"executable,omitempty"`
	Available   bool              `json:"available"`
	Reason      string            `json:"reason,omitempty"`
	InstallHint string            `json:"install_hint,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// ExecRequest describes one controlled command execution request routed
// through the centralized execution boundary.
type ExecRequest struct {
	TaskID   string            `json:"task_id,omitempty"`
	Tool     string            `json:"tool,omitempty"`
	Target   string            `json:"target,omitempty"`
	Command  string            `json:"command"`
	Args     []string          `json:"args,omitempty"`
	WorkDir  string            `json:"work_dir,omitempty"`
	Env      []string          `json:"env,omitempty"`
	Network  bool              `json:"network,omitempty"`
	Timeout  time.Duration     `json:"timeout,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// ExecResult is the captured output and metadata from a controlled execution.
type ExecResult struct {
	ExecutionID string        `json:"execution_id,omitempty"`
	Stdout      string        `json:"stdout,omitempty"`
	Stderr      string        `json:"stderr,omitempty"`
	ExitCode    int           `json:"exit_code"`
	Ran         bool          `json:"ran"`
	TimedOut    bool          `json:"timed_out,omitempty"`
	Blocked     string        `json:"blocked,omitempty"`
	Duration    time.Duration `json:"duration,omitempty"`
}

// InvestigationContext is the read-only investigation metadata visible to engines.
type InvestigationContext struct {
	InvestigationID string   `json:"investigation_id"`
	Scope           string   `json:"scope,omitempty"`
	WorkDir         string   `json:"work_dir,omitempty"`
	Targets         []string `json:"targets,omitempty"`
	Mode            string   `json:"mode,omitempty"`
}

// ResearchItem is a contextual external reference returned via Runtime.Research.
// Research items are knowledge inputs and never substitute for target evidence.
type ResearchItem struct {
	URL         string    `json:"url"`
	Title       string    `json:"title,omitempty"`
	SourceType  string    `json:"source_type,omitempty"`
	Snippet     string    `json:"snippet,omitempty"`
	Reliability string    `json:"reliability,omitempty"`
	RetrievedAt time.Time `json:"retrieved_at"`
}

// Runtime is the narrowly scoped service surface exposed to specialized engines.
// Engines must not bypass Runtime to run arbitrary host commands.
type Runtime interface {
	ResolveTool(ctx context.Context, capability string) (ToolHandle, error)
	Exec(ctx context.Context, req ExecRequest) (ExecResult, error)
	CheckScope(target string) scope.Decision
	RecordEvidence(obs evidence.Obs) (string, error)
	EmitEvent(ev events.Event)
	Context() InvestigationContext
	Research(ctx context.Context, query string) ([]ResearchItem, error)
}

// EngineResult is the structured outcome returned by an Engine execution.
type EngineResult struct {
	Engine        string                `json:"engine"`
	TaskID        string                `json:"task_id,omitempty"`
	Status        blackboard.TaskStatus `json:"status"`
	Summary       string                `json:"summary,omitempty"`
	Outputs       map[string]any        `json:"outputs,omitempty"`
	EvidenceIDs   []string              `json:"evidence_ids,omitempty"`
	NextTasks     []blackboard.Task     `json:"next_tasks,omitempty"`
	BlockedReason string                `json:"blocked_reason,omitempty"`
	Err           string                `json:"error,omitempty"`
	StartedAt     time.Time             `json:"started_at"`
	CompletedAt   time.Time             `json:"completed_at"`
}

// Engine is the shared contract implemented by all specialized security engines
// (recon, web, reverse, exploitation, research, ctf).
type Engine interface {
	Name() string
	Supports(ctx context.Context, task blackboard.Task) bool
	Execute(ctx context.Context, task blackboard.Task, rt Runtime) (*EngineResult, error)
}
