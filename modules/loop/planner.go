package loop

import (
	"context"
	"strings"
)

// AttackPathConfig holds attack-path planner settings (decision guidance; analysis-only).
type AttackPathConfig struct {
	Enabled bool `json:"enabled"`
}

// Normalize returns a normalized copy of the attack-path configuration.
func (c AttackPathConfig) Normalize() AttackPathConfig {
	return c
}

// AttackPathReviewer summarizes the planner reviewer's recommendation for a path.
type AttackPathReviewer struct {
	Recommendation string `json:"recommendation"`
}

// AttackPathLLMContext holds the path nodes and open prerequisites surfaced to the model.
type AttackPathLLMContext struct {
	PathNodes         []string `json:"path_nodes"`
	OpenPrerequisites []string `json:"open_prerequisites"`
}

// AttackPathCandidate describes the candidate path sequence.
type AttackPathCandidate struct {
	Path []string `json:"path"`
}

// AttackPathResult is one ranked attack path from the planner.
type AttackPathResult struct {
	Summary    string               `json:"summary"`
	Score      float64              `json:"score"`
	Valid      bool                 `json:"valid"`
	Reviewer   AttackPathReviewer   `json:"reviewer"`
	LLMContext AttackPathLLMContext `json:"llm_context"`
	Candidate  AttackPathCandidate  `json:"candidate"`
}

// AttackPathSnapshot is an immutable snapshot of discovered attack paths.
type AttackPathSnapshot struct {
	Enabled    bool               `json:"enabled"`
	GraphNodes int                `json:"graph_nodes"`
	GraphEdges int                `json:"graph_edges"`
	Discovered int                `json:"discovered"`
	Results    []AttackPathResult `json:"results"`
}

// AttackPathAlignment records whether a model-selected tool call aligned with planner guidance.
type AttackPathAlignment struct {
	Relation     string   `json:"relation"`
	Aligned      bool     `json:"aligned"`
	MatchedPaths []string `json:"matched_paths,omitempty"`
	MatchedNodes []string `json:"matched_nodes,omitempty"`
	Reason       string   `json:"reason,omitempty"`
}

// PlannerResult is returned by RuntimePlanner.PlannerSnapshot.
type PlannerResult struct {
	Snapshot AttackPathSnapshot
	// EvaluateAlignment optionally scores how a tool call aligned with this snapshot.
	EvaluateAlignment func(tool, args, input string) AttackPathAlignment
}

// RuntimePlanner is the minimal interface Engine needs for attack-path guidance.
type RuntimePlanner interface {
	PlannerSnapshot(ctx context.Context, cfg AttackPathConfig) (PlannerResult, error)
}

// Clean makes untrusted text (model replies, tool output) safe to print: control characters other
// than newline and tab (including C1 controls) become '?'.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && r != '\t' && (r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, strings.ReplaceAll(strings.TrimSuffix(s, "\r"), "\r\n", "\n"))
}
