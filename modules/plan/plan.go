// Package plan provides an explicit, inspectable, revisable investigation
// plan persisted as plan.json (§4.3, §9).
package plan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"caesar-osm/modules/blackboard"
)

// Step is one planned investigation step with explicit contracts.
type Step struct {
	ID                 string                `json:"id"`
	Objective          string                `json:"objective"`
	Engine             string                `json:"engine,omitempty"`
	Preconditions      []string              `json:"preconditions,omitempty"`
	Capabilities       []string              `json:"capabilities,omitempty"`
	ExpectedOutputs    []string              `json:"expected_outputs,omitempty"`
	ScopeRef           string                `json:"scope_ref,omitempty"`
	ApprovalRequired   bool                  `json:"approval_required,omitempty"`
	RiskLevel          string                `json:"risk_level,omitempty"`
	CompletionCriteria []string              `json:"completion_criteria,omitempty"`
	Dependencies       []string              `json:"dependencies,omitempty"`
	Status             blackboard.TaskStatus `json:"status"`
}

// Revision records why a plan was revised, preserving history (§9).
type Revision struct {
	Version int       `json:"version"`
	Reason  string    `json:"reason"`
	Trigger string    `json:"trigger,omitempty"` // rejected_hypothesis | missing_tool | step_failed | new_evidence
	At      time.Time `json:"at"`
}

// Plan is the thread-safe, persistable execution plan for an investigation.
type Plan struct {
	mu              sync.Mutex
	InvestigationID string     `json:"investigation_id"`
	Objective       string     `json:"objective"`
	Version         int        `json:"version"`
	Steps           []Step     `json:"steps"`
	Revisions       []Revision `json:"revisions,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// New creates a new version-1 Plan.
func New(investigationID, objective string, steps []Step) *Plan {
	now := time.Now().UTC()
	for i := range steps {
		if steps[i].Status == "" {
			steps[i].Status = blackboard.TaskPlanned
		}
	}
	return &Plan{
		InvestigationID: investigationID,
		Objective:       objective,
		Version:         1,
		Steps:           append([]Step(nil), steps...),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
}

// Revise replaces Steps and records a Revision explaining why the plan changed.
func (p *Plan) Revise(trigger, reason string, steps []Step) error {
	if p == nil {
		return errors.New("plan: nil plan")
	}
	if reason == "" {
		return errors.New("plan: revision reason is required")
	}
	now := time.Now().UTC()
	for i := range steps {
		if steps[i].Status == "" {
			steps[i].Status = blackboard.TaskPlanned
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Version++
	p.Steps = append([]Step(nil), steps...)
	p.Revisions = append(p.Revisions, Revision{
		Version: p.Version,
		Reason:  reason,
		Trigger: trigger,
		At:      now,
	})
	p.UpdatedAt = now
	return nil
}

// UpdateStepStatus validates and updates a single step's lifecycle status.
func (p *Plan) UpdateStepStatus(id string, status blackboard.TaskStatus) error {
	if p == nil {
		return errors.New("plan: nil plan")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.Steps {
		if p.Steps[i].ID == id {
			if !blackboard.CanTransitionTask(p.Steps[i].Status, status) {
				return fmt.Errorf("plan: invalid step transition %q -> %q", p.Steps[i].Status, status)
			}
			p.Steps[i].Status = status
			p.UpdatedAt = time.Now().UTC()
			return nil
		}
	}
	return fmt.Errorf("plan: step %q not found", id)
}

// Save writes the plan atomically as formatted JSON (plan.json).
func (p *Plan) Save(path string) error {
	if p == nil {
		return errors.New("plan: nil plan")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	p.mu.Lock()
	raw, err := json.MarshalIndent(p, "", "  ")
	p.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a persisted Plan from path.
func Load(path string) (*Plan, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
