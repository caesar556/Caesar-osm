// Package solver manages analysis scripts and candidate solutions produced
// during reverse engineering. Every candidate starts as unverified until
// independently validated by modules/reverse/verification.
package solver

import (
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/evidence"
)

// Candidate is a proposed solution, flag, key, or input produced by analysis.
// It is never trusted until independently verified against the original target.
type Candidate struct {
	ID             string              `json:"id"`
	Value          string              `json:"value"`
	Source         string              `json:"source,omitempty"`
	ScriptPath     string              `json:"script_path,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
	Verified       bool                `json:"verified"`
	Rejected       bool                `json:"rejected,omitempty"`
	RejectReason   string              `json:"reject_reason,omitempty"`
	VerificationID string              `json:"verification_id,omitempty"`
	Trust          evidence.TrustLevel `json:"trust"`
}

// Workspace tracks analysis scripts and candidate solutions for a single target.
type Workspace struct {
	Target     string      `json:"target"`
	Scripts    []string    `json:"scripts,omitempty"`
	Candidates []Candidate `json:"candidates,omitempty"`
}

// NewWorkspace returns an empty solver Workspace for target.
func NewWorkspace(target string) *Workspace {
	return &Workspace{Target: target}
}

// AddScript registers an analysis script path in the workspace.
func (w *Workspace) AddScript(path string) {
	p := strings.TrimSpace(path)
	if p == "" {
		return
	}
	for _, s := range w.Scripts {
		if s == p {
			return
		}
	}
	w.Scripts = append(w.Scripts, p)
}

// AddCandidate records a new unverified candidate solution.
func (w *Workspace) AddCandidate(value, source, scriptPath string) (Candidate, error) {
	if strings.TrimSpace(value) == "" {
		return Candidate{}, fmt.Errorf("solver: candidate value is required")
	}
	c := Candidate{
		ID:         fmt.Sprintf("cand-%d", len(w.Candidates)+1),
		Value:      value,
		Source:     strings.TrimSpace(source),
		ScriptPath: strings.TrimSpace(scriptPath),
		CreatedAt:  time.Now().UTC(),
		Verified:   false,
		Trust:      evidence.TrustUnverified,
	}
	w.Candidates = append(w.Candidates, c)
	return c, nil
}

// MarkVerified marks a candidate as independently verified with its verification ID.
func (w *Workspace) MarkVerified(id, verificationID string) bool {
	for i := range w.Candidates {
		if w.Candidates[i].ID == id {
			w.Candidates[i].Verified = true
			w.Candidates[i].Rejected = false
			w.Candidates[i].RejectReason = ""
			w.Candidates[i].VerificationID = verificationID
			w.Candidates[i].Trust = evidence.TrustVerifiedTarget
			return true
		}
	}
	return false
}

// MarkRejected records why a candidate failed independent verification.
func (w *Workspace) MarkRejected(id, reason string) bool {
	for i := range w.Candidates {
		if w.Candidates[i].ID == id {
			w.Candidates[i].Verified = false
			w.Candidates[i].Rejected = true
			w.Candidates[i].RejectReason = reason
			w.Candidates[i].Trust = evidence.TrustUnverified
			return true
		}
	}
	return false
}

// Unverified returns all candidates that have not yet been independently verified.
func (w *Workspace) Unverified() []Candidate {
	var out []Candidate
	for _, c := range w.Candidates {
		if !c.Verified {
			out = append(out, c)
		}
	}
	return out
}
