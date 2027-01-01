package blackboard

import (
	"fmt"
	"slices"
	"time"
)

// Standard hypothesis lifecycle statuses (§9).
const (
	HypothesisUnconfirmed = "unconfirmed"
	HypothesisTesting     = "testing"
	HypothesisConfirmed   = "confirmed"
	HypothesisRejected    = "rejected"
	HypothesisUnresolved  = "unresolved"
)

var validHypothesisTransitions = map[string][]string{
	HypothesisUnconfirmed: {HypothesisTesting, HypothesisRejected, HypothesisUnresolved},
	HypothesisTesting:     {HypothesisConfirmed, HypothesisRejected, HypothesisUnresolved},
	HypothesisUnresolved:  {HypothesisTesting, HypothesisConfirmed, HypothesisRejected},
}

// CanTransitionHypothesis reports whether moving from -> to is allowed.
func CanTransitionHypothesis(from, to string) bool {
	if from == "" {
		from = HypothesisUnconfirmed
	}
	if from == to {
		return true
	}
	return slices.Contains(validHypothesisTransitions[from], to)
}

// TransitionTo validates and updates the hypothesis status with timestamps.
func (h *HypothesisRecord) TransitionTo(to, reason string, now time.Time) error {
	if h == nil {
		return fmt.Errorf("blackboard: nil hypothesis")
	}
	from := h.Status
	if !CanTransitionHypothesis(from, to) {
		return fmt.Errorf("blackboard: invalid hypothesis transition %q -> %q", from, to)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if h.CreatedAt.IsZero() {
		h.CreatedAt = now
	}
	h.Status = to
	if reason != "" {
		h.Reason = reason
	}
	h.UpdatedAt = now
	h.LastChangedAt = now
	return nil
}

// AddSupportingEvidence links an evidence ID supporting this hypothesis (deduplicated).
func (h *HypothesisRecord) AddSupportingEvidence(id string) {
	if h == nil || id == "" {
		return
	}
	if !slices.Contains(h.SupportingEvidenceIDs, id) {
		h.SupportingEvidenceIDs = append(h.SupportingEvidenceIDs, id)
	}
	if !slices.Contains(h.EvidenceIDs, id) {
		h.EvidenceIDs = append(h.EvidenceIDs, id)
	}
}

// AddContradictingEvidence links an evidence ID contradicting this hypothesis (deduplicated).
func (h *HypothesisRecord) AddContradictingEvidence(id string) {
	if h == nil || id == "" {
		return
	}
	if !slices.Contains(h.ContradictingEvidenceIDs, id) {
		h.ContradictingEvidenceIDs = append(h.ContradictingEvidenceIDs, id)
	}
}
