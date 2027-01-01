package blackboard

import (
	"testing"
	"time"
)

func TestHypothesisLifecycleAndEvidenceLinks(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	h := HypothesisRecord{ID: "h-1", Statement: "uses SHA-256 comparison", ProposedTest: "trace compare fn"}

	if err := h.TransitionTo(HypothesisTesting, "running debugger", now); err != nil {
		t.Fatal(err)
	}
	h.AddSupportingEvidence("obs-1")
	h.AddSupportingEvidence("obs-1") // dedup
	h.AddContradictingEvidence("obs-2")
	if len(h.SupportingEvidenceIDs) != 1 || len(h.ContradictingEvidenceIDs) != 1 {
		t.Fatalf("unexpected evidence lists: %+v", h)
	}
	if err := h.TransitionTo(HypothesisRejected, "actually XOR", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if h.Status != HypothesisRejected || h.CreatedAt.IsZero() || h.UpdatedAt.IsZero() {
		t.Fatalf("unexpected hypothesis state: %+v", h)
	}
	if err := h.TransitionTo(HypothesisConfirmed, "invalid", now.Add(2*time.Second)); err == nil {
		t.Fatal("expected rejected -> confirmed to be invalid")
	}
}
