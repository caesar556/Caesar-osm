package loop

import "caesar-osm/modules/events"

// emitCanonical publishes a normalized canonical event when EventSink is configured.
func (e *Engine) emitCanonical(ev events.Event) {
	if e == nil || e.EventSink == nil {
		return
	}
	if ev.Source == "" {
		ev.Source = "loop"
	}
	ev.Normalize()
	e.EventSink.Emit(ev)
}

func (e *Engine) emitReviewEvent(claim string, dec ReviewDecision) {
	evType := events.VerificationCompleted
	sev := events.SeverityInfo
	if dec.Status == "rejected" {
		evType = events.EvidenceRejected
		sev = events.SeverityWarn
	} else if dec.Status == "concurred" {
		evType = events.EvidenceAccepted
	}
	e.emitCanonical(events.Event{
		CorrelationID: dec.CorrelationID,
		Type:          evType,
		Source:        "reviewer",
		Severity:      sev,
		Message:       Clean(claim),
		Payload: map[string]any{
			"status":           dec.Status,
			"candidate_status": dec.CandidateStatus,
			"concurred":        dec.Concurred,
			"reason":           Clean(dec.Reason),
			"evidence_ids":     dec.EvidenceIDs,
		},
	})
}

// EmitReplanEvent publishes a structured event when the orchestrator revises its plan.
func (e *Engine) EmitReplanEvent(trigger, reason string, version int) {
	e.emitCanonical(events.Event{
		Type:     events.AnalysisUpdated,
		Source:   "orchestrator",
		Severity: events.SeverityInfo,
		Message:  "plan revised: " + Clean(reason),
		Payload: map[string]any{
			"trigger": trigger,
			"version": version,
		},
	})
}
