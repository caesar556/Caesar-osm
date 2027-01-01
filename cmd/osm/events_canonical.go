package main

import "caesar-osm/modules/events"

// EmitCanonical adapts a canonical events.Event into the EventBus without
// dropping critical lifecycle, evidence, verification, or approval events.
func (b *EventBus) EmitCanonical(ev events.Event) {
	if b == nil {
		return
	}
	ev.Normalize()
	ui := UIEvent{
		Time:   ev.Timestamp,
		Text:   ev.Message,
		Status: string(ev.Type),
	}
	switch ev.Type {
	case events.PhaseStarted, events.PhaseCompleted:
		ui.Kind = EvPhase
	case events.ToolStarted:
		ui.Kind = EvToolStart
		if tool, ok := ev.Payload["tool"].(string); ok {
			ui.Tool = tool
		}
	case events.ToolCompleted:
		ui.Kind = EvToolDone
		if tool, ok := ev.Payload["tool"].(string); ok {
			ui.Tool = tool
		}
		if execID, ok := ev.Payload["execution_id"].(string); ok {
			ui.ExecID = execID
		}
	case events.EvidenceAccepted, events.EvidenceRejected:
		ui.Kind = EvVerdict
	case events.TaskCompleted, events.InvestigationCompleted:
		ui.Kind = EvNote
	default:
		ui.Kind = EvNote
	}
	if ev.IsCritical() {
		b.EmitCritical(ui)
	} else {
		b.EmitStream(ui)
	}
}

// CanonicalSink exposes EventBus as an events.Sink.
func (b *EventBus) CanonicalSink() events.Sink {
	return events.SinkFunc(b.EmitCanonical)
}
