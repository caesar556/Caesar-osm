package main

import (
	"testing"

	"caesar-osm/modules/events"
)

func TestOutputModeFilteringAndCriticalVisibility(t *testing.T) {
	critical := []events.Event{
		{Type: events.TaskFailed, Severity: events.SeverityError, Message: "boom"},
		{Type: events.TaskBlocked, Severity: events.SeverityWarn, Message: "blocked"},
		{Type: events.ApprovalRequired, Severity: events.SeverityWarn, Message: "approve?"},
		{Type: events.EvidenceRejected, Severity: events.SeverityWarn, Message: "rejected"},
	}
	for _, mode := range []OutputMode{OutputNormal, OutputVerbose, OutputDebug} {
		for _, ev := range critical {
			if !ShouldDisplayEvent(mode, ev) {
				t.Fatalf("critical event %s MUST be visible in mode %s", ev.Type, mode)
			}
		}
	}

	debugEv := events.Event{Type: events.AnalysisUpdated, Severity: events.SeverityDebug, Message: "trace"}
	if ShouldDisplayEvent(OutputVerbose, debugEv) {
		t.Fatal("debug event should be hidden in verbose mode")
	}
	if !ShouldDisplayEvent(OutputDebug, debugEv) {
		t.Fatal("debug event should be visible in debug mode")
	}
	if ShouldDisplayEvent(OutputNormal, events.Event{Type: events.ToolStarted, Severity: events.SeverityInfo}) {
		t.Fatal("tool.started info event should be suppressed in normal mode")
	}
	if !ShouldDisplayEvent(OutputVerbose, events.Event{Type: events.ToolStarted, Severity: events.SeverityInfo}) {
		t.Fatal("tool.started info event should be visible in verbose mode")
	}
}
