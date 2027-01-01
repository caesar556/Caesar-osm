package main

import (
	"strings"

	"caesar-osm/modules/events"
)

// OutputMode controls terminal event verbosity for canonical event streams (§12.3).
type OutputMode string

const (
	OutputNormal  OutputMode = "normal"
	OutputVerbose OutputMode = "verbose"
	OutputDebug   OutputMode = "debug"
)

// ParseOutputMode normalizes a user-supplied output mode flag.
func ParseOutputMode(raw string) OutputMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "verbose", "v":
		return OutputVerbose
	case "debug", "d":
		return OutputDebug
	default:
		return OutputNormal
	}
}

// ShouldDisplayEvent decides whether ev should be shown in mode.
// Failures, approval prompts, blocked tasks, and evidence rejections are NEVER
// hidden in any output mode.
func ShouldDisplayEvent(mode OutputMode, ev events.Event) bool {
	if ev.IsCritical() ||
		ev.Severity == events.SeverityError ||
		ev.Severity == events.SeverityWarn ||
		ev.Type == events.ApprovalRequired ||
		ev.Type == events.EvidenceRejected ||
		ev.Type == events.TaskFailed ||
		ev.Type == events.TaskBlocked {
		return true
	}
	switch mode {
	case OutputDebug:
		return true
	case OutputVerbose:
		return ev.Severity != events.SeverityDebug
	default: // OutputNormal
		switch ev.Type {
		case events.InvestigationStarted, events.InvestigationCompleted,
			events.PhaseStarted, events.PhaseCompleted,
			events.TaskCompleted, events.EvidenceAccepted,
			events.VerificationCompleted, events.AnalysisUpdated:
			return true
		default:
			return false
		}
	}
}
