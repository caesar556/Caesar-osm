package loop

import "caesar-osm/modules/events"

// ToCanonicalEvent converts a loop.Event into a canonical events.Event so
// loggers, reporters, and TUI consumers can share one structured stream.
func ToCanonicalEvent(investigationID, taskID string, ev Event) events.Event {
	out := events.Event{
		InvestigationID: investigationID,
		TaskID:          taskID,
		Source:          "loop",
		Severity:        events.SeverityInfo,
		Message:         Clean(ev.Text),
	}
	switch ev.Kind {
	case "step":
		out.Type = events.AnalysisUpdated
		out.Payload = map[string]any{
			"step":   ev.Step,
			"prompt": ev.Prompt,
			"gen":    ev.Gen,
			"tps":    ev.TPS,
			"sub":    ev.Sub,
		}
	case "tool":
		out.Type = events.ToolCompleted
		out.Message = ev.Tool
		out.Payload = map[string]any{
			"tool": ev.Tool,
			"args": Clean(ev.Args),
			"out":  Clean(ev.Out),
			"ran":  ev.Result.Ran,
			"exit": ev.Result.Exit,
			"sub":  ev.Sub,
		}
	case "verdict":
		if ev.Verdict.OK {
			out.Type = events.EvidenceAccepted
		} else {
			out.Type = events.EvidenceRejected
			out.Severity = events.SeverityWarn
		}
		out.Message = Clean(ev.Verdict.Claim)
		out.Payload = map[string]any{
			"claim":   Clean(ev.Verdict.Claim),
			"exec_id": ev.Verdict.ExecID,
			"reason":  Clean(ev.Verdict.Reason),
			"ok":      ev.Verdict.OK,
		}
	case "answer":
		out.Type = events.TaskCompleted
		out.Message = Clean(ev.Text)
	default:
		out.Type = events.AnalysisUpdated
	}
	out.Normalize()
	return out
}
