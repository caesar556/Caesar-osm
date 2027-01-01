package webengine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/runtime"
)

// Capabilities lists the capability tags served by the Web Security Engine.
var Capabilities = []string{
	"http-enumeration",
	"web-crawling",
	"web-fuzzing",
	"web-scanning",
	"proxy-inspection",
	"template-scanning",
	"sql-injection",
	"web-exploitation",
}

// DefaultStages defines the ordered workflow stages for web assessments.
var DefaultStages = []Stage{
	StageNormalize,
	StageConfig,
	StageAuth,
	StageInput,
	StageValidation,
}

// Engine implements runtime.Engine for web security investigations.
type Engine struct{}

// New returns a new Web Security Engine.
func New() *Engine { return &Engine{} }

// Name returns the canonical engine name.
func (e *Engine) Name() string { return "web" }

// Supports reports whether this engine can handle task.
func (e *Engine) Supports(_ context.Context, task blackboard.Task) bool {
	if strings.EqualFold(task.Engine, "web") {
		return true
	}
	for _, capName := range task.Capabilities {
		if slices.ContainsFunc(Capabilities, func(wc string) bool {
			return strings.EqualFold(wc, capName)
		}) {
			return true
		}
	}
	return false
}

// Execute validates scope, resolves required capabilities via Runtime, emits
// structured workflow stage events, and records a baseline assessment entry.
func (e *Engine) Execute(ctx context.Context, task blackboard.Task, rt runtime.Runtime) (*runtime.EngineResult, error) {
	started := time.Now().UTC()
	res := &runtime.EngineResult{
		Engine:    e.Name(),
		TaskID:    task.ID,
		StartedAt: started,
		Outputs:   map[string]any{},
	}
	if rt == nil {
		res.Status = blackboard.TaskBlocked
		res.BlockedReason = "web: runtime is required"
		res.CompletedAt = time.Now().UTC()
		return res, fmt.Errorf("%s", res.BlockedReason)
	}

	targets := runtime.SplitTargets(task.ScopeRef)
	var inScope []string
	for _, t := range targets {
		if rt.CheckScope(t).Allowed {
			inScope = append(inScope, t)
		}
	}
	if len(targets) > 0 && len(inScope) == 0 {
		res.Status = blackboard.TaskBlocked
		res.BlockedReason = "web: all targets out of scope"
		res.CompletedAt = time.Now().UTC()
		rt.EmitEvent(events.Event{
			TaskID:   task.ID,
			Type:     events.TaskBlocked,
			Source:   e.Name(),
			Severity: events.SeverityWarn,
			Message:  res.BlockedReason,
		})
		return res, nil
	}

	resolved := map[string]string{}
	for _, capName := range task.Capabilities {
		h, err := rt.ResolveTool(ctx, capName)
		if err != nil || !h.Available {
			reason := fmt.Sprintf("capability %q unavailable", capName)
			if h.Reason != "" {
				reason += ": " + h.Reason
			}
			res.Status = blackboard.TaskBlocked
			res.BlockedReason = reason
			res.CompletedAt = time.Now().UTC()
			rt.EmitEvent(events.Event{
				TaskID:   task.ID,
				Type:     events.TaskBlocked,
				Source:   e.Name(),
				Severity: events.SeverityWarn,
				Message:  reason,
				Payload:  map[string]any{"capability": capName, "install_hint": h.InstallHint},
			})
			return res, nil
		}
		resolved[capName] = h.Name
	}

	res.Outputs["resolved_tools"] = resolved
	res.Outputs["stages"] = DefaultStages
	res.Outputs["targets"] = inScope

	if evID, err := rt.RecordEvidence(evidence.Obs{
		Tool:   "web",
		Target: strings.Join(inScope, ","),
		Input:  task.Text,
		Out:    fmt.Sprintf("web workflow initialized for %d target(s) across %d stage(s)", len(inScope), len(DefaultStages)),
		Ran:    true,
		Scope:  task.ScopeRef,
	}); err == nil && evID != "" {
		res.EvidenceIDs = append(res.EvidenceIDs, evID)
		rt.EmitEvent(events.Event{
			TaskID:  task.ID,
			Type:    events.EvidenceRecorded,
			Source:  e.Name(),
			Message: "web assessment initialized",
			Payload: map[string]any{"evidence_id": evID},
		})
	}

	rt.EmitEvent(events.Event{
		TaskID:  task.ID,
		Type:    events.AnalysisUpdated,
		Source:  e.Name(),
		Message: "web workflow stages prepared",
		Payload: map[string]any{"targets": inScope, "stage_count": len(DefaultStages)},
	})

	res.Status = blackboard.TaskCompleted
	res.Summary = fmt.Sprintf("web assessment prepared for %d in-scope target(s)", len(inScope))
	res.CompletedAt = time.Now().UTC()
	return res, nil
}
