// Package reverse implements the Reverse Engineering Engine behind runtime.Engine.
// It coordinates deterministic binary profiling, format dispatch, capability-based
// static/dynamic/decompiler/debugger adapters, unpacking/obfuscation provenance,
// and independent solution verification.
package reverse

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/reverse/formats"
	"caesar-osm/modules/reverse/obfuscation"
	"caesar-osm/modules/reverse/profiler"
	"caesar-osm/modules/runtime"
)

// Capabilities lists the capability tags served by the Reverse Engineering Engine.
var Capabilities = []string{
	"file-profiling",
	"binary-inspection",
	"elf-inspection",
	"pe-inspection",
	"symbol-inspection",
	"hex-inspection",
	"static-binary-analysis",
	"disassembly",
	"decompilation",
	"dotnet-analysis",
	"dotnet-decompilation",
	"dotnet-disassembly",
	"dotnet-deobfuscation",
	"java-analysis",
	"java-decompilation",
	"android-analysis",
	"python-decompilation",
	"runtime-tracing",
	"syscall-tracing",
	"library-tracing",
	"dynamic-debugging",
	"linux-debugging",
	"unpacking",
	"binary-mitigations",
	"symbolic-execution",
}

// Engine implements runtime.Engine for reverse engineering tasks.
type Engine struct{}

// New returns a new Reverse Engineering Engine.
func New() *Engine { return &Engine{} }

// Name returns the canonical engine name.
func (e *Engine) Name() string { return "reverse" }

// Supports reports whether this engine can handle task.
func (e *Engine) Supports(_ context.Context, task blackboard.Task) bool {
	if strings.EqualFold(task.Engine, "reverse") {
		return true
	}
	for _, capName := range task.Capabilities {
		if slices.ContainsFunc(Capabilities, func(rc string) bool {
			return strings.EqualFold(rc, capName)
		}) {
			return true
		}
	}
	return false
}

// Execute profiles the target artifact deterministically, dispatches a format
// workflow plan, resolves requested capabilities through Runtime (degrading
// cleanly to an actionable TaskBlocked result when a required capability is
// missing), records provenance evidence, and emits canonical events.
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
		res.BlockedReason = "reverse: runtime is required"
		res.CompletedAt = time.Now().UTC()
		return res, fmt.Errorf("%s", res.BlockedReason)
	}

	target := strings.TrimSpace(task.ScopeRef)
	if target != "" {
		if _, err := os.Stat(target); err != nil {
			// Non-local target: enforce scope check (fail-closed).
			dec := rt.CheckScope(target)
			if !dec.Allowed {
				res.Status = blackboard.TaskBlocked
				res.BlockedReason = "reverse: target out of scope: " + dec.Reason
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
		}
	}

	// Resolve explicitly requested capabilities via ToolManager boundary.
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

	// Deterministic local profiling if target exists on disk.
	var summary string
	if target != "" {
		if data, err := os.ReadFile(target); err == nil {
			p := profiler.InspectBytes(data, target)
			usedTools := profiler.EnrichWithRuntime(ctx, rt, &p)
			plan := formats.Plan(p)
			indicators := obfuscation.AnalyzeBytes(data)

			var missingOptional []string
			for _, capName := range plan.Capabilities {
				h, err := rt.ResolveTool(ctx, capName)
				if err != nil || !h.Available {
					missingOptional = append(missingOptional, capName)
				} else if _, exists := resolved[capName]; !exists {
					resolved[capName] = h.Name
				}
			}

			res.Outputs["profile"] = p
			res.Outputs["dispatch_plan"] = plan
			res.Outputs["obfuscation_indicators"] = indicators
			res.Outputs["profiler_tools_used"] = usedTools
			res.Outputs["missing_optional_capabilities"] = missingOptional

			summary = fmt.Sprintf("profiled %s (%s, arch=%s, sha256=%.12s, entropy=%.2f)",
				target, p.Format, p.Arch, p.SHA256, p.Entropy)
		} else {
			summary = fmt.Sprintf("reverse task prepared for %s", target)
		}
	} else {
		summary = "reverse engine ready (no target path provided)"
	}

	if evID, err := rt.RecordEvidence(evidence.Obs{
		Tool:   "reverse",
		Target: target,
		Input:  task.Text,
		Out:    summary,
		Ran:    true,
		Scope:  task.ScopeRef,
	}); err == nil && evID != "" {
		res.EvidenceIDs = append(res.EvidenceIDs, evID)
		rt.EmitEvent(events.Event{
			TaskID:  task.ID,
			Type:    events.EvidenceRecorded,
			Source:  e.Name(),
			Message: "reverse profile recorded",
			Payload: map[string]any{"evidence_id": evID},
		})
	}

	rt.EmitEvent(events.Event{
		TaskID:  task.ID,
		Type:    events.AnalysisUpdated,
		Source:  e.Name(),
		Message: summary,
	})

	res.Status = blackboard.TaskCompleted
	res.Summary = summary
	res.CompletedAt = time.Now().UTC()
	return res, nil
}
