package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/osexec"
	"caesar-osm/modules/scope"
)

// DefaultRuntime is a composable implementation of Runtime that enforces
// fail-closed scope checks and routes events, execution, tool resolution,
// evidence, and research through explicit injected dependencies.
type DefaultRuntime struct {
	CtxInfo  InvestigationContext
	Policy   *scope.Policy
	Events   events.Sink
	Executor *osexec.Engine

	ResolveFn  func(ctx context.Context, capability string) (ToolHandle, error)
	ExecFn     func(ctx context.Context, req ExecRequest) (ExecResult, error)
	EvidenceFn func(obs evidence.Obs) (string, error)
	ResearchFn func(ctx context.Context, query string) ([]ResearchItem, error)
}

// Context returns the read-only investigation context.
func (d *DefaultRuntime) Context() InvestigationContext {
	if d == nil {
		return InvestigationContext{}
	}
	return d.CtxInfo
}

// CheckScope fails closed when no scope.Policy is configured.
func (d *DefaultRuntime) CheckScope(target string) scope.Decision {
	if d == nil || d.Policy == nil {
		return scope.Decision{Allowed: false, Target: target, Reason: "no scope policy configured (fail-closed)"}
	}
	return d.Policy.Allows(target)
}

// EmitEvent forwards ev to the configured event sink after enriching
// InvestigationID when empty.
func (d *DefaultRuntime) EmitEvent(ev events.Event) {
	if d == nil || d.Events == nil {
		return
	}
	if ev.InvestigationID == "" {
		ev.InvestigationID = d.CtxInfo.InvestigationID
	}
	ev.Normalize()
	d.Events.Emit(ev)
}

// ResolveTool resolves a capability via ResolveFn.
func (d *DefaultRuntime) ResolveTool(ctx context.Context, capability string) (ToolHandle, error) {
	if d == nil || d.ResolveFn == nil {
		return ToolHandle{Capability: capability, Available: false, Reason: "no tool resolver configured"},
			errors.New("runtime: no tool resolver configured")
	}
	return d.ResolveFn(ctx, capability)
}

// RecordEvidence records an observation via EvidenceFn.
func (d *DefaultRuntime) RecordEvidence(obs evidence.Obs) (string, error) {
	if d == nil || d.EvidenceFn == nil {
		return "", errors.New("runtime: no evidence recorder configured")
	}
	return d.EvidenceFn(obs)
}

// Research retrieves external references via ResearchFn.
func (d *DefaultRuntime) Research(ctx context.Context, query string) ([]ResearchItem, error) {
	if d == nil || d.ResearchFn == nil {
		return nil, errors.New("runtime: no research provider configured")
	}
	return d.ResearchFn(ctx, query)
}

// Exec routes controlled command execution through ExecFn when set, or through
// the centralized osexec.Engine boundary. It fails closed on scope violations
// when a Target is provided and emits canonical tool.started/tool.completed events.
func (d *DefaultRuntime) Exec(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if d == nil {
		return ExecResult{Blocked: "nil runtime"}, errors.New("runtime: nil runtime")
	}
	if req.Target != "" {
		dec := d.CheckScope(req.Target)
		if !dec.Allowed {
			res := ExecResult{Blocked: dec.Reason, ExitCode: -1}
			d.EmitEvent(events.Event{
				TaskID:   req.TaskID,
				Type:     events.ToolCompleted,
				Source:   "runtime",
				Severity: events.SeverityWarn,
				Message:  "execution blocked by scope: " + dec.Reason,
				Payload:  map[string]any{"tool": req.Tool, "target": req.Target, "blocked": dec.Reason},
			})
			return res, fmt.Errorf("runtime: scope blocked: %s", dec.Reason)
		}
	}

	d.EmitEvent(events.Event{
		TaskID:  req.TaskID,
		Type:    events.ToolStarted,
		Source:  "runtime",
		Message: req.Command,
		Payload: map[string]any{"tool": req.Tool, "target": req.Target},
	})

	var (
		res ExecResult
		err error
	)
	switch {
	case d.ExecFn != nil:
		res, err = d.ExecFn(ctx, req)
	case d.Executor != nil:
		envMap := make(map[string]string, len(req.Env))
		for _, kv := range req.Env {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
				envMap[k] = v
			}
		}
		timeoutSec := 0
		if req.Timeout > 0 {
			timeoutSec = int((req.Timeout + time.Second - 1) / time.Second)
		}
		osRes := d.Executor.Exec(ctx, osexec.ExecRequest{
			Command:        req.Command,
			Args:           req.Args,
			Cwd:            req.WorkDir,
			Env:            envMap,
			TimeoutSeconds: timeoutSec,
		})
		res = ExecResult{
			ExecutionID: osRes.ExecID,
			Stdout:      osRes.Stdout,
			Stderr:      osRes.Stderr,
			ExitCode:    osRes.ExitCode,
			Ran:         osRes.ExitCode >= 0 && osRes.Blocked == "" && osRes.Error == "",
			TimedOut:    osRes.TimedOut,
			Blocked:     osRes.Blocked,
			Duration:    time.Duration(osRes.DurationMS) * time.Millisecond,
		}
		if osRes.Error != "" {
			err = errors.New(osRes.Error)
		}
	default:
		res = ExecResult{Blocked: "no execution backend configured", ExitCode: -1}
		err = errors.New("runtime: no execution backend configured")
	}

	sev := events.SeverityInfo
	if res.Blocked != "" || err != nil {
		sev = events.SeverityWarn
	}
	d.EmitEvent(events.Event{
		TaskID:   req.TaskID,
		Type:     events.ToolCompleted,
		Source:   "runtime",
		Severity: sev,
		Message:  req.Command,
		Payload: map[string]any{
			"tool":         req.Tool,
			"execution_id": res.ExecutionID,
			"exit_code":    res.ExitCode,
			"ran":          res.Ran,
			"timed_out":    res.TimedOut,
			"blocked":      res.Blocked,
		},
	})
	return res, err
}
