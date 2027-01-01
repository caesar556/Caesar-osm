// Package reconengine adapts modules/recon to the shared runtime.Engine contract
// without introducing an import cycle with blackboard/attackgraph.
package reconengine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/runtime"
)

// Capabilities lists the capability tags served by the Recon Engine.
var Capabilities = []string{
	"subdomain-discovery",
	"dns-enumeration",
	"http-probing",
	"port-scanning",
	"tech-fingerprinting",
	"network-enumeration",
}

// WebHandoff is the structured output passed from Recon to the Web Security Engine.
type WebHandoff struct {
	InScopeTargets   []string `json:"in_scope_targets,omitempty"`
	CandidateTargets []string `json:"candidate_targets,omitempty"`
	OutOfScope       []string `json:"out_of_scope,omitempty"`
	OpenLeads        []string `json:"open_leads,omitempty"`
}

// Engine adapts reconnaissance workflows to runtime.Engine.
type Engine struct {
	Map *recon.Map
}

// New returns a Recon Engine optionally backed by an existing recon.Map.
func New(m *recon.Map) *Engine {
	return &Engine{Map: m}
}

// Name returns the canonical engine name.
func (e *Engine) Name() string { return "recon" }

// Supports reports whether this engine can handle task.
func (e *Engine) Supports(_ context.Context, task blackboard.Task) bool {
	if strings.EqualFold(task.Engine, "recon") {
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

// Execute validates scope, resolves requested capabilities through Runtime,
// normalizes recon surface data, emits canonical events, and prepares a
// structured handoff for the Web Security Engine.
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
		res.BlockedReason = "recon: runtime is required"
		res.CompletedAt = time.Now().UTC()
		return res, fmt.Errorf("%s", res.BlockedReason)
	}

	targets := runtime.SplitTargets(task.ScopeRef)
	if len(targets) == 0 && e != nil && e.Map != nil && e.Map.Target != "" {
		targets = []string{e.Map.Target}
	}

	// Enforce scope before any active enumeration or probing (fail-closed).
	var inScope, blocked []string
	for _, t := range targets {
		dec := rt.CheckScope(t)
		if dec.Allowed {
			inScope = append(inScope, t)
		} else {
			blocked = append(blocked, fmt.Sprintf("%s (%s)", t, dec.Reason))
		}
	}
	if len(targets) > 0 && len(inScope) == 0 {
		res.Status = blackboard.TaskBlocked
		res.BlockedReason = "all targets out of scope: " + strings.Join(blocked, "; ")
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

	// Resolve requested capabilities via the shared Tool Manager boundary.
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

	handoff := e.buildHandoff(rt, inScope)
	res.Outputs["resolved_tools"] = resolved
	res.Outputs["handoff"] = handoff

	obsText := fmt.Sprintf("in_scope=%v candidate=%v out_of_scope=%v open_leads=%d",
		handoff.InScopeTargets, handoff.CandidateTargets, handoff.OutOfScope, len(handoff.OpenLeads))
	if evID, err := rt.RecordEvidence(evidence.Obs{
		Tool:   "recon",
		Target: strings.Join(inScope, ","),
		Input:  task.Text,
		Out:    obsText,
		Ran:    true,
		Scope:  task.ScopeRef,
	}); err == nil && evID != "" {
		res.EvidenceIDs = append(res.EvidenceIDs, evID)
		rt.EmitEvent(events.Event{
			TaskID:  task.ID,
			Type:    events.EvidenceRecorded,
			Source:  e.Name(),
			Message: "recon surface snapshot recorded",
			Payload: map[string]any{"evidence_id": evID},
		})
	}

	rt.EmitEvent(events.Event{
		TaskID:  task.ID,
		Type:    events.AnalysisUpdated,
		Source:  e.Name(),
		Message: "recon handoff prepared",
		Payload: map[string]any{
			"in_scope_count":  len(handoff.InScopeTargets),
			"candidate_count": len(handoff.CandidateTargets),
			"out_of_scope":    len(handoff.OutOfScope),
			"open_leads":      len(handoff.OpenLeads),
		},
	})

	if len(handoff.InScopeTargets) > 0 {
		res.NextTasks = append(res.NextTasks, blackboard.Task{
			ID:           task.ID + "-web",
			ParentID:     task.ID,
			Text:         "Assess in-scope web services discovered by recon",
			Engine:       "web",
			Capabilities: []string{"http-enumeration"},
			ScopeRef:     strings.Join(handoff.InScopeTargets, ","),
			Dependencies: []string{task.ID},
			Status:       blackboard.TaskCreated,
			CreatedAt:    time.Now().UTC(),
		})
	}

	res.Status = blackboard.TaskCompleted
	res.Summary = fmt.Sprintf("recon completed for %d in-scope target(s); %d lead(s) open",
		len(handoff.InScopeTargets), len(handoff.OpenLeads))
	res.CompletedAt = time.Now().UTC()
	return res, nil
}

func (e *Engine) buildHandoff(rt runtime.Runtime, seedInScope []string) WebHandoff {
	var h WebHandoff
	seen := map[string]bool{}
	add := func(list *[]string, val string) {
		v := strings.TrimSpace(val)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		*list = append(*list, v)
	}
	for _, t := range seedInScope {
		add(&h.InScopeTargets, t)
	}
	if e == nil || e.Map == nil {
		return h
	}
	for _, a := range e.Map.Assets {
		if a == nil {
			continue
		}
		dec := rt.CheckScope(a.Name)
		switch {
		case a.Scope == recon.ScopeOut || !dec.Allowed:
			add(&h.OutOfScope, a.Name)
		case a.Scope == recon.ScopeIn || a.Own == recon.Yes || a.Own == recon.Seed:
			add(&h.InScopeTargets, a.Name)
		default:
			add(&h.CandidateTargets, a.Name)
		}
	}
	for _, l := range e.Map.Leads {
		if l != nil && l.State == "open" {
			h.OpenLeads = append(h.OpenLeads, l.String())
		}
	}
	return h
}
