package webresearch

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

// Capabilities lists the capability tags served by the Research Engine.
var Capabilities = []string{
	"web-research",
	"cve-research",
	"threat-research",
	"advisory-lookup",
}

// RuntimeEngine adapts public web research to runtime.Engine while enforcing
// the hard trust boundary between external knowledge and target evidence.
type RuntimeEngine struct{}

// NewRuntimeEngine returns a new Research RuntimeEngine.
func NewRuntimeEngine() *RuntimeEngine { return &RuntimeEngine{} }

// Name returns the canonical engine name.
func (e *RuntimeEngine) Name() string { return "research" }

// Supports reports whether this engine can handle task.
func (e *RuntimeEngine) Supports(_ context.Context, task blackboard.Task) bool {
	if strings.EqualFold(task.Engine, "research") {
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

// Execute queries external research through Runtime.Research, converts results
// into standardized ResearchReference records with TrustExternalRef (never able
// to prove target claims), emits evidence.recorded events, and never passes
// untrusted external content into tool execution commands.
func (e *RuntimeEngine) Execute(ctx context.Context, task blackboard.Task, rt runtime.Runtime) (*runtime.EngineResult, error) {
	started := time.Now().UTC()
	res := &runtime.EngineResult{
		Engine:    e.Name(),
		TaskID:    task.ID,
		StartedAt: started,
		Outputs:   map[string]any{},
	}
	if rt == nil {
		res.Status = blackboard.TaskBlocked
		res.BlockedReason = "research: runtime is required"
		res.CompletedAt = time.Now().UTC()
		return res, fmt.Errorf("%s", res.BlockedReason)
	}

	query := strings.TrimSpace(task.Text)
	if query == "" {
		res.Status = blackboard.TaskBlocked
		res.BlockedReason = "research: query text is required"
		res.CompletedAt = time.Now().UTC()
		return res, nil
	}

	items, err := rt.Research(ctx, query)
	if err != nil {
		res.Status = blackboard.TaskFailed
		res.Err = err.Error()
		res.CompletedAt = time.Now().UTC()
		return res, err
	}

	refs := make([]ResearchReference, 0, len(items))
	for i, it := range items {
		ref := ResearchReference{
			URL:              it.URL,
			Title:            it.Title,
			SourceType:       SourceKind(it.SourceType),
			RetrievedAt:      it.RetrievedAt,
			ExtractedContent: it.Snippet,
			ReliabilityNotes: it.Reliability,
		}
		if ref.SourceType == "" {
			ref.SourceType = SourceOther
		}
		refs = append(refs, ref)

		rec := ref.ToEvidenceRecord(fmt.Sprintf("ref-%d", i+1), rt.Context().InvestigationID, task.ID)
		if evID, evErr := rt.RecordEvidence(evidence.Obs{
			Tool:     "research_reference",
			Target:   it.URL,
			Input:    query,
			Out:      it.Snippet,
			Ran:      true,
			Scope:    "external_reference",
			Category: rec.Category,
			Trust:    rec.Trust,
		}); evErr == nil && evID != "" {
			res.EvidenceIDs = append(res.EvidenceIDs, evID)
			rt.EmitEvent(events.Event{
				TaskID:  task.ID,
				Type:    events.EvidenceRecorded,
				Source:  e.Name(),
				Message: "external research reference recorded (cannot prove target claim)",
				Payload: map[string]any{
					"evidence_id":            evID,
					"category":               string(rec.Category),
					"trust":                  string(rec.Trust),
					"can_prove_target_claim": rec.CanProveTargetClaim(),
					"url":                    ref.URL,
				},
			})
		}
	}

	res.Outputs["references"] = refs
	res.Outputs["can_prove_target_claim"] = false
	res.Status = blackboard.TaskCompleted
	res.Summary = fmt.Sprintf("collected %d external research reference(s) (non-target evidence)", len(refs))
	res.CompletedAt = time.Now().UTC()
	return res, nil
}
