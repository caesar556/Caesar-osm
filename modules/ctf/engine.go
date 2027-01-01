package ctf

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

// Capabilities lists the capability tags served by the CTF Orchestration Engine.
var Capabilities = []string{"ctf", "ctf-orchestration"}

// Engine implements runtime.Engine for CTF challenge triage and multi-engine
// task-graph routing without duplicating underlying engine logic.
type Engine struct{}

// New returns a new CTF Orchestration Engine.
func New() *Engine { return &Engine{} }

// Name returns the canonical engine name.
func (e *Engine) Name() string { return "ctf" }

// Supports reports whether this engine can handle task.
func (e *Engine) Supports(_ context.Context, task blackboard.Task) bool {
	if strings.EqualFold(task.Engine, "ctf") {
		return true
	}
	for _, capName := range task.Capabilities {
		if slices.ContainsFunc(Capabilities, func(cc string) bool {
			return strings.EqualFold(cc, capName)
		}) {
			return true
		}
	}
	return false
}

// Execute profiles the CTF challenge and emits a dependency-ordered task graph
// routing work to specialized engines (reverse, exploitation, web, research).
func (e *Engine) Execute(_ context.Context, task blackboard.Task, rt runtime.Runtime) (*runtime.EngineResult, error) {
	started := time.Now().UTC()
	res := &runtime.EngineResult{
		Engine:    e.Name(),
		TaskID:    task.ID,
		StartedAt: started,
		Outputs:   map[string]any{},
	}
	if rt == nil {
		res.Status = blackboard.TaskBlocked
		res.BlockedReason = "ctf: runtime is required"
		res.CompletedAt = time.Now().UTC()
		return res, fmt.Errorf("%s", res.BlockedReason)
	}

	in := ChallengeInput{
		Notes: task.Text,
	}
	ref := strings.TrimSpace(task.ScopeRef)
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		in.TargetURL = ref
		if dec := rt.CheckScope(ref); !dec.Allowed {
			res.Status = blackboard.TaskBlocked
			res.BlockedReason = "ctf: target URL out of scope: " + dec.Reason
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
	} else {
		in.TargetPath = ref
	}

	prof := Classify(in)
	nextTasks := buildTaskGraph(task, prof)

	res.Outputs["challenge_profile"] = prof
	res.NextTasks = nextTasks
	res.Status = blackboard.TaskCompleted
	res.Summary = fmt.Sprintf("classified CTF challenge as %s; routed to %d engine task(s): %s",
		prof.Kind, len(nextTasks), strings.Join(prof.Engines, " -> "))
	res.CompletedAt = time.Now().UTC()

	rt.EmitEvent(events.Event{
		TaskID:  task.ID,
		Type:    events.AnalysisUpdated,
		Source:  e.Name(),
		Message: res.Summary,
		Payload: map[string]any{
			"kind":    string(prof.Kind),
			"engines": prof.Engines,
		},
	})
	return res, nil
}

func buildTaskGraph(parent blackboard.Task, prof ChallengeProfile) []blackboard.Task {
	now := time.Now().UTC()
	var tasks []blackboard.Task
	var prevID string

	for i, engName := range prof.Engines {
		id := fmt.Sprintf("%s-%s-%d", parent.ID, engName, i+1)
		if parent.ID == "" {
			id = fmt.Sprintf("ctf-%s-%d", engName, i+1)
		}
		var deps []string
		if prevID != "" && (engName == "exploitation" || (prof.Kind == KindMultiStage && i > 0)) {
			deps = []string{prevID}
		} else if parent.ID != "" {
			deps = []string{parent.ID}
		}
		t := blackboard.Task{
			ID:           id,
			ParentID:     parent.ID,
			Text:         fmt.Sprintf("[%s] %s", engName, parent.Text),
			Engine:       engName,
			ScopeRef:     parent.ScopeRef,
			Dependencies: deps,
			Status:       blackboard.TaskCreated,
			CreatedAt:    now,
		}
		switch engName {
		case "reverse":
			t.Capabilities = []string{"file-profiling", "static-binary-analysis"}
		case "exploitation":
			t.Capabilities = []string{"binary-exploitation"}
		case "web":
			t.Capabilities = []string{"http-enumeration"}
		case "research":
			t.Capabilities = []string{"web-research"}
		}
		tasks = append(tasks, t)
		prevID = id
	}
	return tasks
}

// VerifyFlag enforces independent challenge verification: empty flags,
// external research references, and unverified records can NEVER mark a
// CTF challenge solved.
func VerifyFlag(flag string, proof evidence.Record) FlagVerification {
	f := strings.TrimSpace(flag)
	if f == "" {
		return FlagVerification{Verified: false, Reason: "flag is empty"}
	}
	if !proof.CanProveTargetClaim() {
		return FlagVerification{
			Flag:     f,
			Verified: false,
			Reason:   fmt.Sprintf("evidence category %q / trust %q cannot prove CTF flag", proof.Category, proof.Trust),
			Source:   proof.Source,
		}
	}
	if strings.TrimSpace(proof.ID) == "" {
		return FlagVerification{Flag: f, Verified: false, Reason: "verification proof ID is required"}
	}
	return FlagVerification{
		Flag:     f,
		Verified: true,
		Reason:   "flag backed by verified target evidence",
		Source:   proof.ID,
	}
}
