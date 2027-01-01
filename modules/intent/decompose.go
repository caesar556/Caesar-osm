package intent

import (
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/blackboard"
)

// Decomposition summarizes a structured task breakdown derived from a
// classified user request.
type Decomposition struct {
	Intent  Kind
	Targets []string
	Engines []string
	Tasks   []blackboard.Task
}

// Decompose maps a classified Result and parsed targets into initial
// structured tasks with candidate engines and required capabilities.
// It is deterministic and never executes tools.
func Decompose(input string, res Result, targets []string, now time.Time) Decomposition {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	d := Decomposition{
		Intent:  res.Kind,
		Targets: append([]string(nil), targets...),
	}
	summary := strings.TrimSpace(input)
	if len(summary) > 160 {
		summary = summary[:160] + "..."
	}

	switch res.Kind {
	case KindCTF:
		d.Engines = []string{"ctf"}
		d.Tasks = []blackboard.Task{{
			ID:           "task-1",
			Text:         "Classify challenge artifacts and plan solving workflow: " + summary,
			Engine:       "ctf",
			Capabilities: []string{"file-profiling"},
			Status:       blackboard.TaskCreated,
			CreatedAt:    now,
		}}
	case KindInvestigation:
		if res.NeedsClarification {
			return d
		}
		d.Engines = []string{"recon", "web"}
		scopeRef := strings.Join(targets, ",")
		t1 := blackboard.Task{
			ID:                 "task-1",
			Text:               fmt.Sprintf("Map and enumerate in-scope surface (%s)", scopeRef),
			Engine:             "recon",
			Capabilities:       []string{"dns-enumeration", "http-probing"},
			ScopeRef:           scopeRef,
			Status:             blackboard.TaskCreated,
			CreatedAt:          now,
			ExpectedOutputs:    []string{"normalized asset and service inventory"},
			CompletionCriteria: []string{"in-scope assets classified and recorded"},
		}
		t2 := blackboard.Task{
			ID:                 "task-2",
			ParentID:           "task-1",
			Text:               fmt.Sprintf("Assess discovered HTTP services and verify hypotheses (%s)", scopeRef),
			Engine:             "web",
			Capabilities:       []string{"http-enumeration"},
			ScopeRef:           scopeRef,
			Dependencies:       []string{"task-1"},
			Status:             blackboard.TaskCreated,
			CreatedAt:          now,
			ExpectedOutputs:    []string{"evidence-backed findings or unresolved hypotheses"},
			CompletionCriteria: []string{"each reported finding backed by target observation"},
		}
		d.Tasks = []blackboard.Task{t1, t2}
	case KindQuestion:
		if !res.Constraints.NoTools && researchQuestionRE.MatchString(input) {
			d.Engines = []string{"research"}
			d.Tasks = []blackboard.Task{{
				ID:           "task-1",
				Text:         "Gather authoritative references for: " + summary,
				Engine:       "research",
				Capabilities: []string{"web-research"},
				Status:       blackboard.TaskCreated,
				CreatedAt:    now,
			}}
		}
	}
	return d
}
