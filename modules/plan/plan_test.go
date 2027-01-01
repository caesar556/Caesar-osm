package plan

import (
	"path/filepath"
	"testing"

	"caesar-osm/modules/blackboard"
)

func TestPlanReviseSaveLoad(t *testing.T) {
	p := New("inv-1", "analyze binary", []Step{{
		ID:                 "s-1",
		Objective:          "profile ELF",
		Engine:             "reverse",
		Capabilities:       []string{"file-profiling"},
		CompletionCriteria: []string{"arch and protections identified"},
	}})
	if p.Version != 1 || p.Steps[0].Status != blackboard.TaskPlanned {
		t.Fatalf("unexpected initial plan: %+v", p)
	}
	if err := p.UpdateStepStatus("s-1", blackboard.TaskRunning); err != nil {
		t.Fatal(err)
	}
	if err := p.Revise("rejected_hypothesis", "packed binary requires unpacking first", []Step{
		{ID: "s-1", Objective: "unpack binary", Engine: "reverse", Capabilities: []string{"unpacking"}},
		{ID: "s-2", Objective: "static analysis", Engine: "reverse", Dependencies: []string{"s-1"}},
	}); err != nil {
		t.Fatal(err)
	}
	if p.Version != 2 || len(p.Revisions) != 1 || p.Revisions[0].Trigger != "rejected_hypothesis" {
		t.Fatalf("unexpected revised plan: %+v", p)
	}

	path := filepath.Join(t.TempDir(), "plan.json")
	if err := p.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Version != 2 || len(loaded.Steps) != 2 || loaded.Revisions[0].Reason != "packed binary requires unpacking first" {
		t.Fatalf("loaded mismatch: %+v", loaded)
	}
}
