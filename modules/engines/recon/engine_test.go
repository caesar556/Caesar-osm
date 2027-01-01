package reconengine

import (
	"context"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
)

func TestReconEngineContractAndScope(t *testing.T) {
	eng := New(&recon.Map{
		Target: "example.com",
		Assets: []*recon.Asset{
			{Name: "api.example.com", Own: recon.Yes, Scope: recon.ScopeIn},
			{Name: "evil.org", Own: recon.No, Scope: recon.ScopeOut},
		},
	})
	if eng.Name() != "recon" {
		t.Fatalf("name = %q", eng.Name())
	}
	if !eng.Supports(context.Background(), blackboard.Task{Capabilities: []string{"dns-enumeration"}}) {
		t.Fatal("expected dns-enumeration to be supported")
	}
	if eng.Supports(context.Background(), blackboard.Task{Capabilities: []string{"dotnet-decompilation"}}) {
		t.Fatal("did not expect dotnet-decompilation to be supported")
	}

	var emitted []events.Event
	pol, err := scope.ParsePolicy("example.com,*.example.com", scope.SourceUser)
	if err != nil {
		t.Fatal(err)
	}
	rt := &runtime.DefaultRuntime{
		Policy: pol,
		Events: events.SinkFunc(func(ev events.Event) { emitted = append(emitted, ev) }),
		ResolveFn: func(_ context.Context, capName string) (runtime.ToolHandle, error) {
			return runtime.ToolHandle{Name: "curl", Capability: capName, Available: true}, nil
		},
		EvidenceFn: func(obs evidence.Obs) (string, error) { return "obs-1", nil },
	}

	blockedRes, err := eng.Execute(context.Background(), blackboard.Task{
		ID:       "r-out",
		Text:     "enumerate",
		ScopeRef: "other.org",
	}, rt)
	if err != nil || blockedRes.Status != blackboard.TaskBlocked {
		t.Fatalf("expected blocked out-of-scope result, got %+v err=%v", blockedRes, err)
	}

	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:           "r-in",
		Text:         "enumerate example.com",
		ScopeRef:     "example.com",
		Capabilities: []string{"http-probing"},
	}, rt)
	if err != nil || res.Status != blackboard.TaskCompleted {
		t.Fatalf("expected completed result, got %+v err=%v", res, err)
	}
	handoff, ok := res.Outputs["handoff"].(WebHandoff)
	if !ok || len(handoff.OutOfScope) != 1 || handoff.OutOfScope[0] != "evil.org" {
		t.Fatalf("unexpected handoff: %+v", res.Outputs["handoff"])
	}
	if len(res.EvidenceIDs) != 1 || res.EvidenceIDs[0] != "obs-1" {
		t.Fatalf("expected obs-1 evidence ID, got %+v", res.EvidenceIDs)
	}
	if len(res.NextTasks) != 1 || res.NextTasks[0].Engine != "web" {
		t.Fatalf("expected follow-up web task, got %+v", res.NextTasks)
	}
	if len(emitted) < 2 {
		t.Fatalf("expected canonical events, got %+v", emitted)
	}
}
