package webengine

import (
	"context"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
)

func TestWebEngineContractAndScope(t *testing.T) {
	eng := New()
	if eng.Name() != "web" {
		t.Fatalf("name = %q", eng.Name())
	}
	if !eng.Supports(context.Background(), blackboard.Task{Capabilities: []string{"http-enumeration"}}) {
		t.Fatal("expected http-enumeration to be supported")
	}
	if eng.Supports(context.Background(), blackboard.Task{Capabilities: []string{"elf-inspection"}}) {
		t.Fatal("did not expect elf-inspection to be supported")
	}

	pol, err := scope.ParsePolicy("127.0.0.1", scope.SourceUser)
	if err != nil {
		t.Fatal(err)
	}
	var emitted []events.Event
	rt := &runtime.DefaultRuntime{
		Policy: pol,
		Events: events.SinkFunc(func(ev events.Event) { emitted = append(emitted, ev) }),
		ResolveFn: func(_ context.Context, capName string) (runtime.ToolHandle, error) {
			return runtime.ToolHandle{Name: "ffuf", Capability: capName, Available: true}, nil
		},
		EvidenceFn: func(obs evidence.Obs) (string, error) { return "obs-web-1", nil },
	}

	blocked, err := eng.Execute(context.Background(), blackboard.Task{
		ID:       "w-out",
		Text:     "scan",
		ScopeRef: "example.com",
	}, rt)
	if err != nil || blocked.Status != blackboard.TaskBlocked {
		t.Fatalf("expected blocked out-of-scope, got %+v err=%v", blocked, err)
	}

	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:           "w-in",
		Text:         "assess juice shop",
		ScopeRef:     "127.0.0.1",
		Capabilities: []string{"http-enumeration"},
	}, rt)
	if err != nil || res.Status != blackboard.TaskCompleted {
		t.Fatalf("expected completed, got %+v err=%v", res, err)
	}
	if len(res.EvidenceIDs) != 1 || res.EvidenceIDs[0] != "obs-web-1" {
		t.Fatalf("unexpected evidence IDs: %+v", res.EvidenceIDs)
	}
	if len(emitted) < 2 {
		t.Fatalf("expected canonical events, got %+v", emitted)
	}
}

func TestVerifyExchangePair(t *testing.T) {
	okPair := ExchangePair{
		Claim:     "SQL injection error",
		Target:    "http://127.0.0.1/search",
		Baseline:  Exchange{ObservationID: "obs-1", BodySnippet: "200 OK results=[]"},
		Probe:     Exchange{ObservationID: "obs-2", BodySnippet: "500 SQL syntax error"},
		Indicator: "SQL syntax error",
	}
	out := VerifyExchangePair(okPair)
	if !out.Verified || len(out.EvidenceIDs) != 2 {
		t.Fatalf("expected verified differential pair, got %+v", out)
	}

	nonDiff := okPair
	nonDiff.Baseline.BodySnippet = "SQL syntax error"
	if out := VerifyExchangePair(nonDiff); out.Verified {
		t.Fatalf("expected non-differential baseline to be rejected, got %+v", out)
	}

	sameID := okPair
	sameID.Probe.ObservationID = sameID.Baseline.ObservationID
	if out := VerifyExchangePair(sameID); out.Verified {
		t.Fatalf("expected identical observation IDs to be rejected, got %+v", out)
	}
}
