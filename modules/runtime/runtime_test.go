package runtime

import (
	"context"
	"slices"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/scope"
)

type stubEngine struct {
	name string
	cap  string
}

func (s stubEngine) Name() string { return s.name }
func (s stubEngine) Supports(_ context.Context, task blackboard.Task) bool {
	return slices.Contains(task.Capabilities, s.cap)
}
func (s stubEngine) Execute(_ context.Context, task blackboard.Task, rt Runtime) (*EngineResult, error) {
	rt.EmitEvent(events.Event{TaskID: task.ID, Type: events.TaskStarted, Source: s.name})
	return &EngineResult{Engine: s.name, TaskID: task.ID, Status: blackboard.TaskCompleted, Summary: "ok"}, nil
}

func TestEngineRegistrySelectAndDuplicate(t *testing.T) {
	reg := NewEngineRegistry()
	if err := reg.Register(stubEngine{name: "recon", cap: "dns-enumeration"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(stubEngine{name: "web", cap: "http-enumeration"}); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(stubEngine{name: "recon", cap: "other"}); err == nil {
		t.Fatal("expected duplicate registration error")
	}

	eng, ok := reg.Select(context.Background(), blackboard.Task{Capabilities: []string{"http-enumeration"}})
	if !ok || eng.Name() != "web" {
		t.Fatalf("got (%v, %v), want web", eng, ok)
	}
	eng, ok = reg.Select(context.Background(), blackboard.Task{Engine: "recon", Capabilities: []string{"dns-enumeration"}})
	if !ok || eng.Name() != "recon" {
		t.Fatalf("got (%v, %v), want recon", eng, ok)
	}
	if _, ok := reg.Select(context.Background(), blackboard.Task{Capabilities: []string{"unknown"}}); ok {
		t.Fatal("expected no engine match for unknown capability")
	}
}

func TestDefaultRuntimeFailClosedScopeAndEvents(t *testing.T) {
	var emitted []events.Event
	rt := &DefaultRuntime{
		CtxInfo: InvestigationContext{InvestigationID: "inv-7"},
		Events:  events.SinkFunc(func(ev events.Event) { emitted = append(emitted, ev) }),
	}
	// Nil policy must fail closed.
	if dec := rt.CheckScope("example.com"); dec.Allowed {
		t.Fatal("expected nil policy to deny scope")
	}
	if _, err := rt.Exec(context.Background(), ExecRequest{TaskID: "t-1", Target: "example.com", Command: "echo hi"}); err == nil {
		t.Fatal("expected out-of-scope exec error")
	}
	if len(emitted) != 1 || emitted[0].Type != events.ToolCompleted || emitted[0].InvestigationID != "inv-7" {
		t.Fatalf("unexpected emitted events: %+v", emitted)
	}

	pol, err := scope.ParsePolicy("example.com", scope.SourceUser)
	if err != nil {
		t.Fatal(err)
	}
	rt.Policy = pol
	rt.ExecFn = func(_ context.Context, req ExecRequest) (ExecResult, error) {
		return ExecResult{ExecutionID: "exec-1", Stdout: "ok", ExitCode: 0, Ran: true}, nil
	}
	res, err := rt.Exec(context.Background(), ExecRequest{TaskID: "t-1", Target: "example.com", Command: "echo ok"})
	if err != nil || !res.Ran || res.Stdout != "ok" {
		t.Fatalf("unexpected exec result: %+v err=%v", res, err)
	}
	if len(emitted) != 3 || emitted[1].Type != events.ToolStarted || emitted[2].Type != events.ToolCompleted {
		t.Fatalf("expected tool.started + tool.completed, got %+v", emitted)
	}
}
