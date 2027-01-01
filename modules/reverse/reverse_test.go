package reverse_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/reverse"
	"caesar-osm/modules/reverse/formats"
	"caesar-osm/modules/reverse/profiler"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
)

type fakeRuntime struct {
	tools      map[string]runtime.ToolHandle
	allowScope bool
	evCount    int
	emitted    []events.Event
	execFn     func(ctx context.Context, req runtime.ExecRequest) (runtime.ExecResult, error)
}

func (f *fakeRuntime) ResolveTool(_ context.Context, capability string) (runtime.ToolHandle, error) {
	if h, ok := f.tools[capability]; ok {
		return h, nil
	}
	return runtime.ToolHandle{
		Capability:  capability,
		Available:   false,
		Reason:      "not installed",
		InstallHint: "install " + capability,
	}, nil
}

func (f *fakeRuntime) Exec(ctx context.Context, req runtime.ExecRequest) (runtime.ExecResult, error) {
	if f.execFn != nil {
		return f.execFn(ctx, req)
	}
	return runtime.ExecResult{Ran: true, ExitCode: 0, Stdout: "ok"}, nil
}

func (f *fakeRuntime) CheckScope(target string) scope.Decision {
	return scope.Decision{Allowed: f.allowScope, Reason: "fake scope"}
}

func (f *fakeRuntime) RecordEvidence(_ evidence.Obs) (string, error) {
	f.evCount++
	return "ev-1", nil
}

func (f *fakeRuntime) EmitEvent(ev events.Event) {
	f.emitted = append(f.emitted, ev)
}

func (f *fakeRuntime) Context() runtime.InvestigationContext {
	return runtime.InvestigationContext{InvestigationID: "inv-rev"}
}

func (f *fakeRuntime) Research(_ context.Context, _ string) ([]runtime.ResearchItem, error) {
	return nil, nil
}

func TestEngineContract(t *testing.T) {
	eng := reverse.New()
	if eng.Name() != "reverse" {
		t.Fatalf("expected engine name reverse, got %q", eng.Name())
	}

	reg := runtime.NewEngineRegistry()
	if err := reg.Register(eng); err != nil {
		t.Fatalf("register failed: %v", err)
	}

	if !eng.Supports(context.Background(), blackboard.Task{Engine: "reverse"}) {
		t.Fatal("expected Supports true for Engine=reverse")
	}
	if !eng.Supports(context.Background(), blackboard.Task{Capabilities: []string{"dotnet-decompilation"}}) {
		t.Fatal("expected Supports true for dotnet-decompilation capability")
	}
	if eng.Supports(context.Background(), blackboard.Task{Engine: "web", Capabilities: []string{"sql-injection"}}) {
		t.Fatal("expected Supports false for web sql-injection task")
	}
}

func TestEngineBlockedOnMissingCapability(t *testing.T) {
	eng := reverse.New()
	rt := &fakeRuntime{allowScope: true}
	task := blackboard.Task{
		ID:           "t-missing",
		Engine:       "reverse",
		Capabilities: []string{"dotnet-deobfuscation"},
	}

	res, err := eng.Execute(context.Background(), task, rt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != blackboard.TaskBlocked {
		t.Fatalf("expected TaskBlocked, got %s", res.Status)
	}
	if res.BlockedReason == "" {
		t.Fatal("expected actionable blocked reason")
	}
	foundBlockedEvent := false
	for _, ev := range rt.emitted {
		if ev.Type == events.TaskBlocked {
			foundBlockedEvent = true
		}
	}
	if !foundBlockedEvent {
		t.Fatal("expected task.blocked event")
	}
}

func TestEngineBlockedOnOutOfScopeRemoteTarget(t *testing.T) {
	eng := reverse.New()
	rt := &fakeRuntime{allowScope: false}
	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:       "t-scope",
		Engine:   "reverse",
		ScopeRef: "https://out-of-scope.example/binary",
	}, rt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != blackboard.TaskBlocked {
		t.Fatalf("expected TaskBlocked for out-of-scope target, got %s", res.Status)
	}
}

func TestEngineProfilesRealELFExecutable(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	eng := reverse.New()
	rt := &fakeRuntime{
		allowScope: true,
		tools: map[string]runtime.ToolHandle{
			"file-profiling":  {Name: "file", Capability: "file-profiling", Available: true},
			"elf-inspection":  {Name: "readelf", Capability: "elf-inspection", Available: true},
		},
	}

	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:           "t-elf",
		Engine:       "reverse",
		Text:         "Profile test binary",
		ScopeRef:     exe,
		Capabilities: []string{"elf-inspection"},
	}, rt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != blackboard.TaskCompleted {
		t.Fatalf("expected TaskCompleted, got %s (%s)", res.Status, res.BlockedReason)
	}
	p, ok := res.Outputs["profile"].(profiler.Profile)
	if !ok {
		t.Fatalf("missing profile output")
	}
	if p.Format != profiler.FormatELF {
		t.Fatalf("expected ELF format, got %s", p.Format)
	}
	if p.SHA256 == "" || p.Bits == 0 {
		t.Fatalf("incomplete ELF profile: %+v", p)
	}
	plan, ok := res.Outputs["dispatch_plan"].(formats.DispatchPlan)
	if !ok || len(plan.Capabilities) == 0 {
		t.Fatalf("missing dispatch plan: %+v", plan)
	}
	if len(res.EvidenceIDs) != 1 {
		t.Fatalf("expected 1 evidence ID, got %v", res.EvidenceIDs)
	}
}

func TestEngineProfilesSyntheticObfuscatedDotNet(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "obfuscated.exe")
	// Minimal PE32 header with CLR marker and ConfuserEx signature.
	buf := make([]byte, 0x200)
	buf[0] = 'M'
	buf[1] = 'Z'
	buf[0x3c] = 0x80
	copy(buf[0x80:], []byte{'P', 'E', 0, 0})
	// Machine x86 = 0x014c, PE32 optional magic = 0x010b
	buf[0x84] = 0x4c
	buf[0x85] = 0x01
	buf[0x98] = 0x0b
	buf[0x99] = 0x01
	// Set DataDirectory[14] RVA/size at optOff+96+14*8 = 0x98+208 = 0x168
	buf[0x168] = 0x01
	buf[0x16c] = 0x48
	copy(buf[0x180:], []byte("ConfuserEx"))
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		t.Fatalf("write synthetic dotnet: %v", err)
	}

	eng := reverse.New()
	rt := &fakeRuntime{allowScope: true}
	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:       "t-dotnet",
		Engine:   "reverse",
		ScopeRef: path,
	}, rt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != blackboard.TaskCompleted {
		t.Fatalf("expected TaskCompleted, got %s", res.Status)
	}
	p := res.Outputs["profile"].(profiler.Profile)
	if p.Format != profiler.FormatDotNet {
		t.Fatalf("expected dotnet format, got %s", p.Format)
	}
	if len(p.PackerHints) == 0 || p.PackerHints[0] != "ConfuserEx" {
		t.Fatalf("expected ConfuserEx packer hint, got %v", p.PackerHints)
	}
}
