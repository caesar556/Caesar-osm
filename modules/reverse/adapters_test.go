package reverse_test

import (
	"context"
	"testing"

	"caesar-osm/modules/reverse/debugger"
	"caesar-osm/modules/reverse/decompiler"
	"caesar-osm/modules/reverse/dynamic"
	"caesar-osm/modules/reverse/formats"
	"caesar-osm/modules/reverse/obfuscation"
	"caesar-osm/modules/reverse/profiler"
	"caesar-osm/modules/reverse/solver"
	"caesar-osm/modules/reverse/static"
	"caesar-osm/modules/reverse/unpacking"
	"caesar-osm/modules/runtime"
)

func TestFormatsDispatch(t *testing.T) {
	p := profiler.Profile{Format: profiler.FormatELF, PackerHints: []string{"UPX"}, Entropy: 7.5}
	plan := formats.Plan(p)
	if len(plan.Capabilities) == 0 || plan.Capabilities[0] != "unpacking" {
		t.Fatalf("expected unpacking first for packed ELF, got %v", plan.Capabilities)
	}
	if len(plan.Notes) < 2 {
		t.Fatalf("expected packer and entropy notes, got %v", plan.Notes)
	}

	dn := formats.Plan(profiler.Profile{Format: profiler.FormatDotNet})
	if dn.Summary != ".NET CLR assembly" {
		t.Fatalf("unexpected .NET summary: %q", dn.Summary)
	}
}

func TestAdaptersAvailableAndMissing(t *testing.T) {
	fullRT := &fakeRuntime{
		allowScope: true,
		tools: map[string]runtime.ToolHandle{
			"elf-inspection":       {Name: "readelf", Capability: "elf-inspection", Available: true},
			"string-extraction":    {Name: "strings", Capability: "string-extraction", Available: true},
			"dotnet-disassembly":   {Name: "monodis", Capability: "dotnet-disassembly", Available: true},
			"syscall-tracing":      {Name: "strace", Capability: "syscall-tracing", Available: true},
			"linux-debugging":      {Name: "gdb", Capability: "linux-debugging", Available: true},
		},
	}

	stRes, err := static.Run(context.Background(), fullRT, static.Request{Target: "/bin/ls", Mode: static.ModeHeaders})
	if err != nil || !stRes.Ran || stRes.Tool != "readelf" {
		t.Fatalf("static.Run failed: %+v err=%v", stRes, err)
	}

	strRes, err := static.Run(context.Background(), fullRT, static.Request{Target: "/bin/ls", Mode: static.ModeStrings})
	if err != nil || !strRes.Ran || strRes.Tool != "strings" || strRes.Capability != "string-extraction" {
		t.Fatalf("static.Run ModeStrings failed: %+v err=%v", strRes, err)
	}

	ghidraRT := &fakeRuntime{
		allowScope: true,
		tools: map[string]runtime.ToolHandle{
			"decompilation": {Name: "ghidra", Capability: "decompilation", Available: true},
		},
	}
	ghRes, err := decompiler.Decompile(context.Background(), ghidraRT, decompiler.Request{
		Target: "app.elf",
		Format: profiler.FormatELF,
	})
	if err != nil || ghRes.Ran || ghRes.Blocked == "" {
		t.Fatalf("expected ghidra GUI invocation to be blocked cleanly, got %+v err=%v", ghRes, err)
	}

	var chain unpacking.Chain
	de4dotRT := &fakeRuntime{
		allowScope: true,
		tools: map[string]runtime.ToolHandle{
			"upx-unpacking": {Name: "de4dot", Capability: "upx-unpacking", Available: true},
		},
	}
	if _, reason, err := chain.UnpackUPX(context.Background(), de4dotRT, "a.bin", "b.bin", "t1"); err != nil || reason == "" {
		t.Fatalf("expected UnpackUPX to reject non-upx tool, reason=%q err=%v", reason, err)
	}

	winDbgRT := &fakeRuntime{
		allowScope: true,
		tools: map[string]runtime.ToolHandle{
			"dynamic-debugging": {Name: "windbg", Capability: "dynamic-debugging", Available: true},
		},
	}
	wdRes, err := debugger.RunBatch(context.Background(), winDbgRT, debugger.DebugRequest{
		Target:   "app.exe",
		Flavor:   "windbg",
		Commands: []string{"g"},
	})
	if err != nil || wdRes.Ran || wdRes.Blocked == "" {
		t.Fatalf("expected non-gdb debugger flavor to be blocked cleanly, got %+v err=%v", wdRes, err)
	}

	// Fallback from dotnet-decompilation to dotnet-disassembly (monodis).
	decRes, err := decompiler.Decompile(context.Background(), fullRT, decompiler.Request{
		Target: "app.exe",
		Format: profiler.FormatDotNet,
	})
	if err != nil || !decRes.Ran || decRes.Tool != "monodis" {
		t.Fatalf("decompiler.Decompile failed: %+v err=%v", decRes, err)
	}

	trRes, err := dynamic.Trace(context.Background(), fullRT, dynamic.TraceRequest{
		Target: "/bin/ls",
		Mode:   dynamic.ModeSyscall,
	})
	if err != nil || !trRes.Ran || trRes.Tool != "strace" {
		t.Fatalf("dynamic.Trace failed: %+v err=%v", trRes, err)
	}

	dbRes, err := debugger.RunBatch(context.Background(), fullRT, debugger.DebugRequest{
		Target:   "/bin/ls",
		Flavor:   "gdb",
		Commands: []string{"info functions"},
	})
	if err != nil || !dbRes.Ran || dbRes.Tool != "gdb" {
		t.Fatalf("debugger.RunBatch failed: %+v err=%v", dbRes, err)
	}

	emptyRT := &fakeRuntime{allowScope: true}
	blocked, err := decompiler.Decompile(context.Background(), emptyRT, decompiler.Request{
		Target: "app.apk",
		Format: profiler.FormatAPK,
	})
	if err != nil || blocked.Ran || blocked.Blocked == "" || blocked.InstallHint == "" {
		t.Fatalf("expected clean blocked result with install hint, got %+v err=%v", blocked, err)
	}
}

func TestUnpackingObfuscationAndSolverProvenance(t *testing.T) {
	var chain unpacking.Chain
	l1 := chain.Add("a.bin", []byte("layer0"), "b.bin", []byte("layer1"), "upx", "upx", "UPX", "first")
	l2 := chain.Add("b.bin", []byte("layer1"), "c.bin", []byte("layer2"), "dump", "gdb", "", "second")
	if l1.ID == "" || l2.ParentID != l1.ID {
		t.Fatalf("broken layer chain: %+v -> %+v", l1, l2)
	}
	if err := chain.VerifyIntegrity(); err != nil {
		t.Fatalf("expected valid chain integrity: %v", err)
	}

	inds := obfuscation.AnalyzeBytes([]byte("ConfuserEx IsDebuggerPresent"))
	if len(inds) < 2 {
		t.Fatalf("expected obfuscation indicators, got %+v", inds)
	}
	tr := obfuscation.NewTransform(1, []byte("in"), []byte("out"), "deobf", "de4dot", "ok")
	if tr.ParentSHA256 == "" || tr.OutputSHA256 == "" || tr.ParentSHA256 == tr.OutputSHA256 {
		t.Fatalf("invalid transform hashes: %+v", tr)
	}

	ws := solver.NewWorkspace("a.bin")
	ws.AddScript("solve.py")
	cand, err := ws.AddCandidate("flag{test}", "solve.py", "solve.py")
	if err != nil || cand.Verified {
		t.Fatalf("new candidate must start unverified: %+v err=%v", cand, err)
	}
	if len(ws.Unverified()) != 1 {
		t.Fatalf("expected 1 unverified candidate")
	}
	ws.MarkVerified(cand.ID, "ver-1")
	if len(ws.Unverified()) != 0 {
		t.Fatalf("expected 0 unverified candidates after MarkVerified")
	}
}
