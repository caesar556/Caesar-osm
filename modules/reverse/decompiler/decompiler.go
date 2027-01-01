// Package decompiler provides capability-based decompilation adapters for
// native binaries (ghidra/radare2/rizin), .NET (ilspycmd/monodis), Java/APK
// (jadx/cfr), and Python bytecode (pycdc) through runtime.Runtime.
package decompiler

import (
	"context"
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/reverse/profiler"
	"caesar-osm/modules/runtime"
)

// Request configures a capability-based decompilation run.
type Request struct {
	Target    string          `json:"target"`
	TaskID    string          `json:"task_id,omitempty"`
	Format    profiler.Format `json:"format"`
	OutputDir string          `json:"output_dir,omitempty"`
	Function  string          `json:"function,omitempty"`
	Timeout   time.Duration   `json:"timeout,omitempty"`
}

// Result reports the outcome of a decompilation attempt.
type Result struct {
	Tool        string `json:"tool,omitempty"`
	Capability  string `json:"capability"`
	Ran         bool   `json:"ran"`
	Blocked     string `json:"blocked,omitempty"`
	InstallHint string `json:"install_hint,omitempty"`
	Output      string `json:"output,omitempty"`
	OutputDir   string `json:"output_dir,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	ExitCode    int    `json:"exit_code"`
}

// Decompile resolves the best available decompiler capability for req.Format
// and executes it via rt. Missing optional tools degrade cleanly to a Blocked
// Result with an actionable InstallHint.
func Decompile(ctx context.Context, rt runtime.Runtime, req Request) (Result, error) {
	var res Result
	if rt == nil {
		res.Blocked = "decompiler: runtime is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}
	if strings.TrimSpace(req.Target) == "" {
		res.Blocked = "decompiler: target path is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}

	caps := candidateCapabilities(req.Format)
	var handle runtime.ToolHandle
	var chosenCap string
	for _, c := range caps {
		h, err := rt.ResolveTool(ctx, c)
		if err == nil && h.Available {
			handle = h
			chosenCap = c
			break
		}
		if chosenCap == "" {
			chosenCap = c
			res.InstallHint = h.InstallHint
			res.Blocked = h.Reason
		}
	}
	res.Capability = chosenCap
	if !handle.Available {
		msg := fmt.Sprintf("no decompiler available for format %q (tried %s)", req.Format, strings.Join(caps, ", "))
		if res.Blocked != "" {
			msg += ": " + res.Blocked
		}
		res.Blocked = msg
		return res, nil
	}

	res.Tool = handle.Name
	res.OutputDir = req.OutputDir
	if strings.EqualFold(handle.Name, "ghidra") {
		res.Blocked = "ghidra headless script invocation is not configured; use analyzeHeadless or choose radare2/rizin"
		return res, nil
	}
	args := buildArgs(handle.Name, req)
	execRes, err := rt.Exec(ctx, runtime.ExecRequest{
		TaskID:  req.TaskID,
		Tool:    handle.Name,
		Target:  req.Target,
		Command: handle.Name,
		Args:    args,
		Timeout: req.Timeout,
	})
	res.Ran = execRes.Ran
	res.Output = execRes.Stdout
	res.Stderr = execRes.Stderr
	res.ExitCode = execRes.ExitCode
	if execRes.Blocked != "" {
		res.Blocked = execRes.Blocked
	}
	return res, err
}

func candidateCapabilities(format profiler.Format) []string {
	switch format {
	case profiler.FormatDotNet:
		return []string{"dotnet-decompilation", "dotnet-disassembly"}
	case profiler.FormatJavaClass, profiler.FormatJAR, profiler.FormatAPK:
		return []string{"java-decompilation", "android-analysis"}
	default:
		return []string{"decompilation", "disassembly"}
	}
}

func buildArgs(tool string, req Request) []string {
	switch strings.ToLower(tool) {
	case "ilspycmd":
		args := []string{req.Target}
		if req.OutputDir != "" {
			args = append(args, "-p", "-o", req.OutputDir)
		}
		return args
	case "monodis":
		return []string{req.Target}
	case "jadx":
		args := []string{req.Target}
		if req.OutputDir != "" {
			args = append(args, "-d", req.OutputDir)
		}
		return args
	case "radare2", "rizin":
		cmd := "aaa; afl"
		if req.Function != "" {
			cmd = "aaa; pdf @ " + req.Function
		}
		return []string{"-q", "-c", cmd, req.Target}
	case "pycdc":
		return []string{req.Target}
	default:
		return []string{req.Target}
	}
}
