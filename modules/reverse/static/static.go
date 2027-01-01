// Package static provides capability-based static binary analysis adapters
// (binutils readelf/objdump/strings/nm and radare2/rizin) routed strictly
// through runtime.Runtime.
package static

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/runtime"
)

// Mode selects the static analysis operation.
type Mode string

const (
	ModeHeaders  Mode = "headers"
	ModeSections Mode = "sections"
	ModeSymbols  Mode = "symbols"
	ModeStrings  Mode = "strings"
	ModeDisasm   Mode = "disasm"
	ModeR2Info   Mode = "r2_info"
)

// Request configures a single static analysis invocation.
type Request struct {
	Target       string        `json:"target"`
	TaskID       string        `json:"task_id,omitempty"`
	Mode         Mode          `json:"mode"`
	Function     string        `json:"function,omitempty"`
	MinStringLen int           `json:"min_string_len,omitempty"`
	Timeout      time.Duration `json:"timeout,omitempty"`
}

// Result summarizes the outcome of a static analysis invocation.
type Result struct {
	Tool        string        `json:"tool,omitempty"`
	Capability  string        `json:"capability"`
	Mode        Mode          `json:"mode"`
	Ran         bool          `json:"ran"`
	Blocked     string        `json:"blocked,omitempty"`
	InstallHint string        `json:"install_hint,omitempty"`
	Output      string        `json:"output,omitempty"`
	Stderr      string        `json:"stderr,omitempty"`
	ExitCode    int           `json:"exit_code"`
	Duration    time.Duration `json:"duration,omitempty"`
}

// Run resolves the capability for req.Mode through rt and executes the selected
// tool inside Runtime's controlled execution boundary.
func Run(ctx context.Context, rt runtime.Runtime, req Request) (Result, error) {
	res := Result{Mode: req.Mode}
	if rt == nil {
		res.Blocked = "static: runtime is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}
	if strings.TrimSpace(req.Target) == "" {
		res.Blocked = "static: target path is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}

	capName, buildArgs, err := planStaticOp(req)
	if err != nil {
		res.Blocked = err.Error()
		return res, err
	}
	res.Capability = capName

	handle, err := rt.ResolveTool(ctx, capName)
	if err != nil || !handle.Available {
		res.Blocked = fmt.Sprintf("capability %q unavailable", capName)
		if handle.Reason != "" {
			res.Blocked += ": " + handle.Reason
		}
		res.InstallHint = handle.InstallHint
		return res, nil
	}
	res.Tool = handle.Name

	args := buildArgs(handle.Name)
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
	res.Duration = execRes.Duration
	if execRes.Blocked != "" {
		res.Blocked = execRes.Blocked
	}
	return res, err
}

func planStaticOp(req Request) (string, func(tool string) []string, error) {
	switch req.Mode {
	case ModeHeaders:
		return "elf-inspection", func(tool string) []string {
			if tool == "objdump" {
				return []string{"-f", req.Target}
			}
			return []string{"-h", req.Target}
		}, nil
	case ModeSections:
		return "elf-inspection", func(tool string) []string {
			if tool == "objdump" {
				return []string{"-h", req.Target}
			}
			return []string{"-S", req.Target}
		}, nil
	case ModeSymbols:
		return "symbol-inspection", func(tool string) []string {
			if tool == "readelf" {
				return []string{"-s", req.Target}
			}
			return []string{"-C", req.Target}
		}, nil
	case ModeStrings:
		minLen := req.MinStringLen
		if minLen <= 0 {
			minLen = 4
		}
		return "string-extraction", func(tool string) []string {
			if strings.EqualFold(tool, "strings") {
				return []string{"-n", strconv.Itoa(minLen), req.Target}
			}
			return []string{req.Target}
		}, nil
	case ModeDisasm:
		return "disassembly", func(tool string) []string {
			switch tool {
			case "objdump":
				args := []string{"-d", "-M", "intel"}
				if req.Function != "" {
					args = append(args, "--disassemble="+req.Function)
				}
				return append(args, req.Target)
			case "radare2", "rizin":
				cmd := "aaa; afl"
				if req.Function != "" {
					cmd = "aaa; pdf @ " + req.Function
				}
				return []string{"-q", "-c", cmd, req.Target}
			default:
				return []string{req.Target}
			}
		}, nil
	case ModeR2Info:
		return "static-binary-analysis", func(tool string) []string {
			if tool == "radare2" || tool == "rizin" {
				return []string{"-q", "-c", "iI; iS; iz", req.Target}
			}
			return []string{req.Target}
		}, nil
	default:
		return "", nil, fmt.Errorf("static: unsupported mode %q", req.Mode)
	}
}
