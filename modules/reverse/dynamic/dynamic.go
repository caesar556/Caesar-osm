// Package dynamic provides capability-based sandboxed tracing adapters
// (strace, ltrace) routed strictly through runtime.Runtime.
package dynamic

import (
	"context"
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/runtime"
)

// Mode identifies the dynamic tracing mode.
type Mode string

const (
	ModeSyscall Mode = "syscall"
	ModeLibrary Mode = "library"
)

// TraceRequest configures a sandboxed dynamic trace of a target binary.
type TraceRequest struct {
	Target  string        `json:"target"`
	TaskID  string        `json:"task_id,omitempty"`
	Mode    Mode          `json:"mode"`
	Args    []string      `json:"args,omitempty"`
	Timeout time.Duration `json:"timeout,omitempty"`
}

// TraceResult holds the captured output of a dynamic trace.
type TraceResult struct {
	Tool        string `json:"tool,omitempty"`
	Capability  string `json:"capability"`
	Ran         bool   `json:"ran"`
	Blocked     string `json:"blocked,omitempty"`
	InstallHint string `json:"install_hint,omitempty"`
	Stdout      string `json:"stdout,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	ExitCode    int    `json:"exit_code"`
	TimedOut    bool   `json:"timed_out,omitempty"`
}

// Trace resolves the appropriate tracing capability (syscall-tracing or
// library-tracing) and executes the target under that tracer inside Runtime.
func Trace(ctx context.Context, rt runtime.Runtime, req TraceRequest) (TraceResult, error) {
	capName := "syscall-tracing"
	if req.Mode == ModeLibrary {
		capName = "library-tracing"
	}
	res := TraceResult{Capability: capName}
	if rt == nil {
		res.Blocked = "dynamic: runtime is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}
	if strings.TrimSpace(req.Target) == "" {
		res.Blocked = "dynamic: target path is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}

	h, err := rt.ResolveTool(ctx, capName)
	if err != nil || !h.Available {
		res.Blocked = fmt.Sprintf("capability %q unavailable", capName)
		if h.Reason != "" {
			res.Blocked += ": " + h.Reason
		}
		res.InstallHint = h.InstallHint
		return res, nil
	}
	res.Tool = h.Name

	args := []string{"-f"}
	args = append(args, req.Target)
	args = append(args, req.Args...)

	execRes, err := rt.Exec(ctx, runtime.ExecRequest{
		TaskID:  req.TaskID,
		Tool:    h.Name,
		Target:  req.Target,
		Command: h.Name,
		Args:    args,
		Timeout: req.Timeout,
	})
	res.Ran = execRes.Ran
	res.Stdout = execRes.Stdout
	res.Stderr = execRes.Stderr
	res.ExitCode = execRes.ExitCode
	res.TimedOut = execRes.TimedOut
	if execRes.Blocked != "" {
		res.Blocked = execRes.Blocked
	}
	return res, err
}
