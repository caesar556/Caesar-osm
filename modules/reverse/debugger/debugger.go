// Package debugger provides capability-based batch debugging adapters for
// gdb/pwndbg (plus optional Windows debugger hooks when available).
package debugger

import (
	"context"
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/runtime"
)

// DebugRequest configures a batch debugger session.
type DebugRequest struct {
	Target   string        `json:"target"`
	TaskID   string        `json:"task_id,omitempty"`
	Flavor   string        `json:"flavor,omitempty"` // gdb (default), pwndbg, x64dbg, windbg
	Commands []string      `json:"commands,omitempty"`
	Timeout  time.Duration `json:"timeout,omitempty"`
}

// DebugResult summarizes a batch debugger execution.
type DebugResult struct {
	Tool        string `json:"tool,omitempty"`
	Capability  string `json:"capability"`
	Ran         bool   `json:"ran"`
	Blocked     string `json:"blocked,omitempty"`
	InstallHint string `json:"install_hint,omitempty"`
	Output      string `json:"output,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	ExitCode    int    `json:"exit_code"`
}

// RunBatch resolves the debugging capability via rt and executes debugger
// commands in non-interactive batch mode.
func RunBatch(ctx context.Context, rt runtime.Runtime, req DebugRequest) (DebugResult, error) {
	flavor := strings.ToLower(strings.TrimSpace(req.Flavor))
	if flavor == "" {
		flavor = "gdb"
	}
	capName := "dynamic-debugging"
	if flavor == "gdb" || flavor == "pwndbg" {
		capName = "linux-debugging"
	}
	res := DebugResult{Capability: capName}
	if rt == nil {
		res.Blocked = "debugger: runtime is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}
	if strings.TrimSpace(req.Target) == "" {
		res.Blocked = "debugger: target path is required"
		return res, fmt.Errorf("%s", res.Blocked)
	}

	h, err := rt.ResolveTool(ctx, capName)
	if err != nil || !h.Available {
		res.Blocked = fmt.Sprintf("capability %q unavailable for flavor %q", capName, flavor)
		if h.Reason != "" {
			res.Blocked += ": " + h.Reason
		}
		res.InstallHint = h.InstallHint
		return res, nil
	}
	res.Tool = h.Name
	if flavor != "gdb" && flavor != "pwndbg" {
		res.Blocked = fmt.Sprintf("batch CLI arguments are not implemented for debugger flavor %q", flavor)
		return res, nil
	}

	args := []string{"-q", "--batch"}
	for _, cmd := range req.Commands {
		if strings.TrimSpace(cmd) != "" {
			args = append(args, "-ex", cmd)
		}
	}
	args = append(args, req.Target)

	execRes, err := rt.Exec(ctx, runtime.ExecRequest{
		TaskID:  req.TaskID,
		Tool:    h.Name,
		Target:  req.Target,
		Command: h.Name,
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
