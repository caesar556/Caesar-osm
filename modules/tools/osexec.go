package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/osexec"
)

const (
	osExecSchema   = `{"type": "function", "function": {"name": "os_exec", "description": "Execute a Linux command or shell pipeline in the authorized workspace with separate stdout/stderr, exit code, timeout, and optional background process tracking. Set timeout_seconds for long commands; use background=true and os_proc to monitor commands that may take longer than a foreground call.", "parameters": {"type": "object", "properties": {"command": {"type": "string", "description": "command or shell pipeline to execute"}, "args": {"type": "array", "items": {"type": "string"}, "description": "optional direct arguments (runs command directly without bash -c)"}, "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "optional environment variables"}, "cwd": {"type": "string", "description": "optional working directory within the workspace"}, "timeout_seconds": {"type": "integer", "description": "optional timeout in seconds"}, "background": {"type": "boolean", "description": "run in background and return a proc_id"}}, "required": ["command"]}}}`
	osScriptSchema = `{"type": "function", "function": {"name": "os_script", "description": "Create and execute a multi-step Bash or Python script in the organized scripts workspace. Use os_exec for simple one-line commands.", "parameters": {"type": "object", "properties": {"language": {"type": "string", "enum": ["bash", "python"], "description": "script language"}, "content": {"type": "string", "description": "full script source code"}, "name": {"type": "string", "description": "optional script name"}, "args": {"type": "array", "items": {"type": "string"}, "description": "optional script arguments"}, "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "optional environment variables"}, "cwd": {"type": "string", "description": "optional working directory within the workspace"}, "timeout_seconds": {"type": "integer", "description": "optional timeout in seconds"}, "background": {"type": "boolean", "description": "run in background and return a proc_id"}}, "required": ["language", "content"]}}}`
	osProcSchema   = `{"type": "function", "function": {"name": "os_proc", "description": "Manage background OS processes: list, check status, read stdout/stderr output, wait for completion, or terminate process groups.", "parameters": {"type": "object", "properties": {"action": {"type": "string", "enum": ["list", "status", "output", "wait", "kill"]}, "proc_id": {"type": "string", "description": "process ID returned by os_exec or os_script"}, "wait_seconds": {"type": "integer", "description": "seconds to wait (for wait action)"}, "tail_lines": {"type": "integer", "description": "number of trailing lines to return (for output/wait)"}}, "required": ["action"]}}}`
	osEnvSchema    = `{"type": "function", "function": {"name": "os_env", "description": "Discover OS info, available interpreters, installed tools on PATH, isolation mode, and missing dependencies.", "parameters": {"type": "object", "properties": {"tools": {"type": "array", "items": {"type": "string"}, "description": "optional list of specific tool names to check availability and versions"}}, "required": []}}}`
)

// EnableOSEngine creates an osexec.Engine from t.Box and t.Policy() and registers
// os_exec, os_script, os_proc, and os_env through ToolRegistry.
func (t *Tools) EnableOSEngine() (*osexec.Engine, error) {
	bwrap, err := bwrapBinary()
	if err != nil {
		return nil, err
	}
	workDir := t.Box.Dir
	if strings.TrimSpace(workDir) == "" {
		workDir = t.Box.Home
	}
	eng, err := osexec.New(osexec.Config{
		WorkDir:             workDir,
		BwrapPath:           bwrap,
		HomeDir:             t.Box.Home,
		SpillDir:            t.Box.Spill,
		DefaultTimeout:      t.Box.Timeout, // 5 min default; os_exec callers override with timeout_seconds
		AllowDirectFallback: false,
		Net:                 t.Box.Net,
		NetworkWrap: func(ctx context.Context, argv []string) (string, []string, error) {
			b := t.box()
			b.Net = true
			return b.netCommandFinal(ctx, argv)
		},
		Policy:    t.Policy(),
		ExtraDirs: t.Box.ExtraDirs,
		Hide:      t.Box.Hide,
		Show:      t.Box.Show,
		Env:       t.Box.Env,
	})
	if err != nil {
		return nil, err
	}
	t.RegisterOSEngine(eng)
	return eng, nil
}

// RegisterOSEngine registers an existing osexec.Engine's tools on t through ToolRegistry.
func (t *Tools) RegisterOSEngine(eng *osexec.Engine) {
	if eng == nil {
		return
	}
	t.osExecMu.Lock()
	t.osExec = eng
	t.osExecMu.Unlock()
	_ = t.executionOrchestrator().Register("osexec", osExecWorker{engine: eng})

	t.Register(ToolDefinition{
		Name:        "os_exec",
		Description: "Execute a Linux command or shell pipeline",
		Schema:      json.RawMessage(osExecSchema),
		ReadOnly:    func(in string) bool { return readOnlyOSExec(in) },
		Destructive: func(in string) bool { return !readOnlyOSExec(in) },
		Independent: func(in string) bool { return readOnlyOSExec(in) },
	}, func(ctx context.Context, args string) Result {
		var req osexec.ExecRequest
		if err := json.Unmarshal([]byte(args), &req); err != nil {
			return Result{Out: "arguments must be a JSON object: " + err.Error(), Input: args}
		}
		in := req.Command
		if len(req.Args) > 0 {
			in += " " + strings.Join(req.Args, " ")
		}
		if r, ok := t.allowed(ctx, "os_exec", in); !ok {
			return r
		}
		return t.executeOS(ctx, "os_exec", in, osExecJob{Operation: "exec", Exec: req}, time.Duration(req.TimeoutSeconds)*time.Second)
	})

	t.Register(ToolDefinition{
		Name:        "os_script",
		Description: "Create and execute a Bash or Python script",
		Schema:      json.RawMessage(osScriptSchema),
		ReadOnly:    func(string) bool { return false },
		Destructive: func(string) bool { return true },
		Independent: func(string) bool { return false },
	}, func(ctx context.Context, args string) Result {
		var req osexec.ScriptRequest
		if err := json.Unmarshal([]byte(args), &req); err != nil {
			return Result{Out: "arguments must be a JSON object: " + err.Error(), Input: args}
		}
		in := fmt.Sprintf("%s script (%d bytes)", req.Language, len(req.Content))
		if req.Name != "" {
			in = fmt.Sprintf("%s script %s", req.Language, req.Name)
		}
		if r, ok := t.allowed(ctx, "os_script", in); !ok {
			return r
		}
		return t.executeOS(ctx, "os_script", in, osExecJob{Operation: "script", Script: req}, time.Duration(req.TimeoutSeconds)*time.Second)
	})

	t.Register(ToolDefinition{
		Name:        "os_proc",
		Description: "Manage background OS processes",
		Schema:      json.RawMessage(osProcSchema),
		ReadOnly: func(in string) bool {
			var req osexec.ProcRequest
			_ = json.Unmarshal([]byte(in), &req)
			return strings.ToLower(strings.TrimSpace(req.Action)) != "kill"
		},
		Destructive: func(in string) bool {
			var req osexec.ProcRequest
			_ = json.Unmarshal([]byte(in), &req)
			return strings.ToLower(strings.TrimSpace(req.Action)) == "kill"
		},
		Independent: func(in string) bool { return true },
	}, func(ctx context.Context, args string) Result {
		var req osexec.ProcRequest
		if err := json.Unmarshal([]byte(args), &req); err != nil {
			return Result{Out: "arguments must be a JSON object: " + err.Error(), Input: args}
		}
		if strings.ToLower(strings.TrimSpace(req.Action)) == "kill" {
			if r, ok := t.allowed(ctx, "os_proc", "kill "+req.ProcID); !ok {
				return r
			}
		}
		res := eng.ManageProc(ctx, req)
		return Result{
			Out:   res.Format(),
			Input: args,
			Ran:   res.Error == "",
		}
	})

	t.Register(ToolDefinition{
		Name:        "os_env",
		Description: "Discover OS environment, interpreters, and available tools",
		Schema:      json.RawMessage(osEnvSchema),
		ReadOnly:    func(string) bool { return true },
		Destructive: func(string) bool { return false },
		Independent: func(string) bool { return true },
	}, func(ctx context.Context, args string) Result {
		var req osexec.DiscoverRequest
		if strings.TrimSpace(args) != "" {
			if err := json.Unmarshal([]byte(args), &req); err != nil {
				return Result{Out: "arguments must be a JSON object: " + err.Error(), Input: args}
			}
		}
		info := eng.Discover(ctx, req)
		return Result{
			Out:   info.Format(),
			Input: args,
			Ran:   true,
		}
	})
}

func readOnlyOSExec(args string) bool {
	var req osexec.ExecRequest
	if json.Unmarshal([]byte(args), &req) != nil || req.Background {
		return false
	}
	b, _ := json.Marshal(map[string]string{"command": req.Command})
	return readOnlyShell(string(b))
}

// executeInstaller runs allowlisted toolmanager commands in a dedicated jailed
// osexec engine with network access restricted to allowlisted package registries.
// It never shares the target-facing engine's network permissions.
func (t *Tools) ExecuteInstaller(ctx context.Context, in string, req osexec.ExecRequest) Result {
	return t.executeInstaller(ctx, in, req)
}

func (t *Tools) executeInstaller(ctx context.Context, in string, req osexec.ExecRequest) Result {
	s := t.shared()
	s.installerOnce.Do(func() {
		bwrap, err := bwrapBinary()
		if err != nil {
			return
		}
		workDir := s.Box.Dir
		if strings.TrimSpace(workDir) == "" {
			workDir = s.Box.Home
		}
		eng, err := osexec.New(osexec.Config{
			WorkDir:             workDir,
			BwrapPath:           bwrap,
			HomeDir:             s.Box.Home,
			SpillDir:            s.Box.Spill,
			DefaultTimeout:      2 * time.Minute,
			AllowDirectFallback: false,
			Net:                 true,
			NetworkWrap: func(ctx context.Context, argv []string) (string, []string, error) {
				b := s.box()
				b.Net = true
				b.AllowToolRegistries = true
				return b.netCommandFinal(ctx, argv)
			},
			Policy:    s.Policy(),
			ExtraDirs: s.Box.ExtraDirs,
			Hide:      s.Box.Hide,
			Show:      s.Box.Show,
			Env:       s.Box.Env,
		})
		if err == nil {
			s.installerEng = eng
			_ = s.executionOrchestrator().Register("osexec_install", osExecWorker{engine: eng})
		}
	})
	if s.installerEng == nil {
		return Result{Out: "(not run: jailed installer engine unavailable)", Input: in, Blocked: "OSM sandbox unavailable"}
	}
	return s.executeOSWorker(ctx, "tool_ensure", in, osExecJob{Operation: "exec", Exec: req}, 2*time.Minute, "osexec_install")
}

// CloseOSEngine terminates any running background processes managed by the OS Execution Engine.
func (t *Tools) CloseOSEngine() {
	s := t.shared()
	s.osExecMu.Lock()
	eng := s.osExec
	s.osExecMu.Unlock()
	if eng != nil {
		eng.Close()
	}
}
