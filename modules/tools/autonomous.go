package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"caesar-osm/modules/osexec"
	"caesar-osm/modules/recovery"
	"caesar-osm/modules/toolmanager"
	"caesar-osm/modules/webresearch"
)

const (
	toolEnsureSchema = `{"type": "function", "function": {"name": "tool_ensure", "description": "Dynamically discover, install, and verify a tool needed for the current task (reverse engineering, forensics, network, crypto, or pwn). Uses allowlisted installers, isolated environments first, and requests approval for system-level installs.", "parameters": {"type": "object", "properties": {"name": {"type": "string", "description": "tool name to ensure"}, "action": {"type": "string", "enum": ["ensure", "inspect", "list"]}, "category": {"type": "string", "description": "optional category filter for list (reverse|network|forensics|crypto|pwn|general)"}}, "required": []}}}`
	failureRecoverSchema = `{"type": "function", "function": {"name": "failure_recover", "description": "Classify a failed command, research the exact error using official sources, and apply a bounded safe fix (e.g. install a missing tool) before retrying. Preserves the original failure and history; web research is never evidence of a solve.", "parameters": {"type": "object", "properties": {"tool": {"type": "string", "description": "tool name"}, "command": {"type": "string", "description": "exact command that failed"}, "exit_code": {"type": "integer"}, "stdout": {"type": "string"}, "stderr": {"type": "string"}, "context": {"type": "object", "additionalProperties": {"type": "string"}}, "action": {"type": "string", "enum": ["recover", "classify", "research_technique"], "description": "recover (default), classify only, or research a challenge technique"}, "technique": {"type": "string", "description": "technique or dead-end description for research_technique"}}, "required": []}}}`
)

// autonomousAdapter adapts OSM's jailed os_exec runner to toolmanager/recovery
// interfaces without a shell and without weakening scope or approval gates.
type autonomousAdapter struct {
	t *Tools
}

func (a autonomousAdapter) Run(ctx context.Context, argv []string) (string, string, int, error) {
	if len(argv) == 0 {
		return "", "empty command", 125, fmt.Errorf("empty command")
	}
	if !toolmanager.SafeExecArgv(argv) {
		return "", "unsafe command rejected", 126, fmt.Errorf("unsafe command rejected")
	}
	// Ask through the existing approval path for install/run commands. Detection
	// and verification commands are read-only; install commands are not.
	in := strings.Join(argv, " ")
	if s, ok := a.t.allowed(ctx, "tool_ensure", in); !ok {
		return s.Out, s.Blocked, 126, fmt.Errorf("blocked: %s", s.Blocked)
	}
	req := osexec.ExecRequest{Command: argv[0], Args: append([]string{}, argv[1:]...)}
	res := a.t.executeOS(ctx, "tool_ensure", in, osExecJob{Operation: "exec", Exec: req}, 2*time.Minute)
	// executeOS puts the command's combined output in Out and any gate/approval
	// block reason in Blocked. Surface both so installation errors are visible.
	errText := strings.TrimSpace(res.Blocked)
	if res.Exit < 0 && errText == "" {
		errText = "command did not complete"
	}
	return res.Out, errText, res.Exit, nil
}

type approvalAdapter struct {
	t *Tools
}

func (a approvalAdapter) Approve(ctx context.Context, req toolmanager.ApprovalRequest) bool {
	if a.t.Ask == nil {
		return false // fail closed: no approver means no privileged install
	}
	in := strings.Join(req.Command, " ")
	return a.t.Ask(ctx, "tool_ensure", "PRIVILEGED_INSTALL "+req.Tool+": "+in)
}

// EnableAutonomousTooling registers tool_ensure and failure_recover on the
// existing ToolRegistry. The agent uses them on demand based on the task.
func (t *Tools) EnableAutonomousTooling() {
	if t == nil || t.Extra == nil {
		return
	}
	t.autoOnce.Do(func() {
		runner := autonomousAdapter{t: t}
		approver := approvalAdapter{t: t}
		reg := toolmanager.NewRegistry()
		mgr := toolmanager.NewManager(reg, runner, approver)
		mgr.Metadata = officialMetadataSource{t: t}
		if dir := strings.TrimSpace(t.Extra.RunDir); dir != "" {
			mgr.CacheTTL = 10 * time.Minute
		}
		researcher := &recovery.Researcher{
			Providers: t.webProviders(),
			Fetcher:   t.webFetcher(),
		}
		eng := recovery.NewEngine(recovery.Config{
			MaxRetries: 2, Researcher: researcher, Manager: mgr,
			Executor: runner, Approver: approver, WebEnabled: true,
		})
		t.toolMgr, t.recoveryEng = mgr, eng
	})

	t.Register(ToolDefinition{
		Name:        "tool_ensure",
		Description: "Discover, install, and verify tools needed for the current task",
		Schema:      json.RawMessage(toolEnsureSchema),
		ReadOnly: func(in string) bool {
			var req struct{ Action string }
			_ = json.Unmarshal([]byte(in), &req)
			return req.Action == "inspect" || req.Action == "list"
		},
		Destructive: func(in string) bool { return true },
		Independent: func(string) bool { return false },
	}, t.callToolEnsure)

	t.Register(ToolDefinition{
		Name:        "failure_recover",
		Description: "Classify, research, and safely recover from a failed command",
		Schema:      json.RawMessage(failureRecoverSchema),
		ReadOnly: func(in string) bool {
			var req struct{ Action string }
			_ = json.Unmarshal([]byte(in), &req)
			return req.Action == "classify" || req.Action == "research_technique"
		},
		Destructive: func(in string) bool {
			var req struct{ Action string }
			_ = json.Unmarshal([]byte(in), &req)
			return req.Action == "" || req.Action == "recover"
		},
		Independent: func(string) bool { return false },
	}, t.callFailureRecover)
}

// officialMetadataSource queries the existing webresearch providers for
// installation metadata when a tool is not in the curated registry. It returns
// only vetted registry-format fields, never raw shell commands.
type officialMetadataSource struct {
	t *Tools
}

func (s officialMetadataSource) Lookup(ctx context.Context, name string) (toolmanager.Entry, bool, error) {
	if !validToolName(name) {
		return toolmanager.Entry{}, false, nil
	}
	q := webresearch.Query{
		Text: fmt.Sprintf("official installation %s site:docs.python.org OR site:pypa.io OR site:github.com OR site:gnu.org", name),
		Intent: webresearch.IntentDocs, CreatedAt: time.Now().UTC(),
	}
	hits, _, err := s.t.webProviders().Search(ctx, q, 5)
	if err != nil || len(hits) == 0 {
		return toolmanager.Entry{}, false, err
	}
	// Only accept metadata from trusted official domains; never copy install
	// scripts from search results.
	e := toolmanager.Entry{
		Name: strings.ToLower(name), Description: "dynamically discovered tool",
		DetectCommand: name + " --version", VersionCommand: name + " --version",
		VerifyCommand: name + " --version", OfficialSource: hits[0].URL,
	}
	host := webresearch.CanonicalHitURL(hits[0].URL)
	switch {
	case strings.Contains(host, "pypa.io") || strings.Contains(host, "pipx"):
		e.Methods = []toolmanager.Method{toolmanager.MethodPipx}
		e.PipPackage = name
	case strings.Contains(host, "github.com"):
		e.Methods = []toolmanager.Method{toolmanager.MethodGoInstall, toolmanager.MethodPipx}
		e.GoPackage = "github.com/" + name + "/" + name + "@latest"
	default:
		return toolmanager.Entry{}, false, nil
	}
	return e, true, nil
}

func validToolName(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func (t *Tools) callToolEnsure(ctx context.Context, args string) Result {
	var in struct {
		Name     string `json:"name"`
		Action   string `json:"action"`
		Category string `json:"category"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return Result{Out: "arguments must be a JSON object: " + err.Error(), Input: args}
	}
	t.autoOnce.Do(func() { t.EnableAutonomousTooling() })
	if t.toolMgr == nil {
		return Result{Out: "(tool manager unavailable)", Input: args}
	}
	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "list":
		b, _ := json.MarshalIndent(t.toolMgr.Registry.ByCategory(in.Category), "", "  ")
		return Result{Out: string(b), Input: args, Ran: true}
	case "inspect":
		if !validToolName(in.Name) {
			return Result{Out: "valid tool name is required", Input: args}
		}
		st := t.toolMgr.Inspect(ctx, in.Name)
		b, _ := json.MarshalIndent(st, "", "  ")
		return Result{Out: string(b), Input: args, Ran: true}
	default:
		if !validToolName(in.Name) {
			return Result{Out: "valid tool name is required", Input: args}
		}
		st := t.toolMgr.Ensure(ctx, in.Name)
		b, _ := json.MarshalIndent(st, "", "  ")
		return Result{Out: string(b), Input: args, Ran: true}
	}
}

func (t *Tools) callFailureRecover(ctx context.Context, args string) Result {
	var in struct {
		Tool      string            `json:"tool"`
		Command   string            `json:"command"`
		ExitCode  int               `json:"exit_code"`
		Stdout    string            `json:"stdout"`
		Stderr    string            `json:"stderr"`
		Context   map[string]string `json:"context"`
		Action    string            `json:"action"`
		Technique string            `json:"technique"`
	}
	if err := json.Unmarshal([]byte(args), &in); err != nil {
		return Result{Out: "arguments must be a JSON object: " + err.Error(), Input: args}
	}
	t.autoOnce.Do(func() { t.EnableAutonomousTooling() })
	if t.recoveryEng == nil {
		return Result{Out: "(recovery unavailable)", Input: args}
	}
	f := recovery.Failure{
		Tool: in.Tool, Command: in.Command, ExitCode: in.ExitCode,
		Stdout: in.Stdout, Stderr: in.Stderr, Context: in.Context,
		Occurred: time.Now().UTC(),
	}
	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "classify":
		f.Category = recovery.Classify(f)
		b, _ := json.MarshalIndent(f, "", "  ")
		return Result{Out: string(b), Input: args, Ran: true}
	case "research_technique":
		if strings.TrimSpace(in.Technique) == "" {
			return Result{Out: "technique is required", Input: args}
		}
		var out string
		if err := t.gated(ctx, nil, func(opCtx context.Context) error {
			res := t.recoveryEng.ResearchForTechnique(opCtx, in.Technique, in.Command)
			b, _ := json.MarshalIndent(res, "", "  ")
			out = string(b)
			return nil
		}); err != nil {
			return Result{Out: "research error: " + err.Error(), Input: args}
		}
		return Result{Out: out, Input: args, Ran: true}
	default:
		if f.Category == "" {
			f.Category = recovery.Classify(f)
		}
		var res recovery.Result
		if err := t.gated(ctx, nil, func(opCtx context.Context) error {
			res = t.recoveryEng.Recover(opCtx, f)
			return nil
		}); err != nil {
			return Result{Out: "recovery error: " + err.Error(), Input: args}
		}
		b, _ := json.MarshalIndent(res, "", "  ")
		return Result{Out: string(b), Input: args, Ran: true}
	}
}
