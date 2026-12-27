package tools

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
)

// ToolDefinition describes a tool registered with the Tool Execution System.
// Matches the 05-TOOL-EXECUTION-SYSTEM.md contract.
type ToolDefinition struct {
	Name        string
	Description string
	Schema      json.RawMessage
	ReadOnly    func(input string) bool
	Destructive func(input string) bool
	Independent func(input string) bool
	Applicable  func(ctx InvestigationContext) bool // nil means always applicable
}

// Executor executes a tool call with raw JSON arguments.
type Executor func(ctx context.Context, args string) Result

// InvestigationContext describes the active investigation state used by Registry.Schema
// to filter applicable tools.
type InvestigationContext struct {
	Net         bool
	Fingerprint []string
	Loaded      []string
	Extra       bool
	HasAccounts bool
	Look        bool
	HasCaido    bool
	WorkDir     string
}

// Registry is the uniform tool registration and schema-filtering contract.
type Registry interface {
	Register(def ToolDefinition, exec Executor)
	Schema(ctx InvestigationContext) json.RawMessage
}

type registeredTool struct {
	def  ToolDefinition
	exec Executor
}

// ToolRegistry is a thread-safe Registry implementation preserving registration order.
type ToolRegistry struct {
	mu    sync.RWMutex
	order []string
	tools map[string]registeredTool
}

// NewToolRegistry creates an empty ToolRegistry.
func NewToolRegistry() *ToolRegistry {
	return &ToolRegistry{tools: make(map[string]registeredTool)}
}

// Register adds or replaces a tool definition and its executor.
func (r *ToolRegistry) Register(def ToolDefinition, exec Executor) {
	if def.Name == "" || exec == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.tools[def.Name]; !exists {
		r.order = append(r.order, def.Name)
	}
	r.tools[def.Name] = registeredTool{def: def, exec: exec}
}

// Get returns the registered tool definition and executor by name.
func (r *ToolRegistry) Get(name string) (ToolDefinition, Executor, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rt, ok := r.tools[name]
	return rt.def, rt.exec, ok
}

// Schema returns the JSON array of tool schemas applicable to ctx.
func (r *ToolRegistry) Schema(ctx InvestigationContext) json.RawMessage {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var parts []string
	for _, name := range r.order {
		rt := r.tools[name]
		if rt.def.Applicable != nil && !rt.def.Applicable(ctx) {
			continue
		}
		if len(rt.def.Schema) == 0 {
			continue
		}
		s := string(rt.def.Schema)
		if ctx.WorkDir != "" {
			dir, _ := json.Marshal(ctx.WorkDir)
			s = strings.Replace(s, "(working dir /chal)", "(working dir "+string(dir[1:len(dir)-1])+")", 1)
		}
		parts = append(parts, s)
	}
	return json.RawMessage("[" + strings.Join(parts, ", ") + "]")
}

// Execute invokes the registered executor for name, returning false if not registered.
func (r *ToolRegistry) Execute(ctx context.Context, name, args string) (Result, bool) {
	_, exec, ok := r.Get(name)
	if !ok {
		return Result{}, false
	}
	return exec(ctx, args), true
}

// Register registers a custom tool on this Tools instance so it appears in Schema
// and is dispatched by Call alongside built-in tools.
func (t *Tools) Register(def ToolDefinition, exec Executor) {
	t.ensureRegistry().Register(def, exec)
}

func (t *Tools) ensureRegistry() *ToolRegistry {
	t.regMu.Lock()
	defer t.regMu.Unlock()
	if t.reg == nil {
		t.reg = NewToolRegistry()
	}
	return t.reg
}

// Registry returns a Registry view populated with the core, loaded, and custom tools.
func (t *Tools) Registry() *ToolRegistry {
	r := NewToolRegistry()

	var core []json.RawMessage
	_ = json.Unmarshal(Schemas, &core)
	if len(core) > 0 {
		r.Register(ToolDefinition{
			Name:        "run_shell",
			Description: "Run a bash command in the challenge box",
			Schema:      core[0],
			ReadOnly:    func(in string) bool { return readOnlyShell(in) },
			Destructive: func(in string) bool { return t.Acts("run_shell", in) || Guesses("run_shell", in) },
			Independent: func(in string) bool { return readOnlyShell(in) },
		}, func(ctx context.Context, args string) Result { return t.call(ctx, "run_shell", args) })
	}
	if len(core) > 1 {
		r.Register(ToolDefinition{
			Name:        "http_request",
			Description: "Send an HTTP request from the challenge box",
			Schema:      core[1],
			ReadOnly:    func(in string) bool { return t.ReadOnly("http_request", in) },
			Destructive: func(in string) bool { return t.Acts("http_request", in) },
			Independent: func(in string) bool { return t.Independent(Call{Name: "http_request", Args: in}) },
			Applicable:  func(ctx InvestigationContext) bool { return ctx.Net },
		}, func(ctx context.Context, args string) Result { return t.call(ctx, "http_request", args) })
	}

	// Register loaded group tools and custom tools.
	for _, name := range t.loaded {
		if raw, ok := schemas[name]; ok {
			n := name
			r.Register(ToolDefinition{
				Name:        n,
				Schema:      json.RawMessage(raw),
				ReadOnly:    func(in string) bool { return t.ReadOnly(n, in) },
				Destructive: func(in string) bool { return t.Destructive(n, in) },
				Independent: func(in string) bool { return t.Independent(Call{Name: n, Args: in}) },
				Applicable:  func(ctx InvestigationContext) bool { return slices.Contains(ctx.Loaded, n) },
			}, func(ctx context.Context, args string) Result { return t.call(ctx, n, args) })
		}
	}

	// Include any custom tools registered via t.Register.
	t.regMu.RLock()
	if t.reg != nil {
		t.reg.mu.RLock()
		for _, name := range t.reg.order {
			rt := t.reg.tools[name]
			r.Register(rt.def, rt.exec)
		}
		t.reg.mu.RUnlock()
	}
	t.regMu.RUnlock()

	return r
}

// InvestigationContext returns the current InvestigationContext for this Tools instance.
func (t *Tools) InvestigationContext() InvestigationContext {
	return InvestigationContext{
		Net:         t.Box.Net,
		Loaded:      slices.Clone(t.loaded),
		Extra:       t.Extra != nil,
		HasAccounts: len(t.accountNames()) > 0,
		Look:        t.Extra != nil && t.Extra.Look,
		HasCaido:    t.Extra != nil && t.Extra.Caido != nil,
		WorkDir:     t.Box.Dir,
	}
}

// Destructive reports whether a tool call may mutate target or local state.
func (t *Tools) Destructive(tool, input string) bool {
	t.regMu.RLock()
	reg := t.reg
	t.regMu.RUnlock()
	if reg != nil {
		if def, _, ok := reg.Get(tool); ok && def.Destructive != nil {
			return def.Destructive(input)
		}
	}
	switch tool {
	case "msf_exec", "prove_change":
		return true
	case "msf_search", "msf_info":
		return false
	}
	return t.Acts(tool, input) || Guesses(tool, input)
}
