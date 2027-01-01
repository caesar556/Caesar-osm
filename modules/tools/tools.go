// Package tools runs the model's tool calls: run_shell and http_request inside a bubblewrap jail, scope-checked
// first. Output strings follow ../ctf/env.py, which the model trained on.
package tools

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"caesar-osm/modules/evidence"
	"caesar-osm/modules/execution"
	"caesar-osm/modules/osexec"
	"caesar-osm/modules/recovery"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/toolmanager"
)

// Schemas: CTF_TOOLS from ../osm/agent_tools.py, byte for byte (json.dumps), minus search_kb (no RAG for now).
// The model learned these strings.
var Schemas = json.RawMessage(`[{"type": "function", "function": {"name": "run_shell", "description": "Run a bash command in the challenge box (working dir /chal) and return its output", "parameters": {"type": "object", "properties": {"command": {"type": "string", "description": "the full command line"}}, "required": ["command"]}}}, {"type": "function", "function": {"name": "http_request", "description": "Send an HTTP request from the challenge box and return status, headers and body", "parameters": {"type": "object", "properties": {"method": {"type": "string", "description": "GET, POST, PUT, ..."}, "url": {"type": "string", "description": "full URL"}, "body": {"type": "string", "description": "request body (form-encoded for POST), may be empty"}}, "required": ["method", "url", "body"]}}}]`)

// Schema is the tools this job can use, in the trained wording: http_request only when the box has network (on a
// file job it can only fail, and its schema costs tokens every step), and the box's real working dir in place of
// the trained "/chal" (the model otherwise looks in /chal, finds nothing, and reports the folder empty).
func (t *Tools) Schema() json.RawMessage {
	var all []json.RawMessage
	json.Unmarshal(Schemas, &all) // raw elements keep the trained bytes
	if !t.Box.Net {
		all = all[:1] // run_shell
	}
	parts := make([]string, len(all))
	for i, r := range all {
		parts[i] = string(r)
	}
	if t.Extra != nil {
		parts = append(parts, t.extraSchemas()...)
	}
	t.regMu.RLock()
	if t.reg != nil {
		t.reg.mu.RLock()
		ctx := t.InvestigationContext()
		for _, name := range t.reg.order {
			rt := t.reg.tools[name]
			if rt.def.Applicable != nil && !rt.def.Applicable(ctx) {
				continue
			}
			if len(rt.def.Schema) > 0 {
				parts = append(parts, string(rt.def.Schema))
			}
		}
		t.reg.mu.RUnlock()
	}
	t.regMu.RUnlock()
	dir, _ := json.Marshal(t.Box.Dir)
	workDesc := "working dir " + string(dir[1:len(dir)-1])
	if len(t.Box.ExtraDirs) > 0 {
		extra := make([]string, 0, len(t.Box.ExtraDirs))
		for _, d := range t.Box.ExtraDirs {
			if enc, err := json.Marshal(d); err == nil {
				extra = append(extra, string(enc[1:len(enc)-1]))
			}
		}
		workDesc += "; also has full access to: " + strings.Join(extra, ", ")
	}
	s := "[" + strings.Join(parts, ", ") + "]"
	return json.RawMessage(strings.Replace(s, "(working dir /chal)", "("+workDesc+")", 1))
}

type Tools struct {
	Box   Box
	Ask   func(ctx context.Context, tool, input string) bool          // before an in-scope call runs: false = don't (nil runs all)
	Extra *Extra                                                      // the chat's loadable tools; nil = only the trained two
	Watch func(context.Context) (context.Context, context.CancelFunc) // ends background jobs on the kill switch (audit.Log.Watch); nil = none
	Plan  bool                                                        // plan mode: only read-only calls run

	AllowChanges      bool // prove_change may run with nobody to ask (one-shot -allow-changes)
	MaxConcurrent     int  // max simultaneous tool executions (0 = unlimited)
	ExecutionObserver execution.Observer

	loaded []string // loaded tools, in load order
	guided bool     // the model has the Caido guide
	// the model has the recon method, of the investigation that is open
	reconTold bool
	root      *Tools // a helper's: the main agent's tools, which hold what they share (nil = this is it)
	jobMu     sync.Mutex
	jobs      []*job // background jobs, id = index+1

	regMu    sync.RWMutex
	reg      *ToolRegistry
	autoOnce       sync.Once
	strategyOnce   sync.Once
	strategyText   string
	toolMgr        *toolmanager.Manager
	recoveryEng    *recovery.Engine
	osExecMu       sync.Mutex
	osExec         *osexec.Engine
	installerOnce  sync.Once
	installerEng   *osexec.Engine
	execMu   sync.Mutex
	exec     *execution.Orchestrator

	semMu sync.Mutex
	sem   chan struct{}

	netFailureMu sync.Mutex
	netFailure   string // first network-jail startup failure; prevents retries through alternate tools

	polMu  sync.Mutex
	policy *scope.Policy // sole authorization authority; nil until bound (then a deny-all policy)

	sentMu  sync.Mutex        // request_as GETs run in parallel
	sent    []string          // requests that may have changed something: what the model posted itself proves nothing
	read    map[string]string // script URL -> the addresses found in it
	asked   map[string]bool   // "account URL" of every range this agent asked for since it last changed something
	walk    map[string][2]int // address with a range -> where its last empty range ended, and how many were empty in a row
	told    map[string]bool   // scripts whose addresses this agent has seen (its own, not shared)
	proved  map[string]bool   // owner and URL already proven: not replayed again
	lists   map[string]string // recon's lists as last written for the commands
	hosts   []string          // names under the scope's *.domains seen in answers, newest last
	acts    *regexp.Regexp    // addresses that change something, by their API description
	next    time.Time         // when the next request may go: Extra.Rate, or a 429
	slow    time.Duration     // least time between requests, once a target said 429
	loginMu sync.Mutex
	fresh   map[string]relogin // account -> its renewed login
	inCaido map[string]string  // requestKey -> its id in Caido's history

	guardMu   sync.Mutex
	hostsSeen map[string]*hostState // what the guard knows of each host, by hostKey
}

// Helper: the same tools for a helper: what it loads is its own; the background jobs and the record of what was
// sent (one agent's planted value must not prove another's finding) stay shared.
func (t *Tools) Helper() *Tools {
	t.regMu.RLock()
	reg := t.reg
	t.regMu.RUnlock()
	return &Tools{Box: t.Box, Ask: t.Ask, Extra: t.Extra, Watch: t.Watch, Plan: t.Plan, AllowChanges: t.AllowChanges,
		MaxConcurrent: t.MaxConcurrent, loaded: slices.Clone(t.loaded), root: t.shared(), policy: t.Policy(), reg: reg}
}

func (t *Tools) acquireSlot(ctx context.Context) error {
	s := t.shared()
	if s.MaxConcurrent <= 0 {
		return nil
	}
	s.semMu.Lock()
	if s.sem == nil || cap(s.sem) != s.MaxConcurrent {
		s.sem = make(chan struct{}, s.MaxConcurrent)
	}
	sem := s.sem
	s.semMu.Unlock()
	select {
	case sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *Tools) releaseSlot() {
	s := t.shared()
	if s.MaxConcurrent <= 0 {
		return
	}
	s.semMu.Lock()
	sem := s.sem
	s.semMu.Unlock()
	if sem != nil {
		select {
		case <-sem:
		default:
		}
	}
}

// Policy returns the scope authority every tool call is gated through. A Tools
// nobody bound one to gets a deny-all policy (empty scope), never an implicit allow.
func (t *Tools) Policy() *scope.Policy {
	t.polMu.Lock()
	defer t.polMu.Unlock()
	if t.policy == nil {
		t.policy = scope.NewPolicy(scope.Scope{}, scope.SourceUnknown)
	}
	return t.policy
}

// BindScopePolicy attaches the policy this Tools authorizes through. Call it at
// construction; helpers share the same policy pointer.
func (t *Tools) BindScopePolicy(p *scope.Policy) {
	if p == nil {
		return
	}
	t.polMu.Lock()
	t.policy = p
	t.polMu.Unlock()
}

// SetScope updates the active scope through the policy: it takes effect at once
// and cancels every in-flight gated operation. Until the investigation runtime
// owns scope mutation (a later step), this is the single writer behind /scope.
func (t *Tools) SetScope(sc scope.Scope, source scope.Source) scope.Snapshot {
	return t.Policy().Update(sc, source)
}

// CurrentScope returns the active scope value, read fresh from the policy.
func (t *Tools) CurrentScope() scope.Scope { return t.Policy().Scope() }

// ScopeSnapshot returns the active scope snapshot from the policy.
func (t *Tools) ScopeSnapshot() (scope.Snapshot, bool) { return t.Policy().Snapshot(), true }

// gated runs run under the scope gate for a synchronous caller: check runs
// against the scope current at start (inside Policy.Start), run receives a
// context that a scope change cancels, and gated returns when run ends. A nil
// check registers and cancellations only: for outbound paths that do not touch
// the target (public recon services, the user's own renew hook, the local
// Caido/MCP control plane) the gate still applies, the target check does not.
func (t *Tools) gated(ctx context.Context, check func(scope.Scope) error, run func(context.Context) error) error {
	res := make(chan error, 1)
	done, err := t.Policy().Start(ctx, check, func(opCtx context.Context) error {
		go func() { res <- run(opCtx) }()
		return nil
	})
	if err != nil {
		return err
	}
	err = <-res
	done()
	return err
}

func (t *Tools) shared() *Tools {
	if t.root != nil {
		return t.root
	}
	return t
}

// Result of one call. Ran: it executed against the target, so its output is evidence. Input: what the model sent.
// Exit and Took: a jailed command's exit code and run time (after any approval), for the screen.
type Result struct {
	Out, Input, Blocked string
	ExecutionID         string
	Ran                 bool
	Exit                int
	Took                time.Duration
	TimedOut            bool
	Verdict             *evidence.Verdict   // a proof tool's: what it proved, or why not
	Also                []*evidence.Verdict // more proofs of the same call
}
