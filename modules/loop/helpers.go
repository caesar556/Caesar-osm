package loop

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

const (
	maxHelpers   = 8 // started per job, or twice Cfg.AtOnce if that is more
	atOnce       = 4 // running, when Cfg.AtOnce doesn't say; the others wait
	helperSteps  = 20
	helperCalls  = 40
	helperTokens = 60000 // generated
	nearSteps    = 5     // left when a helper is told to finish
	nearCalls    = 10
)

func delegateSchema(kinds []tools.Agent) string {
	agent := ""
	if len(kinds) > 0 {
		var names, about []string
		for _, k := range kinds {
			if k.Name == "general" {
				continue
			}
			names, about = append(names, k.Name), append(about, k.Name+": "+cmp.Or(k.Desc, "no description"))
		}
		enum, _ := json.Marshal(names)
		desc, _ := json.Marshal("a kind of helper; leave it out for a general one. " + strings.Join(about, "; "))
		agent = `"agent": {"type": "string", "enum": ` + string(enum) + `, "description": ` + string(desc) + `}, `
	}
	return `{"type": "function", "function": {"name": "delegate", "description": "Hand a self-contained sub-task to a helper with a fresh context and the same tools; you get back only its short report. Use it for long explorations whose details you won't need. Several delegate calls in one reply run at the same time: split independent work that way.", "parameters": {"type": "object", "properties": {"title": {"type": "string", "description": "3 to 6 words, shown to the user"}, "task": {"type": "string", "description": "what to do and what to report, with every detail it needs: it sees nothing of this conversation"}, ` + agent + `"background": {"type": "boolean", "description": "true: go on working, its report reaches you when it is done"}}, "required": ["task"]}}}`
}

// HelperModel is the model a kind of helper asks for, ready to use. Err: why it can't be.
type HelperModel struct {
	Client *model.Client
	Ctx    int
	Err    string
}

// Helper is one helper as the screen shows it. Status: waiting | running | done | failed | stopped.
type Helper struct {
	ID                   int
	Title, Kind, Task    string
	Status, Report       string
	Model                string
	Steps, Tokens, Calls int
	Start                time.Time
	Took                 time.Duration
	Log                  []Event
}

type helper struct {
	Helper
	args       string
	background bool
	told       bool
	cancel     context.CancelFunc
	done       chan struct{}
}

func (h *helper) ended() bool {
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

// Helpers returns this conversation's helpers, oldest first.
func (e *Engine) Helpers() []Helper {
	e.crewMu.Lock()
	defer e.crewMu.Unlock()
	out := make([]Helper, 0, len(e.crew))
	for _, h := range e.crew {
		s := h.Helper
		s.Log = slices.Clone(h.Log)
		if s.Status == "running" {
			s.Took = time.Since(s.Start)
		}
		out = append(out, s)
	}
	return out
}

// StopHelper ends helper id; the main agent is told the user stopped it.
func (e *Engine) StopHelper(id int) error {
	e.crewMu.Lock()
	defer e.crewMu.Unlock()
	if id < 1 || id > len(e.crew) {
		return fmt.Errorf("no agent %d", id)
	}
	if e.crew[id-1].ended() {
		return fmt.Errorf("agent %d already ended", id)
	}
	e.crew[id-1].cancel()
	return nil
}

func (e *Engine) startHelper(ctx context.Context, msgs []model.Msg, c tools.Call, first int) (h *helper, why string) {
	var a struct {
		Title, Task, Agent string
		Background         bool
	}
	if json.Unmarshal([]byte(c.Args), &a); strings.TrimSpace(a.Task) == "" {
		return nil, `delegate needs {"task": "..."}`
	}
	var kind tools.Agent
	if i := slices.IndexFunc(e.Cfg.Agents, func(k tools.Agent) bool { return k.Name == "general" }); i >= 0 {
		kind = e.Cfg.Agents[i]
	}
	if a.Agent != "" {
		i := slices.IndexFunc(e.Cfg.Agents, func(k tools.Agent) bool { return k.Name == a.Agent })
		if i < 0 {
			return nil, fmt.Sprintf("(not started: no agent called %q; leave agent out for a general helper)", a.Agent)
		}
		kind = e.Cfg.Agents[i]
	}
	e.crewMu.Lock()
	crewLen := len(e.crew)
	e.crewMu.Unlock()
	if n := max(maxHelpers, 2*e.Cfg.AtOnce); crewLen-first >= n {
		return nil, fmt.Sprintf("(not started: %d helpers already worked on this request; do the rest yourself)", n)
	}
	own, m := HelperModel{}, *e.Model
	if kind.Model != "" {
		if own = e.Cfg.Models[kind.Model]; own.Client == nil {
			return nil, fmt.Sprintf("(not started: its model %s can't be used: %s)", kind.Model, cmp.Or(own.Err, "not set up"))
		}
		m = *own.Client
	}
	if crewLen == first {
		e.slots = make(chan struct{}, cmp.Or(e.Cfg.AtOnce, atOnce))
	}
	slots := e.slots
	title := []rune(strings.Join(strings.Fields(cmp.Or(strings.TrimSpace(a.Title), a.Task)), " "))
	hctx, cancel := context.WithCancel(ctx)
	h = &helper{args: c.Args, background: a.Background, cancel: cancel, done: make(chan struct{}),
		Helper: Helper{ID: crewLen + 1, Title: string(title[:min(len(title), 60)]), Kind: a.Agent, Task: a.Task, Model: kind.Model, Status: "waiting"}}
	m.Busy = nil
	m.Stream = func(bool, string) {}
	supCfg := e.sup().Config()
	childSup := &DefaultSupervisor{
		Dir:          supCfg.Dir,
		BlockRepeats: supCfg.BlockRepeats,
		MaxDuration:  supCfg.MaxDuration,
		Lessons:      supCfg.Lessons,
		Memory:       supCfg.Memory,
		Domain:       supCfg.Domain,
		Failures:     supCfg.Failures, // share failure memory with helpers
		MaxCalls:     helperCalls,
		MaxTokens:    helperTokens,
	}
	childSup.NewJob()
	child := &Engine{
		Model: &m,
		Tools: e.Tools.Helper(),
		State: e.State.Helper(a.Task),
		Audit: e.Audit,
		Hooks: e.Hooks,
		Cfg:   e.Cfg,
		Sup:   childSup,
	}
	child.Cfg.Delegate, child.Cfg.MaxSteps, child.Cfg.Live, child.Cfg.Inbox = false, helperSteps, nil, nil
	child.Cfg.Helper = true
	if own.Ctx > 0 {
		child.Cfg.Ctx, child.Cfg.Reply = own.Ctx, min(8192, own.Ctx/4)
	}
	child.Tools.Plan = child.Tools.Plan || kind.ReadOnly
	child.Cfg.Log = func(ev Event) {
		ev.Sub = h.ID
		e.crewMu.Lock()
		switch ev.Kind {
		case "step":
			h.Steps, h.Tokens = h.Steps+1, ev.Prompt+ev.Gen
		case "tool":
			h.Calls, h.Log = h.Calls+1, append(h.Log, ev)
		}
		e.crewMu.Unlock()
		e.emit(ev)
	}
	task := []model.Msg{{Role: "user", Content: strings.TrimSpace(kind.Prompt+"\n\n"+a.Task) + "\n\nUse the tools as needed, then end with a short report: what you found, with exact values."}}
	if len(msgs) > 0 && msgs[0].Role == "system" {
		task = append([]model.Msg{msgs[0]}, task...)
	}
	e.crewMu.Lock()
	e.crew = append(e.crew, h)
	e.crewMu.Unlock()
	e.note("[agent] agent %d started: %s", h.ID, h.Title)
	go func() {
		defer cancel()
		status, report := "stopped", "(stopped before it started)"
		select {
		case slots <- struct{}{}:
			e.crewMu.Lock()
			h.Status, h.Start = "running", time.Now()
			e.crewMu.Unlock()
			status, report = child.help(hctx, task)
			<-slots
		case <-hctx.Done():
		}
		e.crewMu.Lock()
		if h.Status, h.Report = status, report; !h.Start.IsZero() {
			h.Took = time.Since(h.Start)
		}
		e.crewMu.Unlock()
		close(h.done)
	}()
	return h, ""
}

func (e *Engine) help(ctx context.Context, msgs []model.Msg) (status, report string) {
	defer func() {
		log := e.State.Log()
		for _, v := range e.State.Findings() {
			if v.OK {
				report += "\n\nProven by osm: " + v.Claim
			}
		}
		if r := record(log); r != "" {
			report += "\n\n" + r
		} else if status == "failed" && len(log) > 0 {
			report += "\n\n" + e.State.Summary(1500)
		}
	}()
	defer func() {
		if p := recover(); p != nil {
			status, report = "failed", fmt.Sprintf("(the helper failed: an osm error: %v)", p)
		}
	}()
	out, report, stop, err := e.Turn(ctx, msgs)
	if err == nil && strings.TrimSpace(report) == "" && stop != "killed" {
		_, report, stop, err = e.LastWord(ctx, out, "write your report now, with what you found so far and what is left.")
	}
	switch {
	case ctx.Err() != nil || stop == "killed":
		return "stopped", "(stopped by the user before it could report)"
	case err != nil:
		return "failed", "(the helper failed: " + err.Error() + ")"
	case strings.TrimSpace(report) == "":
		return "failed", "(the helper ended without a report" + map[bool]string{true: ": " + stop, false: ""}[stop != ""] + ")"
	case utf8.RuneCountInString(report) > tools.MaxOut:
		report = string([]rune(report)[:tools.MaxOut]) + "\n... [report cut]"
	}
	return "done", report
}

// LastWord gets the reply still due from a turn that ran out of steps or calls; no tool runs any more.
func (e *Engine) LastWord(ctx context.Context, msgs []model.Msg, ask string) (out []model.Msg, answer, stop string, err error) {
	e.sup().Close()
	e.Cfg.MaxSteps = 1
	return e.Turn(ctx, append(msgs, model.Msg{Role: "user", Content: "You are out of steps or tool calls. Call no more tools: " + ask}))
}

func (e *Engine) delegates(ctx context.Context, msgs []model.Msg, calls []tools.Call, first int) []string {
	outs := make([]string, len(calls))
	hs := make([]*helper, len(calls))
	for i, c := range calls {
		if hs[i], outs[i] = e.startHelper(ctx, msgs, c, first); hs[i] != nil && hs[i].background {
			outs[i] = fmt.Sprintf("agent %d started in the background. Its report reaches you by itself. Go on with other work, not its task; with nothing left to do, just reply: you get the report then. Never sleep or poll for it.", hs[i].ID)
		}
	}
	for i, h := range hs {
		if h != nil && !h.background {
			<-h.done
			outs[i] = e.report(h)
		}
	}
	return outs
}

func (e *Engine) report(h *helper) string {
	h.told = true
	_ = e.auditWrite("delegate", map[string]any{"id": h.ID, "task": h.Task, "model": h.Model, "status": h.Status, "report": h.Report})
	e.note("[agent] agent %d %s: %d tool calls, %.0fs", h.ID, h.Status, h.Calls, h.Took.Seconds())
	e.emit(Event{Kind: "tool", Tool: "delegate", Args: h.args, Out: h.Report})
	return h.Report
}

func (e *Engine) untold(first int) []*helper {
	e.crewMu.Lock()
	defer e.crewMu.Unlock()
	return slices.DeleteFunc(slices.Clone(e.crew[first:]), func(h *helper) bool { return !h.background || h.told })
}

func (e *Engine) reports(first int) string {
	var b strings.Builder
	for _, h := range e.untold(first) {
		if h.ended() {
			fmt.Fprintf(&b, "[agent %d, %s] %s\n%s\n\n", h.ID, h.Status, h.Title, e.report(h))
		}
	}
	return strings.TrimSpace(b.String())
}

func (e *Engine) stopHelpers(first int) {
	e.crewMu.Lock()
	hs := slices.Clone(e.crew[first:])
	e.crewMu.Unlock()
	for _, h := range hs {
		h.cancel()
		<-h.done
	}
}
