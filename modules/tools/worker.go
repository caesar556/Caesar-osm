package tools

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"caesar-osm/modules/execution"
	"caesar-osm/modules/mcp"
	"caesar-osm/modules/osexec"
	"caesar-osm/modules/scope"
)

// boxWorker is the first execution backend. It runs commands in Box's existing
// Bubblewrap jail; the worker contract lets another isolated backend replace
// it without changing tool schemas or Agent orchestration.
type boxWorker struct {
	policy *scope.Policy
}

type boxJob struct {
	Dir       string            `json:"dir"`
	Home      string            `json:"home"`
	ExtraDirs []string          `json:"extra_dirs,omitempty"`
	Hide      []string          `json:"hide,omitempty"`
	Show      []string          `json:"show,omitempty"`
	Env       []string          `json:"env,omitempty"`
	Spill     string            `json:"spill,omitempty"`
	Net       bool              `json:"net,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Rate      int               `json:"rate,omitempty"`
	Deny      int               `json:"deny,omitempty"`
	Timeout   time.Duration     `json:"timeout,omitempty"`
	Args      []string          `json:"args"`
}

type osExecJob struct {
	Operation string               `json:"operation"`
	Exec      osexec.ExecRequest   `json:"exec,omitempty"`
	Script    osexec.ScriptRequest `json:"script,omitempty"`
}

type osExecWorker struct{ engine *osexec.Engine }

type mcpJob struct {
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

type mcpWorker struct{ conn *mcp.Conn }

func (w mcpWorker) Execute(ctx context.Context, job execution.Job) execution.Result {
	var req mcpJob
	if err := json.Unmarshal(job.Payload, &req); err != nil {
		return execution.Result{JobID: job.ID, Worker: job.Worker, State: execution.Failed, ExitCode: -1, Error: err.Error()}
	}
	out, err := w.conn.Call(ctx, req.Name, req.Args)
	if err != nil {
		return execution.Result{JobID: job.ID, Worker: job.Worker, State: execution.Failed, ExitCode: -1, Error: err.Error()}
	}
	return execution.Result{JobID: job.ID, Worker: job.Worker, State: execution.Completed, Output: out, ExitCode: 0}
}

func (w osExecWorker) Execute(ctx context.Context, job execution.Job) execution.Result {
	var req osExecJob
	if err := json.Unmarshal(job.Payload, &req); err != nil {
		return execution.Result{JobID: job.ID, Worker: job.Worker, State: execution.Failed, ExitCode: -1, Error: "invalid os_exec job: " + err.Error()}
	}
	var res osexec.ExecResult
	switch req.Operation {
	case "exec":
		res = w.engine.Exec(ctx, req.Exec)
	case "script":
		res = w.engine.RunScript(ctx, req.Script)
	default:
		return execution.Result{JobID: job.ID, Worker: job.Worker, State: execution.Failed, ExitCode: -1, Error: "unknown os_exec operation"}
	}
	state := execution.Completed
	if res.Blocked != "" {
		state = execution.Blocked
	} else if res.Error != "" {
		state = execution.Failed
	}
	return execution.Result{JobID: job.ID, Worker: job.Worker, State: state, Output: res.Format(), ExitCode: res.ExitCode,
		Duration: time.Duration(res.DurationMS) * time.Millisecond, TimedOut: res.TimedOut, Error: res.Error, Blocked: res.Blocked}
}

func (worker boxWorker) Execute(ctx context.Context, job execution.Job) execution.Result {
	var req boxJob
	if err := json.Unmarshal(job.Payload, &req); err != nil {
		return execution.Result{JobID: job.ID, Worker: job.Worker, State: execution.Failed, ExitCode: -1, Error: "invalid box job: " + err.Error()}
	}
	b := Box{Dir: req.Dir, Home: req.Home, ExtraDirs: req.ExtraDirs, Hide: req.Hide, Show: req.Show, Env: req.Env, Policy: worker.policy,
		Spill: req.Spill, Net: req.Net, Headers: req.Headers, Rate: req.Rate, Deny: req.Deny, Timeout: req.Timeout}
	start := time.Now()
	out, full, code := b.RunDetailed(ctx, req.Args...)
	r := execution.Result{JobID: job.ID, Worker: job.Worker, Output: out, FullOutput: full, ExitCode: code,
		StartedAt: start.UTC(), FinishedAt: time.Now().UTC(), Duration: time.Since(start)}
	switch {
	case code == 125 && strings.Contains(out, "network sandbox:"):
		r.State, r.Blocked = execution.Blocked, "OSM network sandbox unavailable"
	case code < 0 && strings.Contains(out, "(command timed out after"):
		r.State, r.TimedOut = execution.Failed, true
	case code < 0:
		r.State, r.Error = execution.Blocked, strings.TrimSpace(out)
		r.Blocked = "OSM sandbox unavailable"
	case strings.Contains(out, "(command timed out after"):
		r.State, r.TimedOut = execution.Failed, true
	default:
		r.State = execution.Completed
	}
	return r
}

func (t *Tools) executionOrchestrator() *execution.Orchestrator {
	s := t.shared()
	s.execMu.Lock()
	defer s.execMu.Unlock()
	if s.exec == nil {
		observer := s.ExecutionObserver
		if observer == nil && s.Extra != nil && s.Extra.RunDir != "" {
			if journal, err := execution.NewFileJournal(filepath.Join(s.Extra.RunDir, "execution-journal.jsonl")); err == nil {
				observer = journal
			}
		}
		s.exec = execution.New(s.Policy(), s.MaxConcurrent, observer)
		_ = s.exec.Register("bwrap", boxWorker{policy: s.Policy()})
	}
	return s.exec
}

func (t *Tools) executeBox(ctx context.Context, b Box, name, in string, check func(scope.Scope) error, argv ...string) execution.Result {
	payload, _ := json.Marshal(boxJob{Dir: b.Dir, Home: b.Home, ExtraDirs: b.ExtraDirs, Hide: b.Hide, Show: b.Show, Env: b.Env,
		Spill: b.Spill, Net: b.Net, Headers: b.Headers, Rate: b.Rate, Deny: b.Deny, Timeout: b.Timeout, Args: argv})
	investigation := ""
	if t.Extra != nil {
		investigation = t.Extra.Investigation
	}
	result := t.executionOrchestrator().Execute(ctx, execution.Job{Tool: name, Worker: "bwrap", Input: in, Investigation: investigation,
		Target: linkRE.FindString(in), Network: b.Net, Timeout: b.Timeout, Payload: payload}, check)
	if result.State == execution.Blocked && (strings.Contains(result.FullOutput, "network sandbox:") || strings.Contains(result.Output, "network sandbox:")) {
		t.rememberNetworkFailure(result.FullOutput + " " + result.Output)
	}
	return result
}

func (t *Tools) executeOS(ctx context.Context, name, in string, req osExecJob, timeout time.Duration) Result {
	return t.executeOSWorker(ctx, name, in, req, timeout, "osexec")
}

func (t *Tools) executeOSWorker(ctx context.Context, name, in string, req osExecJob, timeout time.Duration, workerName string) Result {
	payload, _ := json.Marshal(req)
	check := func(sc scope.Scope) error {
		if req.Operation != "exec" {
			return nil // Engine applies its language-aware script scope check before starting.
		}
		command := req.Exec.Command + " " + strings.Join(req.Exec.Args, " ")
		return sc.CheckCommand(command)
	}
	investigation := ""
	if t.Extra != nil {
		investigation = t.Extra.Investigation
	}
	job := t.executionOrchestrator().Execute(ctx, execution.Job{Tool: name, Worker: workerName, Input: in, Investigation: investigation,
		Target: linkRE.FindString(in), Network: t.Box.Net, Timeout: timeout, Payload: payload}, check)
	if strings.Contains(job.Blocked, "network sandbox") || strings.Contains(job.Error, "network sandbox:") {
		t.rememberNetworkFailure(job.Error + " " + job.Blocked)
		return Result{Out: "[BLOCKED] OSM network sandbox unavailable: " + strings.TrimSpace(job.Error+" "+job.Blocked), Input: in,
			Blocked: "OSM network sandbox unavailable", Exit: job.ExitCode, Took: job.Duration, ExecutionID: job.JobID}
	}
	if job.State == execution.Blocked && job.Blocked != "" {
		return t.scopeBlocked(in, errors.New(job.Blocked))
	}
	return Result{Out: job.Output, Input: in, Blocked: job.Blocked, Ran: job.ExitCode != -1 || job.TimedOut,
		Exit: job.ExitCode, Took: job.Duration, TimedOut: job.TimedOut, ExecutionID: job.JobID}
}
