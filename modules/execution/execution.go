// Package execution defines the job contract and lifecycle boundary between
// Agent/tool orchestration and isolated execution workers.
package execution

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"caesar-osm/modules/scope"
)

type State string

const (
	Created   State = "created"
	Queued    State = "queued"
	Running   State = "running"
	Completed State = "completed"
	Failed    State = "failed"
	Blocked   State = "blocked"
	Cancelled State = "cancelled"
)

// Job is the structured request sent to a worker. Payload is worker-specific
// JSON, while the lifecycle and policy fields are owned by the orchestrator.
type Job struct {
	ID            string        `json:"id"`
	Investigation string        `json:"investigation_id,omitempty"`
	Tool          string        `json:"tool"`
	Worker        string        `json:"worker"`
	Input         string        `json:"input"`
	Target        string        `json:"target,omitempty"`
	Network       bool          `json:"network,omitempty"`
	Timeout       time.Duration `json:"timeout"`
	Payload       []byte        `json:"payload,omitempty"`
	CreatedAt     time.Time     `json:"created_at"`
}

// Result is the worker's structured completion record.
type Result struct {
	JobID      string        `json:"job_id"`
	State      State         `json:"state"`
	Worker     string        `json:"worker"`
	Output     string        `json:"output,omitempty"`
	FullOutput string        `json:"full_output,omitempty"`
	Stderr     string        `json:"stderr,omitempty"`
	ExitCode   int           `json:"exit_code"`
	StartedAt  time.Time     `json:"started_at,omitempty"`
	FinishedAt time.Time     `json:"finished_at"`
	Duration   time.Duration `json:"duration"`
	TimedOut   bool          `json:"timed_out,omitempty"`
	Error      string        `json:"error,omitempty"`
	Blocked    string        `json:"blocked,omitempty"`
}

// Worker executes one structured job inside its own isolation boundary.
type Worker interface {
	Execute(context.Context, Job) Result
}

type ScopeCheck func(scope.Scope) error

// Observer receives lifecycle transitions. Implementations must return
// promptly; observer errors are surfaced as job errors before execution.
type Observer interface {
	Transition(context.Context, Job, State, time.Time) error
}

type ResultRecorder interface {
	RecordResult(context.Context, Job, Result) error
}

type JournalRecord struct {
	JobID         string    `json:"job_id"`
	Investigation string    `json:"investigation_id,omitempty"`
	Tool          string    `json:"tool"`
	Worker        string    `json:"worker"`
	Input         string    `json:"input,omitempty"`
	State         State     `json:"state"`
	At            time.Time `json:"at"`
	Result        *Result   `json:"result,omitempty"`
}

// FileJournal appends lifecycle events and final results to a private session
// journal. A previous process's final result is retained for review; it is not
// treated as authorization to replay or claim an interrupted job succeeded.
type FileJournal struct {
	mu   sync.Mutex
	path string
}

func NewFileJournal(path string) (*FileJournal, error) {
	if path == "" {
		return nil, errors.New("execution: journal path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return &FileJournal{path: path}, nil
}

func (j *FileJournal) Transition(_ context.Context, job Job, state State, at time.Time) error {
	return j.append(JournalRecord{JobID: job.ID, Investigation: job.Investigation, Tool: job.Tool, Worker: job.Worker,
		Input: job.Input, State: state, At: at})
}

func (j *FileJournal) RecordResult(_ context.Context, job Job, result Result) error {
	copy := result
	return j.append(JournalRecord{JobID: job.ID, Investigation: job.Investigation, Tool: job.Tool, Worker: job.Worker,
		Input: job.Input, State: result.State, At: time.Now().UTC(), Result: &copy})
}

func (j *FileJournal) append(record JournalRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	encErr := json.NewEncoder(f).Encode(record)
	syncErr := f.Sync()
	closeErr := f.Close()
	return errors.Join(encErr, syncErr, closeErr)
}

type Orchestrator struct {
	policy   *scope.Policy
	mu       sync.RWMutex
	workers  map[string]Worker
	observer Observer
	sem      chan struct{}
	seq      atomic.Uint64
}

func New(policy *scope.Policy, maxConcurrent int, observer Observer) *Orchestrator {
	var sem chan struct{}
	if maxConcurrent > 0 {
		sem = make(chan struct{}, maxConcurrent)
	}
	return &Orchestrator{policy: policy, workers: make(map[string]Worker), observer: observer, sem: sem}
}

func (o *Orchestrator) Register(name string, worker Worker) error {
	if name == "" || worker == nil {
		return errors.New("execution: worker name and implementation are required")
	}
	o.mu.Lock()
	o.workers[name] = worker
	o.mu.Unlock()
	return nil
}

// Execute applies lifecycle, queue limits, scope validation, cancellation and
// timeout handling consistently before handing the request to a worker.
func (o *Orchestrator) Execute(ctx context.Context, job Job, check ScopeCheck) Result {
	if job.ID == "" {
		job.ID = fmt.Sprintf("exec-%06d", o.seq.Add(1))
	}
	job.CreatedAt = time.Now().UTC()
	if job.Worker == "" || job.Tool == "" {
		return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Failed, ExitCode: -1, Error: "execution: tool and worker are required"})
	}
	o.mu.RLock()
	worker := o.workers[job.Worker]
	o.mu.RUnlock()
	if worker == nil {
		return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Failed, ExitCode: -1, Error: "execution: worker is not registered"})
	}
	if err := o.transition(ctx, job, Created); err != nil {
		return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Failed, ExitCode: -1, Error: err.Error()})
	}
	if err := o.transition(ctx, job, Queued); err != nil {
		return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Failed, ExitCode: -1, Error: err.Error()})
	}
	if o.sem != nil {
		select {
		case o.sem <- struct{}{}:
			defer func() { <-o.sem }()
		case <-ctx.Done():
			return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Cancelled, ExitCode: -1, Error: ctx.Err().Error()})
		}
	}
	if job.Network && (o.policy == nil || o.policy.Scope().Empty()) {
		return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Blocked, ExitCode: 125, Blocked: "network job has no active scope"})
	}
	if job.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, job.Timeout)
		defer cancel()
	}
	if err := o.transition(ctx, job, Running); err != nil {
		return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Failed, ExitCode: -1, Error: err.Error()})
	}

	var out Result
	doneCh := make(chan struct{})
	run := func(runCtx context.Context) error {
		go func() {
			out = callWorker(worker, runCtx, job)
			close(doneCh)
		}()
		return nil
	}
	if o.policy != nil {
		done, err := o.policy.Start(ctx, check, func(runCtx context.Context) error {
			return run(runCtx)
		})
		if err != nil {
			return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Blocked, ExitCode: 125, Blocked: err.Error()})
		}
		select {
		case <-doneCh:
		case <-ctx.Done():
			<-doneCh
		}
		done()
	} else {
		if job.Network {
			return o.finish(job, Result{JobID: job.ID, Worker: job.Worker, State: Blocked, ExitCode: 125, Blocked: "network job has no scope policy"})
		}
		out = callWorker(worker, ctx, job)
	}
	if out.JobID == "" {
		out.JobID = job.ID
	}
	if out.Worker == "" {
		out.Worker = job.Worker
	}
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			out.TimedOut = true
			out.State = Failed
			if out.Error == "" {
				out.Error = "execution timed out"
			}
		} else if out.State != Completed {
			out.State = Cancelled
			if out.Error == "" {
				out.Error = ctx.Err().Error()
			}
		}
	}
	if out.State == "" {
		switch {
		case out.Blocked != "":
			out.State = Blocked
		case out.Error != "":
			out.State = Failed
		default:
			out.State = Completed
		}
	}
	return o.finish(job, out)
}

func callWorker(worker Worker, ctx context.Context, job Job) (result Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = Result{JobID: job.ID, Worker: job.Worker, State: Failed, ExitCode: -1,
				Error: fmt.Sprintf("execution worker panic: %v", recovered)}
		}
	}()
	return worker.Execute(ctx, job)
}

func (o *Orchestrator) transition(ctx context.Context, job Job, state State) error {
	if o.observer == nil {
		return nil
	}
	return o.observer.Transition(ctx, job, state, time.Now().UTC())
}

func (o *Orchestrator) finish(job Job, r Result) Result {
	if r.JobID == "" {
		r.JobID = job.ID
	}
	if r.Worker == "" {
		r.Worker = job.Worker
	}
	if r.FinishedAt.IsZero() {
		r.FinishedAt = time.Now().UTC()
	}
	if recorder, ok := o.observer.(ResultRecorder); ok {
		if err := recorder.RecordResult(context.Background(), job, r); err != nil && r.Error == "" {
			r.Error = "execution journal write failed: " + err.Error()
		}
	}
	_ = o.transition(context.Background(), job, r.State)
	return r
}
