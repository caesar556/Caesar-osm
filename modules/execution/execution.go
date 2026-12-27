// Package execution defines the job contract and lifecycle boundary between
// Agent/tool orchestration and isolated execution workers.
package execution

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"caesar-osm/modules/scope"
	"caesar-osm/modules/secrets"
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
	Event         string    `json:"event,omitempty"`
	Sequence      uint64    `json:"sequence,omitempty"`
	PrevHash      string    `json:"prev_hash,omitempty"`
	Hash          string    `json:"hash,omitempty"`
	JobID         string    `json:"job_id"`
	Investigation string    `json:"investigation_id,omitempty"`
	CorrelationID string    `json:"correlation_id,omitempty"`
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
	mu       sync.Mutex
	path     string
	sequence uint64
	prevHash string
}

func NewFileJournal(path string) (*FileJournal, error) {
	if path == "" {
		return nil, errors.New("execution: journal path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	j := &FileJournal{path: path}
	if err := j.loadHead(); err != nil {
		return nil, err
	}
	return j, nil
}

func (j *FileJournal) loadHead() error {
	data, err := os.ReadFile(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return verifyJournal(data, func(record JournalRecord, raw []byte, chained bool) {
		if chained {
			j.sequence = record.Sequence
			j.prevHash = record.Hash
		} else {
			j.prevHash = hashBytes(raw)
		}
	})
}

func (j *FileJournal) Transition(_ context.Context, job Job, state State, at time.Time) error {
	return j.append(JournalRecord{JobID: job.ID, Investigation: job.Investigation, Tool: job.Tool, Worker: job.Worker,
		Input: secrets.Text(job.Input), State: state, At: at})
}

func (j *FileJournal) RecordResult(_ context.Context, job Job, result Result) error {
	copy := result
	copy.Output = secrets.Text(copy.Output)
	copy.FullOutput = secrets.Text(copy.FullOutput)
	copy.Stderr = secrets.Text(copy.Stderr)
	copy.Error = secrets.Text(copy.Error)
	return j.append(JournalRecord{JobID: job.ID, Investigation: job.Investigation, Tool: job.Tool, Worker: job.Worker,
		Input: secrets.Text(job.Input), State: result.State, At: time.Now().UTC(), Result: &copy})
}

// Correlate appends a candidate-to-job link without rewriting the original
// execution records. It keeps the journal append-only and traceable by job ID.
func (j *FileJournal) Correlate(jobID, correlationID string) error {
	if strings.TrimSpace(jobID) == "" || strings.TrimSpace(correlationID) == "" {
		return errors.New("execution: job and correlation IDs are required")
	}
	return j.append(JournalRecord{Event: "candidate_link", JobID: jobID, CorrelationID: correlationID,
		At: time.Now().UTC()})
}

func (j *FileJournal) append(record JournalRecord) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.sequence++
	record.Sequence = j.sequence
	record.PrevHash = j.prevHash
	record.Hash = ""
	canonical, err := json.Marshal(record)
	if err != nil {
		j.sequence--
		return err
	}
	record.Hash = hashBytes(canonical)
	f, err := os.OpenFile(j.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		j.sequence--
		return err
	}
	line, encErr := json.Marshal(record)
	if encErr == nil {
		line = append(line, '\n')
		_, encErr = f.Write(line)
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(encErr, syncErr, closeErr); err != nil {
		j.sequence--
		return err
	}
	j.prevHash = record.Hash
	return nil
}

// VerifyJournal checks every hash-chained journal record and rejects malformed
// or truncated lines. Legacy unchained records are accepted only as a prefix so
// an older session can be resumed without rewriting its append-only history.
func VerifyJournal(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return verifyJournal(data, nil)
}

// UnfinishedJobs returns the latest lifecycle records for jobs that did not
// reach a terminal state. It verifies the journal before returning any record.
func UnfinishedJobs(path string) ([]JournalRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	latest := make(map[string]JournalRecord)
	if err := verifyJournal(data, func(record JournalRecord, _ []byte, _ bool) {
		if record.State != "" {
			latest[record.JobID] = record
		}
	}); err != nil {
		return nil, err
	}
	unfinished := make([]JournalRecord, 0)
	for _, record := range latest {
		switch record.State {
		case Created, Queued, Running:
			unfinished = append(unfinished, record)
		}
	}
	slices.SortFunc(unfinished, func(a, b JournalRecord) int {
		if a.At.Before(b.At) {
			return -1
		}
		if a.At.After(b.At) {
			return 1
		}
		return strings.Compare(a.JobID, b.JobID)
	})
	return unfinished, nil
}

func verifyJournal(data []byte, visit func(JournalRecord, []byte, bool)) error {
	if len(data) == 0 {
		return nil
	}
	if data[len(data)-1] != '\n' {
		return errors.New("execution: journal has a truncated final record")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 4096), 32<<20)
	var previous string
	var sequence uint64
	chained := false
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := bytes.Clone(scanner.Bytes())
		var record JournalRecord
		if err := json.Unmarshal(line, &record); err != nil {
			return fmt.Errorf("execution: journal record %d is malformed: %w", lineNo, err)
		}
		if record.Hash == "" {
			if chained {
				return fmt.Errorf("execution: unchained journal record %d follows chained record", lineNo)
			}
			previous = hashBytes(line)
			if visit != nil {
				visit(record, line, false)
			}
			continue
		}
		if record.Sequence != sequence+1 || record.PrevHash != previous {
			return fmt.Errorf("execution: journal chain mismatch at record %d", lineNo)
		}
		want := record.Hash
		record.Hash = ""
		canonical, err := json.Marshal(record)
		if err != nil {
			return err
		}
		if !bytes.Equal([]byte(want), []byte(hashBytes(canonical))) {
			return fmt.Errorf("execution: journal hash mismatch at record %d", lineNo)
		}
		record.Hash = want
		previous = want
		sequence = record.Sequence
		chained = true
		if visit != nil {
			visit(record, line, true)
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return nil
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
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
