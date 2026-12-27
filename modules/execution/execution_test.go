package execution

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"caesar-osm/modules/scope"
)

type fakeWorker struct {
	fn func(context.Context, Job) Result
}

func (w fakeWorker) Execute(ctx context.Context, j Job) Result { return w.fn(ctx, j) }

type transitions struct {
	mu     sync.Mutex
	states []State
}

func (t *transitions) Transition(_ context.Context, _ Job, s State, _ time.Time) error {
	t.mu.Lock()
	t.states = append(t.states, s)
	t.mu.Unlock()
	return nil
}

func TestExecuteLifecycleAndWorkerResult(t *testing.T) {
	journal := &transitions{}
	o := New(scope.NewPolicy(mustScope(t, "127.0.0.1"), scope.SourceUser), 2, journal)
	if err := o.Register("test", fakeWorker{fn: func(_ context.Context, j Job) Result {
		if j.Tool != "http_request" || string(j.Payload) != "request" {
			t.Fatalf("worker received wrong structured job: %#v", j)
		}
		return Result{Output: "HTTP/1.1 200 OK", ExitCode: 0, State: Completed}
	}}); err != nil {
		t.Fatal(err)
	}
	r := o.Execute(context.Background(), Job{Tool: "http_request", Worker: "test", Input: "GET loopback", Target: "http://127.0.0.1/", Network: true, Payload: []byte("request")}, func(s scope.Scope) error {
		return s.CheckURL("http://127.0.0.1/")
	})
	if r.State != Completed || r.Output != "HTTP/1.1 200 OK" || r.JobID == "" {
		t.Fatalf("unexpected result: %#v", r)
	}
	want := []State{Created, Queued, Running, Completed}
	if len(journal.states) != len(want) {
		t.Fatalf("transitions = %v", journal.states)
	}
	for i := range want {
		if journal.states[i] != want[i] {
			t.Fatalf("transitions = %v, want %v", journal.states, want)
		}
	}
}

func TestExecuteScopeDenialNeverStartsWorker(t *testing.T) {
	o := New(scope.NewPolicy(mustScope(t, "127.0.0.1"), scope.SourceUser), 1, nil)
	started := false
	_ = o.Register("test", fakeWorker{fn: func(context.Context, Job) Result {
		started = true
		return Result{State: Completed}
	}})
	r := o.Execute(context.Background(), Job{Tool: "http_request", Worker: "test", Network: true}, func(s scope.Scope) error {
		return s.CheckURL("http://127.0.0.2/")
	})
	if r.State != Blocked || started {
		t.Fatalf("scope denial = %#v, worker started=%v", r, started)
	}
}

func TestExecuteTimeoutWaitsForWorkerCleanup(t *testing.T) {
	o := New(scope.NewPolicy(mustScope(t, "127.0.0.1"), scope.SourceUser), 1, nil)
	cleaned := make(chan struct{})
	_ = o.Register("test", fakeWorker{fn: func(ctx context.Context, _ Job) Result {
		<-ctx.Done()
		close(cleaned)
		return Result{ExitCode: -1, Error: ctx.Err().Error()}
	}})
	r := o.Execute(context.Background(), Job{Tool: "run_shell", Worker: "test", Timeout: 10 * time.Millisecond}, nil)
	if r.State != Failed || !r.TimedOut {
		t.Fatalf("timeout result = %#v", r)
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("orchestrator returned before worker cleanup")
	}
}

func TestExecuteCancellationWaitsForWorkerCleanup(t *testing.T) {
	o := New(nil, 1, nil)
	started := make(chan struct{})
	cleaned := make(chan struct{})
	_ = o.Register("test", fakeWorker{fn: func(ctx context.Context, _ Job) Result {
		close(started)
		<-ctx.Done()
		close(cleaned)
		return Result{ExitCode: -1, Error: ctx.Err().Error()}
	}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Result, 1)
	go func() { done <- o.Execute(ctx, Job{Tool: "run_shell", Worker: "test"}, nil) }()
	<-started
	cancel()
	select {
	case r := <-done:
		if r.State != Cancelled {
			t.Fatalf("cancel result = %#v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("running job did not cancel")
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("orchestrator returned before worker cleanup")
	}
}

func TestExecuteQueueCancellation(t *testing.T) {
	o := New(nil, 1, nil)
	start := make(chan struct{})
	release := make(chan struct{})
	_ = o.Register("test", fakeWorker{fn: func(ctx context.Context, _ Job) Result {
		select {
		case start <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return Result{State: Completed, ExitCode: 0}
	}})
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		o.Execute(context.Background(), Job{Tool: "run_shell", Worker: "test"}, nil)
	}()
	<-start
	ctx, cancel := context.WithCancel(context.Background())
	secondDone := make(chan Result, 1)
	go func() { secondDone <- o.Execute(ctx, Job{Tool: "run_shell", Worker: "test"}, nil) }()
	cancel()
	select {
	case r := <-secondDone:
		if r.State != Cancelled {
			t.Fatalf("queued cancellation = %#v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("queued job did not cancel")
	}
	close(release)
	<-firstDone
}

func TestExecuteRejectsNetworkWithoutPolicy(t *testing.T) {
	o := New(nil, 1, nil)
	started := false
	_ = o.Register("test", fakeWorker{fn: func(context.Context, Job) Result { started = true; return Result{State: Completed} }})
	r := o.Execute(context.Background(), Job{Tool: "http_request", Worker: "test", Network: true}, nil)
	if r.State != Blocked || started {
		t.Fatalf("network without policy = %#v, worker started=%v", r, started)
	}
}

func TestExecuteContainsWorkerPanic(t *testing.T) {
	o := New(nil, 1, nil)
	_ = o.Register("test", fakeWorker{fn: func(context.Context, Job) Result { panic("worker failed") }})
	r := o.Execute(context.Background(), Job{Tool: "run_shell", Worker: "test"}, nil)
	if r.State != Failed || r.ExitCode != -1 || !strings.Contains(r.Error, "execution worker panic: worker failed") {
		t.Fatalf("worker panic result = %#v", r)
	}
}

func TestFileJournalPersistsLifecycleAndFinalResult(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session", "execution-journal.jsonl")
	j, err := NewFileJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	o := New(nil, 1, j)
	_ = o.Register("test", fakeWorker{fn: func(context.Context, Job) Result {
		return Result{Output: "captured", ExitCode: 4, State: Completed}
	}})
	r := o.Execute(context.Background(), Job{Investigation: "session-1", Tool: "run_shell", Worker: "test", Input: "printf captured"}, nil)
	if r.State != Completed {
		t.Fatalf("result = %#v", r)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 5 {
		t.Fatalf("journal entries = %d, want 5: %s", len(lines), b)
	}
	var resultRecord JournalRecord
	for _, line := range lines {
		var record JournalRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		if record.Result != nil {
			resultRecord = record
		}
	}
	if resultRecord.Result == nil || resultRecord.Result.Output != "captured" || resultRecord.Result.ExitCode != 4 || resultRecord.Investigation != "session-1" {
		t.Fatalf("final result record = %#v", resultRecord)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode = %v, err %v", st.Mode().Perm(), err)
	}
	if err := VerifyJournal(path); err != nil {
		t.Fatalf("fresh journal did not verify: %v", err)
	}
	if _, err := NewFileJournal(path); err != nil {
		t.Fatalf("reopening valid journal failed: %v", err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), "captured", "tampered", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyJournal(path); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("tampered journal VerifyJournal error = %v", err)
	}
	if _, err := NewFileJournal(path); err == nil {
		t.Fatal("reopening tampered journal succeeded")
	}
}

func TestVerifyJournalRejectsTruncatedTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "execution-journal.jsonl")
	if err := os.WriteFile(path, []byte(`{"job_id":"unfinished"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyJournal(path); err == nil || !strings.Contains(err.Error(), "truncated") {
		t.Fatalf("VerifyJournal error = %v, want truncated record", err)
	}
}

func TestFileJournalRedactsCredentialTextBeforePersisting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "execution-journal.jsonl")
	j, err := NewFileJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.RecordResult(context.Background(), Job{ID: "job-secret", Tool: "fixture", Worker: "fixture", Input: "password=input-secret"}, Result{
		State: Completed, Output: "Authorization: Bearer output-secret", Error: `{"token":"error-secret"}`,
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, exposed := range []string{"input-secret", "output-secret", "error-secret"} {
		if strings.Contains(string(data), exposed) {
			t.Errorf("journal contains %q", exposed)
		}
	}
}

func TestFileJournalContinuesLegacyAppendOnlyHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "execution-journal.jsonl")
	legacy := []byte("{\"job_id\":\"old\",\"state\":\"completed\"}\n")
	if err := os.WriteFile(path, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	j, err := NewFileJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Transition(context.Background(), Job{ID: "new", Tool: "test", Worker: "test"}, Created, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := VerifyJournal(path); err != nil {
		t.Fatalf("legacy-prefix journal did not verify: %v", err)
	}
}

func TestUnfinishedJobsUsesLatestJournalState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "execution-journal.jsonl")
	j, err := NewFileJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	job := Job{ID: "unfinished", Tool: "fixture", Worker: "fixture"}
	if err := j.Transition(context.Background(), job, Created, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := j.Transition(context.Background(), job, Running, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := j.Correlate(job.ID, "candidate-fixture"); err != nil {
		t.Fatal(err)
	}
	if err := j.Transition(context.Background(), Job{ID: "finished", Tool: "fixture", Worker: "fixture"}, Completed, time.Now()); err != nil {
		t.Fatal(err)
	}
	unfinished, err := UnfinishedJobs(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(unfinished) != 1 || unfinished[0].JobID != "unfinished" || unfinished[0].State != Running {
		t.Fatalf("unfinished jobs = %+v", unfinished)
	}
	b, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(b), `"event":"candidate_link"`) || !strings.Contains(string(b), `"correlation_id":"candidate-fixture"`) {
		t.Fatalf("candidate-to-execution correlation was not appended: err=%v journal=%s", err, b)
	}
}

func mustScope(t *testing.T, raw string) scope.Scope {
	t.Helper()
	s, err := scope.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
