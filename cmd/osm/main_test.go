package main

import (
	"bytes"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/config"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/execution"
	"caesar-osm/modules/tools"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExtractTargetsFromPrompt(t *testing.T) {
	scopeStr, assets := ExtractTargetsFromPrompt("Investigate https://app.example.com:8443/api and 10.10.0.0/24, also check notes.md")
	if !strings.Contains(scopeStr, "app.example.com") {
		t.Fatalf("expected app.example.com in scope, got %q", scopeStr)
	}
	if !strings.Contains(scopeStr, "10.10.0.0/24") {
		t.Fatalf("expected CIDR in scope, got %q", scopeStr)
	}
	if strings.Contains(scopeStr, "notes.md") {
		t.Fatalf("did not expect notes.md in scope, got %q", scopeStr)
	}
	if len(assets) < 2 {
		t.Fatalf("expected at least 2 assets, got %v", assets)
	}
}

func TestEffectiveTargetRequestRateIsBoundedByDefault(t *testing.T) {
	if got := effectiveTargetRequestRate(0); got != defaultTargetRequestRate || got <= 0 {
		t.Fatalf("unset target request rate = %d, want positive default %d", got, defaultTargetRequestRate)
	}
	if got := effectiveTargetRequestRate(3); got != 3 {
		t.Fatalf("explicit target request rate = %d, want configured rate 3", got)
	}
}

func TestSessionLifecycleAndCrashRecovery(t *testing.T) {
	runsDir := t.TempDir()
	id, _, st, al, pol, err := CreateSession(runsDir, "Investigate example.com", "example.com", []string{"example.com"})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	defer al.Close()

	if pol.Scope().String() != "example.com" {
		t.Fatalf("unexpected scope: %q", pol.Scope().String())
	}

	st.SetPendingDestructive("http_request", "POST https://example.com/delete", "example.com")
	if err := st.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	sessions, err := ListSessions(runsDir)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != id {
		t.Fatalf("expected 1 session %s, got %+v", id, sessions)
	}
	if sessions[0].PendingDestructive == nil || sessions[0].PendingDestructive.Tool != "http_request" {
		t.Fatalf("expected PendingDestructive to be persisted, got %+v", sessions[0].PendingDestructive)
	}

	_, _, loaded, al2, _, err := OpenSession(runsDir, id)
	if err != nil {
		t.Fatalf("OpenSession failed: %v", err)
	}
	defer al2.Close()
	if loaded.PendingDestructive() == nil {
		t.Fatal("expected PendingDestructive on reopened session")
	}
}

func TestOpenSessionRejectsTamperedExecutionJournal(t *testing.T) {
	runsDir := t.TempDir()
	id, dir, _, al, _, err := CreateSession(runsDir, "local fixture", "127.0.0.1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := execution.NewFileJournal(filepath.Join(dir, "execution-journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(
		context.Background(),
		execution.Job{ID: "job-1", Tool: "fixture", Worker: "fixture"},
		execution.Created, time.Now(),
	); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "execution-journal.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"tool":"fixture"`), []byte(`"tool":"tampered"`), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := OpenSession(runsDir, id); err == nil || !strings.Contains(err.Error(), "invalid execution journal") {
		t.Fatalf("OpenSession error = %v, want journal integrity failure", err)
	}
}

func TestOpenSessionReconcilesInterruptedExecution(t *testing.T) {
	runsDir := t.TempDir()
	id, dir, _, al, _, err := CreateSession(runsDir, "local fixture", "127.0.0.1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := execution.NewFileJournal(filepath.Join(dir, "execution-journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	job := execution.Job{ID: "fixture-job", Tool: "http_request", Worker: "bwrap", Input: "GET http://127.0.0.1/"}
	if err := journal.Transition(context.Background(), job, execution.Created, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(context.Background(), job, execution.Running, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, _, state, resumedAudit, _, err := OpenSession(runsDir, id)
	if err != nil {
		t.Fatal(err)
	}
	defer resumedAudit.Close()
	if state.Status() != "incomplete" {
		t.Fatalf("resume status = %q, want incomplete", state.Status())
	}
	failed := state.Failed()
	if len(failed) != 1 || failed[0].Reason != "interrupted_execution: result unknown; inspect process state before retry" {
		t.Fatalf("interrupted action not recorded: %+v", failed)
	}
	loaded, err := blackboard.Load(filepath.Join(dir, "state.json"))
	if err != nil || loaded.Status() != "incomplete" {
		t.Fatalf("reconciled state was not persisted: status=%v err=%v", loaded, err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil ||
		!strings.Contains(string(auditBytes), `"kind":"resume_reconciliation"`) ||
		!strings.Contains(string(auditBytes), `"decision":"interrupted_result_unknown"`) {
		t.Fatalf("resume reconciliation was not audited: err=%v log=%s", err, auditBytes)
	}
	_, _, stateAgain, auditAgain, _, err := OpenSession(runsDir, id)
	if err != nil {
		t.Fatal(err)
	}
	defer auditAgain.Close()
	if got := len(stateAgain.Failed()); got != 1 {
		t.Fatalf("reopening duplicated interrupted-job record: %d failures", got)
	}
}

func TestEventBusStreamingConcurrencyAndNeverDropsCritical(t *testing.T) {
	bus := NewEventBus()
	var buf bytes.Buffer
	ui := NewUI(&buf)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bus.StartDispatcher(ctx, ui.HandleEvent)

	// Simulate concurrent live tool writers + high-volume output.
	live := bus.LiveToolFactory()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w := live(tools.Call{Name: "run_shell", Args: fmt.Sprintf(`{"command":"echo worker-%d"}`, idx)})
			for j := 0; j < 200; j++ {
				_, _ = fmt.Fprintf(w, "line %d from worker %d\n", j, idx)
			}
			_ = w.Close()
		}(i)
	}
	wg.Wait()

	// Emit critical verdict event and ensure it is never dropped.
	bus.EmitCritical(UIEvent{
		Kind: EvVerdict,
		Verdict: evidence.Verdict{
			Claim:  "XSS in /search",
			OK:     true,
			ExecID: "exec-0001",
		},
	})

	// Test LLM streamer never leaks private chain-of-thought.
	streamer := bus.ModelStreamer()
	streamer(true, "SECRET_CHAIN_OF_THOUGHT_DO_NOT_PRINT")
	streamer(false, "Public streamed answer.")
	bus.EmitCritical(UIEvent{Kind: EvAnswer, Text: "Public streamed answer."})

	bus.Close()
	out := buf.String()
	if !strings.Contains(out, "EVIDENCE ACCEPTED") {
		t.Fatalf("expected critical verdict in output, got:\n%s", out)
	}
	if strings.Contains(out, "SECRET_CHAIN_OF_THOUGHT_DO_NOT_PRINT") {
		t.Fatalf("private chain-of-thought leaked into terminal output!")
	}
	if !strings.Contains(out, "Public streamed answer.") {
		t.Fatalf("expected streamed LLM answer in output, got:\n%s", out)
	}
}

func TestUIProviderMasking(t *testing.T) {
	t.Setenv("OSM_TEST_MASK_KEY", "sk-supersecretkey-999999999")
	cfg := config.DefaultConfig()
	p := cfg.Providers["openai"]
	p.APIKeyEnv = "OSM_TEST_MASK_KEY"
	cfg.Providers["openai"] = p

	var buf bytes.Buffer
	ui := NewUI(&buf)
	ui.PrintProviders(cfg)
	if strings.Contains(buf.String(), "999999999") {
		t.Fatalf("PrintProviders exposed API key in output!")
	}
}
