package osexec

import (
	"context"
	"strings"
	"testing"
	"time"
)

// A background process must not be tied to the agent iteration that started
// it: cancelling that turn's context leaves the process running, partial
// stdout/stderr survive on disk, and os_proc retrieves them without restart.
func TestBackgroundSurvivesCallerContextCancel(t *testing.T) {
	eng := newTestEngine(t, nil)

	turnCtx, cancelTurn := context.WithCancel(context.Background())
	res := eng.Exec(turnCtx, ExecRequest{
		Command:        "echo started; for i in 1 2 3 4 5 6; do echo tick_$i; sleep 0.3; done; echo finished",
		Background:     true,
		TimeoutSeconds: 30,
	})
	if res.ProcID == "" || res.Error != "" {
		t.Fatalf("background start failed: %+v", res)
	}
	procID := res.ProcID

	// The step that launched the process ends (its context is cancelled).
	cancelTurn()

	// The process must still be running, not killed with the turn.
	st := eng.ManageProc(context.Background(), ProcRequest{Action: "status", ProcID: procID})
	if st.Error != "" || st.Process == nil {
		t.Fatalf("status after turn cancel: %+v", st)
	}
	if st.Process.Status != "running" {
		t.Fatalf("background process died with the caller context: status=%s", st.Process.Status)
	}

	// Partial output written before/after cancel is retrievable without restart.
	time.Sleep(700 * time.Millisecond)
	out := eng.ManageProc(context.Background(), ProcRequest{Action: "output", ProcID: procID, TailLines: 20})
	if out.Error != "" {
		t.Fatalf("output read: %+v", out)
	}
	if !strings.Contains(out.Stdout, "started") || !strings.Contains(out.Stdout, "tick_") {
		t.Fatalf("partial background output missing:\n%s", out.Stdout)
	}

	// wait sees completion and the final marker, proving lifecycle continuity.
	done := eng.ManageProc(context.Background(), ProcRequest{Action: "wait", ProcID: procID, WaitSeconds: 10, TailLines: 20})
	if done.Error != "" || done.Process == nil {
		t.Fatalf("wait: %+v", done)
	}
	if done.Process.Status != "exited" || done.Process.ExitCode != 0 {
		t.Fatalf("unexpected completion: %+v", done.Process)
	}
	if !strings.Contains(done.Stdout, "finished") {
		t.Fatalf("final marker missing from retrieved stdout:\n%s", done.Stdout)
	}
}

// Cancelling the caller context of a FOREGROUND exec must still bound that
// command (agent kill switch semantics are unchanged).
func TestForegroundHonorsCallerContextCancel(t *testing.T) {
	eng := newTestEngine(t, nil)
	turnCtx, cancelTurn := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancelTurn()
	}()
	start := time.Now()
	res := eng.Exec(turnCtx, ExecRequest{Command: "sleep 5"})
	if time.Since(start) > 3*time.Second {
		t.Fatalf("foreground exec outlived its context: %s", time.Since(start))
	}
	if res.TimedOut {
		t.Fatalf("expected context cancellation, not a timeout classification: %+v", res)
	}
}

// Duplicate background launches of the same command are separate tracked
// processes; each gets its own proc_id and logs (no shared/ambiguous state),
// and both are cleaned up by Close.
func TestBackgroundTrackingDistinctProcIDs(t *testing.T) {
	eng := newTestEngine(t, nil)
	a := eng.Exec(context.Background(), ExecRequest{Command: "sleep 2", Background: true, TimeoutSeconds: 10})
	b := eng.Exec(context.Background(), ExecRequest{Command: "sleep 2", Background: true, TimeoutSeconds: 10})
	if a.ProcID == "" || b.ProcID == "" || a.ProcID == b.ProcID {
		t.Fatalf("expected distinct proc ids: %q vs %q", a.ProcID, b.ProcID)
	}
	list := eng.ManageProc(context.Background(), ProcRequest{Action: "list"})
	if len(list.Processes) < 2 {
		t.Fatalf("expected both background processes tracked, got %+v", list.Processes)
	}
	kill := eng.ManageProc(context.Background(), ProcRequest{Action: "kill", ProcID: b.ProcID})
	if kill.Error != "" || kill.Process == nil || kill.Process.Status != "killed" {
		t.Fatalf("graceful cancellation failed: %+v", kill)
	}
	// The other process is untouched by the sibling's kill.
	st := eng.ManageProc(context.Background(), ProcRequest{Action: "status", ProcID: a.ProcID})
	if st.Process == nil || st.Process.Status != "running" {
		t.Fatalf("sibling process affected by kill: %+v", st.Process)
	}
}
