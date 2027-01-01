package loop

import (
	"strings"
	"testing"
)

func TestSupervisorInstallLoopAndGoalSignal(t *testing.T) {
	s := &DefaultSupervisor{MaxCalls: 100}
	args := `{"action":"ensure","name":"ilspycmd"}`
	var out string
	for i := 0; i < 4; i++ {
		out, _ = s.After("tool_ensure", args, "installer unavailable")
	}
	if !strings.Contains(out, "install loop detected") {
		t.Fatalf("expected install loop stop, got %q", out)
	}
	s2 := &DefaultSupervisor{MaxCalls: 100}
	out, _ = s2.After("run_shell", "strings challenge.bin", "flag{verified_local_1234}")
	if !strings.Contains(out, "flag candidate observed") {
		t.Fatalf("expected goal signal, got %q", out)
	}
}

func TestSupervisorSelfAuthoredFlagDoesNotStopExploring(t *testing.T) {
	s := &DefaultSupervisor{MaxCalls: 100}
	args := `{"name":"check_hash.py","language":"python","content":"hash_str = \"6879017f0bdf33b5d1aeeb2708d7783f\""}`
	out := "Flag format guess: flag{6879017f0bdf33b5d1aeeb2708d7783f}\n"
	got, _ := s.After("os_script", args, out)
	if strings.Contains(got, "stop exploring") {
		t.Fatalf("self-authored flag must not trigger stop-exploring nudge, got %q", got)
	}
	if !strings.Contains(got, "self-authored") {
		t.Fatalf("expected self-authored warning, got %q", got)
	}
}

func TestSupervisorFailureRecoveryNudge(t *testing.T) {
	s := &DefaultSupervisor{MaxCalls: 100}
	var out string
	for i := 0; i < 3; i++ {
		out, _ = s.After("os_exec", `{"command":"r2 -A ./challenge"}`, "(not run: command not found)")
	}
	if !strings.Contains(out, "failure_recover") {
		t.Fatalf("expected recovery nudge after 3 failures, got %q", out)
	}
}
