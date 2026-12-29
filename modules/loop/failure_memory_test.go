package loop

import (
	"strings"
	"testing"
	"time"
)

func TestFailureMemory_ClassifyAndRecord(t *testing.T) {
	m := NewFailureMemory()

	// Timeout
	m.Record("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true,"error":"command timed out after 300s"}`)
	r := m.Lookup("os_exec", `{"command":"nmap -p- 10.0.0.1"}`)
	if r == nil {
		t.Fatal("expected failure record")
	}
	if r.Category != FailureTimeout {
		t.Errorf("expected TIMEOUT, got %s", r.Category)
	}
	if r.Count != 1 {
		t.Errorf("expected count 1, got %d", r.Count)
	}

	// Second occurrence
	m.Record("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true,"error":"command timed out after 300s"}`)
	r = m.Lookup("os_exec", `{"command":"nmap -p- 10.0.0.1"}`)
	if r.Count != 2 {
		t.Errorf("expected count 2, got %d", r.Count)
	}
}

func TestFailureMemory_ShouldRetry(t *testing.T) {
	m := NewFailureMemory()

	// Fresh tool — should retry
	ok, reason := m.ShouldRetry("os_exec", `{"command":"nmap -p- 10.0.0.1"}`)
	if !ok || reason != "" {
		t.Fatalf("expected ShouldRetry=true for unseen call, got ok=%v reason=%q", ok, reason)
	}

	// Two timeouts → block
	for i := 0; i < 2; i++ {
		m.Record("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true}`)
	}
	ok, reason = m.ShouldRetry("os_exec", `{"command":"nmap -p- 10.0.0.1"}`)
	if ok {
		t.Fatal("expected ShouldRetry=false after 2 timeouts")
	}
	if !strings.Contains(reason, "timed out 2 times") {
		t.Errorf("expected timeout reason, got %q", reason)
	}

	// Permission denied — block immediately
	m2 := NewFailureMemory()
	m2.Record("os_exec", `{"command":"nmap -O 10.0.0.1"}`, "Operation not permitted")
	ok2, reason2 := m2.ShouldRetry("os_exec", `{"command":"nmap -O 10.0.0.1"}`)
	if ok2 {
		t.Fatal("expected ShouldRetry=false after permission denied")
	}
	if !strings.Contains(reason2, "permission") {
		t.Errorf("expected permission reason, got %q", reason2)
	}
}

func TestFailureMemory_NormalizesArgs(t *testing.T) {
	m := NewFailureMemory()
	// Minor variations that normalize to the same signature should map to same record
	m.Record("os_exec", `{"command":"nmap -sV 10.0.0.1 2>/dev/null | head -n 20"}`, `{"timed_out":true}`)
	// Without the pipeline — same normalised form
	r := m.Lookup("os_exec", `{"command":"nmap -sV 10.0.0.1"}`)
	if r == nil {
		t.Fatal("normalized args should match the recorded failure")
	}
}

func TestFailureMemory_CompactSummary(t *testing.T) {
	m := NewFailureMemory()
	m.Record("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true}`)
	m.Record("msf_exec", `{"module":"exploit/unix/ftp/vsftpd_234_backdoor"}`, "0 sessions created")
	summary := m.CompactSummary(1200)
	if summary == "" {
		t.Fatal("expected non-empty compact summary")
	}
	if !strings.Contains(summary, "TIMEOUT") && !strings.Contains(summary, "os_exec") {
		t.Errorf("expected TIMEOUT entry in summary, got:\n%s", summary)
	}
	if !strings.Contains(summary, "EXPLOIT_FAILED") && !strings.Contains(summary, "msf_exec") {
		t.Errorf("expected EXPLOIT_FAILED entry in summary, got:\n%s", summary)
	}
}

func TestFailureMemory_PersistsAcrossNewAttempt(t *testing.T) {
	sup := &DefaultSupervisor{Dir: t.TempDir(), BlockRepeats: true, Failures: NewFailureMemory()}
	sup.NewJob()

	// Record two timeouts
	sup.After("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true,"error":"command timed out after 300s"}`)
	sup.After("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true,"error":"command timed out after 300s"}`)

	// NewAttempt resets per-attempt guards but NOT failure memory
	sup.NewAttempt()

	// The call should still be blocked by failure memory
	why := sup.Before("os_exec", `{"command":"nmap -p- 10.0.0.1"}`)
	if !strings.Contains(why, "not run") {
		t.Fatalf("expected failure memory block to persist across NewAttempt, got %q", why)
	}
}

func TestFailureMemory_ClassifyCategories(t *testing.T) {
	cases := []struct {
		output   string
		expected FailureCategory
	}{
		{`{"timed_out":true}`, FailureTimeout},
		{"command timed out after 300s and process group was killed", FailureTimeout},
		{"HTTP 429: Too Many Requests", FailureRateLimit},
		{"permission denied", FailurePermission},
		{"Operation not permitted", FailurePermission},
		{"[BLOCKED] target out of scope", FailureScopeBlocked},
		{"Connection refused", FailureNetworkError},
		{"No route to host", FailureNetworkError},
		{"unknown flag: --invalid-flag", FailureInvalidArg},
		{"Usage: nmap [Scan Type(s)] [Options]", FailureInvalidArg},
		{"0 sessions created", FailureExploitFailed},
		{"exploit failed with status: not-vulnerable", FailureExploitFailed},
		{"command not found: nmap", FailureToolError},
	}
	for _, c := range cases {
		got := classifyFailure(c.output)
		if got != c.expected {
			t.Errorf("classifyFailure(%q) = %s, want %s", c.output[:min(50, len(c.output))], got, c.expected)
		}
	}
}

func TestSupervisor_FailureMemoryWiredByDefault(t *testing.T) {
	// A DefaultSupervisor with no explicit Failures gets one wired via sup() on the Engine.
	// Test the supervisor standalone path: Before() references Failures only when non-nil.
	sup := &DefaultSupervisor{Dir: t.TempDir(), BlockRepeats: true}
	sup.NewJob()
	// First call — no failure memory, should not block
	if why := sup.Before("os_exec", `{"command":"nmap 10.0.0.1"}`); why != "" {
		t.Fatalf("unexpected block: %q", why)
	}
}

func TestFailureMemory_ExploitBlockAfterTwoFails(t *testing.T) {
	m := NewFailureMemory()
	for i := 0; i < 2; i++ {
		m.Record("msf_exec", `{"module":"exploit/unix/ftp/vsftpd_234_backdoor","options":{"RHOSTS":"10.0.0.1"}}`,
			"[-] Exploit completed, but no session was created.\n0 sessions created")
	}
	ok, reason := m.ShouldRetry("msf_exec", `{"module":"exploit/unix/ftp/vsftpd_234_backdoor","options":{"RHOSTS":"10.0.0.1"}}`)
	if ok {
		t.Fatal("expected ShouldRetry=false after 2 exploit failures")
	}
	if !strings.Contains(reason, "exploit failed") {
		t.Errorf("expected exploit-failed reason, got %q", reason)
	}
}

func TestFailureMemory_LearningContent(t *testing.T) {
	for _, cat := range []FailureCategory{
		FailureTimeout, FailureRateLimit, FailurePermission, FailureScopeBlocked,
		FailureNetworkError, FailureInvalidArg, FailureExploitFailed, FailureNoResult,
		FailureToolError, FailureUnknown,
	} {
		lesson := failureLearning("test_tool", cat, "some error output")
		if strings.TrimSpace(lesson) == "" {
			t.Errorf("empty learning for category %s", cat)
		}
	}
}

func TestFailureMemory_SummaryRespectsBudget(t *testing.T) {
	m := NewFailureMemory()
	for i := 0; i < 20; i++ {
		m.Record("os_exec", `{"command":"nmap -p`+string(rune('0'+i%10))+` 10.0.0.1"}`,
			`{"timed_out":true,"error":"timed out"}`)
	}
	summary := m.CompactSummary(300)
	if len(summary) > 400 { // small buffer over budget for the header
		t.Errorf("summary exceeded budget: len=%d", len(summary))
	}
}

func TestFailureMemory_OccurredAtUpdated(t *testing.T) {
	m := NewFailureMemory()
	m.Record("os_exec", `{"command":"echo hi"}`, "permission denied")
	r1 := m.Lookup("os_exec", `{"command":"echo hi"}`)
	t1 := r1.OccurredAt

	time.Sleep(2 * time.Millisecond)
	m.Record("os_exec", `{"command":"echo hi"}`, "permission denied")
	r2 := m.Lookup("os_exec", `{"command":"echo hi"}`)
	if !r2.OccurredAt.After(t1) {
		t.Error("OccurredAt should advance on second record")
	}
}
