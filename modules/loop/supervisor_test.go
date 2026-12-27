package loop

import (
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/intel"
)

func TestSupervisor_DurationBudget(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sup := &DefaultSupervisor{
		Dir:         t.TempDir(),
		MaxDuration: 10 * time.Second,
		now:         func() time.Time { return now },
	}
	sup.NewJob()
	if r := sup.Stop(); r != "" {
		t.Fatalf("unexpected stop before duration: %q", r)
	}
	if why := sup.Before("os_exec", `{"command":"echo hi"}`); why != "" {
		t.Fatalf("unexpected refusal before duration: %q", why)
	}
	now = now.Add(11 * time.Second)
	if r := sup.Stop(); !strings.Contains(r, "execution duration cap") {
		t.Fatalf("expected duration cap stop, got %q", r)
	}
	if why := sup.Before("os_exec", `{"command":"echo hi2"}`); !strings.Contains(why, "execution duration cap") {
		t.Fatalf("expected duration cap refusal, got %q", why)
	}
}

func TestSupervisor_NearDuplicateAndLegitimateVariations(t *testing.T) {
	sup := &DefaultSupervisor{Dir: t.TempDir(), BlockRepeats: true}
	sup.NewJob()

	// First os_exec call succeeds
	if why := sup.Before("os_exec", `{"command":"curl -s http://127.0.0.1/api?id=1 2>/dev/null | head -n 5"}`); why != "" {
		t.Fatalf("unexpected refusal: %q", why)
	}
	// Near-duplicate (only formatting/devnull/head difference) is blocked
	if why := sup.Before("os_exec", `{"command":"curl -s http://127.0.0.1/api?id=1"}`); !strings.Contains(why, "nearly the same") {
		t.Fatalf("expected near-duplicate refusal, got %q", why)
	}
	// Legitimate variation (different HTTP param) is NOT blocked
	if why := sup.Before("os_exec", `{"command":"curl -s http://127.0.0.1/api?id=2"}`); why != "" {
		t.Fatalf("legitimate parameter variation was wrongly blocked: %q", why)
	}
	// Legitimate variation (different header/payload) is NOT blocked
	if why := sup.Before("http_request", `{"method":"POST","url":"http://127.0.0.1/login","body":"user=alice"}`); why != "" {
		t.Fatalf("unexpected refusal: %q", why)
	}
	if why := sup.Before("http_request", `{"method":"POST","url":"http://127.0.0.1/login","body":"user=bob"}`); why != "" {
		t.Fatalf("legitimate body variation was wrongly blocked: %q", why)
	}
	// Polling os_proc is never blocked as duplicate
	for i := 0; i < 4; i++ {
		if why := sup.Before("os_proc", `{"action":"status","proc_id":"proc-1"}`); why != "" {
			t.Fatalf("polling os_proc should not be blocked: %q", why)
		}
		_, stuck := sup.After("os_proc", `{"action":"status","proc_id":"proc-1"}`, `{"status":"running"}`)
		if stuck {
			t.Fatal("polling os_proc should not be flagged as stuck")
		}
	}
}

func TestSupervisor_CycleAndHangDetection(t *testing.T) {
	sup := &DefaultSupervisor{Dir: t.TempDir(), BlockRepeats: false}
	sup.NewJob()

	// Oscillating A -> B -> A -> B
	calls := [][2]string{
		{"os_exec", `{"command":"ls -la"}`},
		{"os_env", `{}`},
		{"os_exec", `{"command":"ls -la"}`},
		{"os_env", `{}`},
	}
	var stuck bool
	var out string
	for _, c := range calls {
		out, stuck = sup.After(c[0], c[1], "some output")
	}
	if !stuck || !sup.Repeating() || !strings.Contains(out, "infinite loop detected") {
		t.Fatalf("expected cycle detection, stuck=%v repeating=%v out=%q", stuck, sup.Repeating(), out)
	}

	// Hang detection: 2 timeouts -> 3rd synchronous retry blocked
	sup.NewAttempt()
	hangArgs := `{"command":"nmap -p- 127.0.0.1"}`
	for i := 0; i < 2; i++ {
		if why := sup.Before("os_exec", hangArgs); why != "" {
			t.Fatalf("unexpected block on hang #%d: %q", i+1, why)
		}
		hout, _ := sup.After("os_exec", hangArgs, `{"timed_out":true,"error":"command timed out after 30s"}`)
		if !strings.Contains(hout, "hang detected") {
			t.Fatalf("expected hang detected hint, got %q", hout)
		}
	}
	if why := sup.Before("os_exec", hangArgs); !strings.Contains(why, "timed out 2 times") {
		t.Fatalf("expected 3rd synchronous retry after 2 hangs to be blocked, got %q", why)
	}
}

func TestSupervisor_LearnedLessonsFromMemory(t *testing.T) {
	mem, _, err := intel.OpenMemoryStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := mem.AddEntry(intel.MemoryEntry{
		Section: intel.SectionLessonsLearned,
		Source:  intel.SourceEngagementVerified,
		Domain:  "example.com",
		Title:   "Check /robots.txt before brute force",
		Content: "Running gobuster on example.com failed until checking /robots.txt revealed /admin-portal.",
		Tags:    []string{"gobuster", "example.com"},
	}); err != nil {
		t.Fatal(err)
	}

	sup := &DefaultSupervisor{
		Dir:    t.TempDir(),
		Memory: mem,
		Domain: "example.com",
	}
	sup.NewJob()

	out, _ := sup.After("os_exec", `{"command":"gobuster dir -u http://example.com"}`, "404 not found")
	if !strings.Contains(out, "Check /robots.txt") {
		t.Fatalf("expected relevant lesson from MemoryStore, got %q", out)
	}
	// Should not flood on subsequent calls
	out2, _ := sup.After("os_exec", `{"command":"echo next"}`, "ok")
	if strings.Contains(out2, "Check /robots.txt") {
		t.Fatalf("expected lesson hint not to flood subsequent calls, got %q", out2)
	}
}
