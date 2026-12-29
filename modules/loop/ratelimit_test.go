package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

// TestInvestigationContinuesAfterTPM413 reproduces the hosted Groq 413:
// "on tokens per minute (TPM): Limit 2000, Requested 2436".
func TestInvestigationContinuesAfterTPM413(t *testing.T) {
	oldWindow := providerWindow
	providerWindow = time.Second // a real minute of pacing is not what this test is about
	defer func() { providerWindow = oldWindow }()
	var mu sync.Mutex
	var bodies []string
	var budgets []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		mu.Lock()
		bodies = append(bodies, string(raw))
		budgets = append(budgets, int(body["max_completion_tokens"].(float64)))
		n := len(bodies)
		mu.Unlock()
		// A 2000 TPM budget cannot fit the initial prompt (or the 4096 completion
		// allowance); only a compacted context + smaller reply budget succeeds.
		if n <= 2 || len(raw) > 12000 || budgets[len(budgets)-1] > 2000 {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Request too large for model `+"`openai/gpt-oss-safeguard-20b`"+` on tokens per minute (TPM): Limit 2000, Requested 2436, please reduce your message size and try again."}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"example.com looks normal."}}],"usage":{"prompt_tokens":900,"completion_tokens":20}}`)
	}))
	defer srv.Close()

	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	// Seed a large tool output so the initial rendered context exceeds a 2000 TPM budget.
	st.AddExec("run_shell", "curl example.com", strings.Repeat("HTTP/1.1 200 OK\ncontent: padding ", 600), true, "example.com")
	cli := &model.Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "openai/gpt-oss-safeguard-20b"}
	eng := &Engine{
		Model:          cli,
		Tools:          &tools.Tools{},
		State:          st,
		ContextBuilder: PriorityContextBuilder{},
		Cfg:            Config{MaxSteps: 3, Attempts: 1, Ctx: 65536, Reply: 4096, Effort: "high", NoFlagCheck: true},
	}
	status, runErr := eng.Run(context.Background())
	if runErr != nil || status == "error" {
		t.Fatalf("investigation should continue after TPM 413: status=%s err=%v", status, runErr)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) < 2 {
		t.Fatalf("expected a retry after compacting context, got %d attempts", len(bodies))
	}
	last := bodies[len(bodies)-1]
	sizes := make([]int, len(bodies))
	for i, b := range bodies {
		sizes[i] = len(b)
	}
	if len(last) >= len(bodies[0]) {
		t.Fatalf("context was not reduced: %d -> %d bytes (all bodies: %v)", len(bodies[0]), len(last), sizes)
	}
	if budgets[len(budgets)-1] > 1000 {
		t.Fatalf("completion allowance was not reduced for 2000 TPM budget: %v", budgets)
	}
	if limit, _ := eng.rateLimit(); limit != 2000 {
		t.Fatalf("provider TPM limit was not learned: %d", limit)
	}
	if !strings.Contains(eng.Answer, "example.com") {
		t.Fatalf("unexpected answer: %q", eng.Answer)
	}
}

func TestHostedCompletionBudgetIsAdaptive(t *testing.T) {
	var mu sync.Mutex
	var budgets []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		budgets = append(budgets, int(body["max_completion_tokens"].(float64)))
		mu.Unlock()
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done."}}],"usage":{"prompt_tokens":100,"completion_tokens":10}}`)
	}))
	defer srv.Close()

	newEngine := func() *Engine {
		st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
		return &Engine{
			Model: &model.Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "hosted"},
			Tools: &tools.Tools{}, State: st,
			Cfg: Config{MaxSteps: 1, Attempts: 1, Ctx: 65536, Reply: 4096, Effort: "high", NoFlagCheck: true},
		}
	}

	// Without a provider-reported limit, the full configured reply budget goes out.
	if _, err := newEngine().Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	// With a learned 2000 TPM limit, the allowance shrinks under it.
	eng := newEngine()
	eng.SetRateLimit(2000, 0)
	if _, err := eng.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(budgets) != 2 || budgets[0] != 4096 {
		t.Fatalf("unconstrained hosted budget should equal the configured reply budget: %v", budgets)
	}
	if budgets[1] != 1000 { // max(256, min(4096, 2000/2))
		t.Fatalf("learned TPM limit should halve the budget: %v", budgets)
	}
}

// TestInvestigationWaitsOutRateLimitWindow reproduces a Groq RPM 429 that keeps
// answering 429 past the compaction retries: the turn must keep waiting inside
// the patience budget and finish the investigation instead of erroring out.
func TestInvestigationWaitsOutRateLimitWindow(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		attempts++
		n := attempts
		mu.Unlock()
		if n <= 3 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Rate limit reached on requests per minute (RPM): Limit 3, Used 3, Requested 1. Please try again in 1s."}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"example.com answered."}}],"usage":{"prompt_tokens":100,"completion_tokens":10}}`)
	}))
	defer srv.Close()

	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	eng := &Engine{
		Model:          &model.Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "groq-model"},
		Tools:          &tools.Tools{},
		State:          st,
		ContextBuilder: PriorityContextBuilder{},
		Cfg:            Config{MaxSteps: 2, Attempts: 1, Ctx: 65536, Reply: 512, Effort: "high", NoFlagCheck: true},
	}
	status, runErr := eng.Run(context.Background())
	if runErr != nil || status == "error" {
		t.Fatalf("investigation should wait out the RPM window: status=%s err=%v", status, runErr)
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts < 4 {
		t.Fatalf("expected the window to be retried past the compactions, attempts=%d", attempts)
	}
	if !strings.Contains(eng.Answer, "example.com") {
		t.Fatalf("unexpected answer: %q", eng.Answer)
	}
}

// TestEnginePacesProviderWindows checks the proactive pacing: once the learned
// request or token spend fills the current per-minute window, the engine waits
// for the window to roll instead of burning the next request on a 429.
func TestEnginePacesProviderWindows(t *testing.T) {
	old := providerWindow
	providerWindow = time.Second
	defer func() { providerWindow = old }()

	eng := &Engine{}
	eng.SetRPMLimit(2)
	if w := eng.paceWait(0); w != 0 {
		t.Fatalf("empty window should not pace, got %s", w)
	}
	eng.markRequest()
	eng.markRequest()
	if w := eng.paceWait(0); w <= 0 || w > providerWindow {
		t.Fatalf("RPM pacing did not engage: %s", w)
	}

	eng.SetRateLimit(2000, 0)
	eng.markTokens(1900)
	if w := eng.paceWait(200); w <= 0 || w > providerWindow {
		t.Fatalf("TPM pacing did not engage: %s", w)
	}
	time.Sleep(1100 * time.Millisecond)
	if w := eng.paceWait(200); w != 0 {
		t.Fatalf("a rolled window should not pace, got %s", w)
	}
}
