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

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

// TestInvestigationContinuesAfterTPM413 reproduces the hosted Groq 413:
// "on tokens per minute (TPM): Limit 2000, Requested 2436".
func TestInvestigationContinuesAfterTPM413(t *testing.T) {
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
	if len(last) >= len(bodies[0]) {
		t.Fatalf("context was not reduced: %d -> %d bytes", len(bodies[0]), len(last))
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
