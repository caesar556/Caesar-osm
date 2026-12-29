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
	"caesar-osm/modules/recon"
	"caesar-osm/modules/tools"
)

func requestBody(t *testing.T, raw any) string {
	t.Helper()
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// A per-minute (TPM) 429 must never compact the conversation: the tool results
// and decisions the investigation already accumulated stay in the prompt.
func TestTPM429KeepsInvestigationHistory(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	seen := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n := len(bodies)
		mu.Unlock()
		if n == 0 && !seen {
			seen = true
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 4000, Used 3900, Requested 250. Please try again in 1s."}}`)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		bodies = append(bodies, requestBody(t, body["messages"]))
		mu.Unlock()
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"kept the lead."}}],"usage":{"prompt_tokens":900,"completion_tokens":20}}`)
	}))
	defer srv.Close()

	msgs := historyFixture()
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	log := &strings.Builder{}
	eng := &Engine{
		Model:          &model.Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "phase"},
		Tools:          &tools.Tools{},
		State:          st,
		ContextBuilder: PriorityContextBuilder{},
		Cfg:            Config{MaxSteps: 4, Attempts: 1, Ctx: 65536, Reply: 512, Effort: "high", NoFlagCheck: true, Log: Text(log)},
	}
	out, ans, stop, err := eng.Turn(context.Background(), msgs)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) < 1 {
		t.Fatalf("no successful request recorded (answer %q, stop %q):\n%s", ans, stop, log.String())
	}
	last := bodies[len(bodies)-1]
	for _, keep := range []string{"SUBDOMAIN-LEAD-gitea", "DECISION close emudhra", "cipher-of-record"} {
		if !strings.Contains(last, keep) {
			t.Fatalf("rate-limited request lost history (%s missing):\n%.900s", keep, last)
		}
	}
	if strings.Contains(log.String(), "nearly full") || strings.Contains(log.String(), "old tool outputs cut") {
		t.Fatalf("a TPM 429 compacted or trimmed context:\n%s", log.String())
	}
	_ = out
}

// A genuine context overflow trims the oldest tool outputs first and keeps the
// newest whole, together with the model's own decisions: the bounded pass, not
// a destructive summary replacement.
func TestContextOverflowTrimsOldOutputsOnly(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		n := len(bodies)
		bodies = append(bodies, requestBody(t, body["messages"]))
		mu.Unlock()
		if n == 0 {
			w.WriteHeader(400)
			_, _ = fmt.Fprint(w, `{"error":{"message":"This model's maximum context length is 8192 tokens"}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done."}}],"usage":{"prompt_tokens":800,"completion_tokens":10}}`)
	}))
	defer srv.Close()

	msgs := overflowFixture()
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	log := &strings.Builder{}
	eng := &Engine{
		Model:          &model.Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "phase"},
		Tools:          &tools.Tools{},
		State:          st,
		ContextBuilder: PriorityContextBuilder{},
		Cfg:            Config{MaxSteps: 4, Attempts: 1, Ctx: 8192, Reply: 512, Effort: "high", NoFlagCheck: true, Log: Text(log)},
	}
	_, ans, _, err := eng.Turn(context.Background(), msgs)
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) == 0 {
		t.Fatalf("no retried request (answer %q):\n%s", ans, log.String())
	}
	last := bodies[len(bodies)-1]
	if !strings.Contains(last, "T14-NEWEST") {
		t.Fatalf("the newest tool output was cut:\n%.600s", last)
	}
	if !strings.Contains(last, "DECISION close emudhra") {
		t.Fatalf("the model's own decision was dropped:\n%.600s", last)
	}
	if !strings.Contains(last, "cleared to save context") {
		t.Fatalf("old outputs were not trimmed:\n%.600s", last)
	}
	if strings.Contains(log.String(), "nearly full") {
		t.Fatalf("clearing freed the window but the turn compacted anyway:\n%s", log.String())
	}
}

// historyFixture is a conversation carrying knowledge a rate limit must not erase.
func historyFixture() []model.Msg {
	msgs := []model.Msg{{Role: "user", Content: "Investigate example.com"}}
	add := func(id, out string) {
		tc := model.ToolCall{ID: id, Type: "function"}
		tc.Function.Name, tc.Function.Arguments = "recon_lookup", `{"source":"certs","about":"example.com"}`
		msgs = append(msgs,
			model.Msg{Role: "assistant", ToolCalls: []model.ToolCall{tc}},
			model.Msg{Role: "tool", ToolCallID: id, Content: out})
	}
	add("c1", "SUBDOMAIN-LEAD-gitea: a gitea panel on gitea.example.com, login form\n"+strings.Repeat("detail ", 40))
	add("c2", "cipher-of-record: emudhra-lab resolved to 10.9.9.9\n"+strings.Repeat("detail ", 40))
	msgs = append(msgs, model.Msg{Role: "assistant", Content: "DECISION close emudhra"})
	return msgs
}

// overflowFixture carries more old tool output than the clearing threshold, so
// an overflow error has something bounded to trim.
func overflowFixture() []model.Msg {
	msgs := []model.Msg{{Role: "user", Content: "Investigate example.com"}}
	for i := range 15 {
		id := fmt.Sprintf("c%d", i)
		out := fmt.Sprintf("T%d record of the investigation\n", i) + strings.Repeat("port 80 open certificate name detail ", 40)
		if i == 14 {
			out = "T14-NEWEST whole output: the freshest evidence\n" + strings.Repeat("fresh ", 60)
		}
		tc := model.ToolCall{ID: id, Type: "function"}
		tc.Function.Name, tc.Function.Arguments = "recon_lookup", `{"source":"dns","about":"example.com"}`
		msgs = append(msgs,
			model.Msg{Role: "assistant", ToolCalls: []model.ToolCall{tc}},
			model.Msg{Role: "tool", ToolCallID: id, Content: out})
	}
	msgs = append(msgs, model.Msg{Role: "assistant", Content: "DECISION close emudhra"})
	return msgs
}

// The completion allowance shrinks under a learned TPM budget, but never below
// a working floor and never beyond the budget itself.
func TestReplyFloorUnderSmallTPM(t *testing.T) {
	eng := &Engine{Cfg: Config{Reply: 4096}}
	eng.SetRateLimit(1200, 0)
	if got := eng.params().MaxTokens; got != 600 {
		t.Fatalf("TPM 1200 allowance = %d, want 600", got)
	}
	eng.SetRateLimit(2000, 0)
	if got := eng.params().MaxTokens; got != 1000 {
		t.Fatalf("TPM 2000 allowance = %d, want 1000", got)
	}
	eng.SetRateLimit(700, 0)
	if got := eng.params().MaxTokens; got < 256 || got > 444 {
		t.Fatalf("TPM 700 allowance = %d, want within [256,444]", got)
	}
}

// Pacing reserves the tool schemas' tokens beside the messages and reply.
func TestPacingCountsSchemaTokens(t *testing.T) {
	eng := &Engine{}
	eng.SetRateLimit(2000, 0)
	eng.markTokens(1950)
	if w := eng.paceWait(10); w != 0 {
		t.Fatalf("small request paced: %s", w)
	}
	if w := eng.paceWait(400); w <= 0 {
		t.Fatal("schema-sized request was not paced against the TPM window")
	}
}

// Replayed reasoning of older assistant turns is dropped; the newest stays.
func TestOldReasoningIsPruned(t *testing.T) {
	msgs := []model.Msg{
		{Role: "user", Content: "q"},
		{Role: "assistant", Content: "a1", Reasoning: "chain one"},
		{Role: "assistant", Content: "a2", Reasoning: "chain two"},
		{Role: "assistant", Content: "a3", Reasoning: "chain three"},
		{Role: "assistant", Content: "a4", Reasoning: "chain four"},
	}
	out := pruneOldReasoning(msgs)
	kept, blanked := 0, 0
	for _, m := range out {
		if m.Role == "assistant" && m.Reasoning != "" {
			kept++
		}
		if m.Role == "assistant" && m.Reasoning == "" {
			blanked++
		}
	}
	if kept != 2 || blanked != 2 {
		t.Fatalf("kept %d reasoning fields, blanked %d; want 2 and 2", kept, blanked)
	}
}

// The recon schema phase withholds heavy exploitation tools; the first
// exploitation-family execution or an explicit load restores them.
func TestSchemaPhasesOutExploitationDuringRecon(t *testing.T) {
	mk := func(name string) string {
		return fmt.Sprintf(`{"type":"function","function":{"name":%q,"description":"x"}}`, name)
	}
	raw := json.RawMessage("[" + strings.Join([]string{mk("run_shell"), mk("exploit_attempt"), mk("msf_exec"), mk("recon_lookup")}, ",") + "]")
	eng := &Engine{Tools: &tools.Tools{}, Cfg: Config{}}
	filtered := string(eng.filterSchema(raw, eng.phaseDrop()))
	for _, keep := range []string{"run_shell", "recon_lookup"} {
		if !strings.Contains(filtered, keep) {
			t.Fatalf("recon phase dropped %q:\n%s", keep, filtered)
		}
	}
	for _, drop := range []string{"exploit_attempt", "msf_exec"} {
		if strings.Contains(filtered, drop) {
			t.Fatalf("recon phase advertised %q:\n%s", drop, filtered)
		}
	}
	eng.schemaMu.Lock()
	eng.exploitSeen = true
	eng.schemaMu.Unlock()
	if eng.phaseDrop() != nil {
		t.Fatal("exploitation execution did not end the recon schema phase")
	}
	if string(eng.filterSchema(raw, nil)) != string(raw) {
		t.Fatal("post-phase schema filtering changed the tools")
	}
}

// The recon research section of the prompt is capped however many assets the
// map holds.
func TestReconResearchContextIsCapped(t *testing.T) {
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	m.InScope = func(string) bool { return true }
	facts := []recon.Fact{{To: "acme.test", Kind: "domain"}}
	for i := range 30 {
		facts = append(facts, recon.Fact{To: fmt.Sprintf("h%d.acme.test", i), Kind: "host", Note: "panel"})
	}
	if _, fresh := m.Record("recon_probe", "probe", "recon_probe", "ok", "looked", facts); len(fresh) < 30 {
		t.Fatalf("the map took only %d fresh assets", len(fresh))
	}
	eng := &Engine{Tools: &tools.Tools{Extra: &tools.Extra{Recon: m}}}
	ctx := eng.reconResearchContext()
	if !strings.Contains(ctx, "[Recon research]") {
		t.Fatalf("no research section:\n%s", ctx)
	}
	if n := strings.Count(ctx, "\n  - "); n != researchAssetsShown {
		t.Fatalf("research section listed %d assets, want the cap %d:\n%s", n, researchAssetsShown, ctx)
	}
}

// Two crawls of the same page, one with an account and one without, are one
// effect: the second call is refused instead of repeating the crawl.
func TestSupervisorBlocksRepeatedCrawlEffect(t *testing.T) {
	s := &DefaultSupervisor{}
	first := s.Before("crawl", `{"account":"bob","url":"https://t.example/a"}`)
	if first != "" {
		t.Fatalf("first crawl refused: %s", first)
	}
	second := s.Before("crawl", `{"account":"anonymous","url":"https://t.example/a"}`)
	if !strings.Contains(second, "same target") {
		t.Fatalf("duplicate-effect crawl was not refused: %q", second)
	}
	other := s.Before("crawl", `{"account":"bob","url":"https://t.example/b"}`)
	if other != "" {
		t.Fatalf("a different crawl target was refused: %s", other)
	}
	bulk := s.Before("crawl", `{"account":"anonymous","targets":"~/recon-targets.txt"}`)
	if bulk != "" {
		t.Fatalf("bulk crawl refused: %s", bulk)
	}
	bulkAgain := s.Before("crawl", `{"account":"bob","targets":"~/recon-targets.txt"}`)
	if !strings.Contains(bulkAgain, "same target") {
		t.Fatalf("duplicate bulk crawl was not refused: %q", bulkAgain)
	}
}
