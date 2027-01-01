package main

import (
	"bytes"
	"caesar-osm/modules/config"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestWebToolDisplayIsConcise(t *testing.T) {
	var buf bytes.Buffer
	ui := NewUI(&buf)
	ui.HandleEvent(UIEvent{
		Kind: EvToolStart, ExecID: "exec-0001", Tool: "web_search",
		Args: `{"limit":3,"query":"php5 cve"}`,
	})
	ui.HandleEvent(UIEvent{
		Kind: EvToolDone, ExecID: "exec-0001", Tool: "web_search",
		Out:    `{"status":"ok","hits":[{"provider":"nvd","title":"CVE-2005-3974","url":"https://nvd.nist.gov/vuln/detail/CVE-2005-3974","snippet":"long raw snippet"}],"providers":[{"provider":"google_cse","ok":false}]}`,
		Result: tools.Result{Ran: true, Took: 240 * time.Millisecond},
	})
	out := buf.String()
	for _, want := range []string{`Searching for "php5 cve"`, "Completed (1 results)", "CVE-2005-3974", "240ms"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in tool display, got:\n%s", want, out)
		}
	}
	if strings.Contains(out, `"hits":[`) || strings.Contains(out, "long raw snippet") {
		t.Fatalf("raw tool payload leaked into display:\n%s", out)
	}

	t.Setenv("OSM_DEBUG", "1")
	buf.Reset()
	ui.HandleEvent(UIEvent{Kind: EvToolDone, ExecID: "exec-0001", Tool: "web_search",
		Out:    `{"status":"ok","hits":[{"title":"CVE-2005-3974","snippet":"long raw snippet"}]}`,
		Result: tools.Result{Ran: true}})
	if !strings.Contains(buf.String(), "debug:") || !strings.Contains(buf.String(), "long raw snippet") {
		t.Fatalf("debug mode should show detailed tool output: %s", buf.String())
	}
}

func TestWebOpenCompactionKeepsStructuredEvidence(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"status": "full", "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-46982",
		"title": "CVE-2024-46982", "retrieved": true,
		"artifact_path": "/tmp/secret/path", "body_hash": "abc",
		"extracted_text": strings.Repeat("Next.js 14 vulnerable detail ", 300),
		"cves":           []string{"CVE-2024-46982"}, "versions": []string{"14.2.0"},
		"code_blocks": []map[string]any{{"content": strings.Repeat("payload ", 200)}},
		"links":       []string{"https://example.com/1", "https://example.com/2"},
	})
	out := compactChatResearchResult("web_open", string(raw))
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	if m["status"] == "truncated" {
		t.Fatalf("web_open fell back to unstructured truncated blob: %s", out)
	}
	if len([]rune(out)) > 2600 {
		t.Fatalf("compacted web_open too large: %d", len([]rune(out)))
	}
	if m["url"] != "https://nvd.nist.gov/vuln/detail/CVE-2024-46982" || m["cves"] == nil {
		t.Fatalf("source URL or CVE evidence lost: %s", out)
	}
	if _, ok := m["artifact_path"]; ok {
		t.Fatalf("internal artifact path leaked: %s", out)
	}
}

func TestWebSearchQuestionIsNotTreatedAsInvestigationTarget(t *testing.T) {
	if scope, _ := ExtractTargetsFromPrompt("search on web about Next.js 15 cve"); scope != "" {
		t.Fatalf("Next.js should not be treated as a target, got %q", scope)
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"CVE details for Next.js 15."}}],"usage":{"prompt_tokens":100,"completion_tokens":10}}`)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	p.NativeToolCalling = boolPtr(false)
	cfg.Providers["local"] = p

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	if exit, _ := app.HandleInput(context.Background(), "search on web about Next.js 15 cve"); exit {
		t.Fatal("unexpected exit")
	}
	if calls != 1 || !strings.Contains(out.String(), "CVE details for Next.js 15.") {
		t.Fatalf("expected conversational web research, got calls=%d out=%s", calls, out.String())
	}
	if app.state != nil {
		t.Fatal("should not have started an investigation session")
	}
}

func TestChatWaitsOutRateLimitAndContinues(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Content-Type", "application/json")
		if attempts <= 2 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 2000, Used 1900, Requested 300. Please try again in 0s."}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"CVE-2007-2202 is a remote file inclusion flaw."}}],"usage":{"prompt_tokens":200,"completion_tokens":12}}`)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	p.NativeToolCalling = boolPtr(false)
	cfg.Providers["local"] = p

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	app.StartChat(context.Background(), "CVE-2007-2202")
	if attempts != 3 || !strings.Contains(out.String(), "CVE-2007-2202 is a remote file inclusion flaw.") {
		t.Fatalf("expected chat to wait through 429 and answer: attempts=%d out=%s", attempts, out.String())
	}
	if strings.Contains(out.String(), "[INTERNAL ERROR]") || strings.Contains(out.String(), "✗ ERROR") {
		t.Fatalf("rate-limited turn should not be reported as a hard failure: %s", out.String())
	}
}

func TestChatRateLimitWaitConfigurable(t *testing.T) {
	if got := chatRateLimitWait(); got != defaultChatRateLimitWait {
		t.Fatalf("default wait = %s, want %s", got, defaultChatRateLimitWait)
	}
	t.Setenv("OSM_CHAT_RATE_WAIT_SECONDS", "45")
	if got := chatRateLimitWait(); got != 45*time.Second {
		t.Fatalf("configured wait = %s, want 45s", got)
	}
}

func TestChatRetriesEmptyFinalReply(t *testing.T) {
	attempts := 0
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		w.Header().Set("Content-Type", "application/json")
		if attempts == 1 {
			_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":""}}],"usage":{"prompt_tokens":200,"completion_tokens":0}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"CVE-2024-56332 affects Next.js middleware."}}],"usage":{"prompt_tokens":200,"completion_tokens":12}}`)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	p.NativeToolCalling = boolPtr(false)
	cfg.Providers["local"] = p

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	app.StartChat(context.Background(), "Next.js 15 CVE")
	if attempts != 2 || !strings.Contains(out.String(), "CVE-2024-56332 affects Next.js middleware.") {
		t.Fatalf("empty reply should be asked again, attempts=%d out=%s", attempts, out.String())
	}
	if len(bodies) < 2 || !strings.Contains(bodies[len(bodies)-1], "Next.js 15 CVE") {
		t.Fatalf("the retry must restate the user's question: %s", bodies[len(bodies)-1])
	}
}

func TestChatRetriesPromptOverflowWithoutSchemas(t *testing.T) {
	schemaless := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if bytes.Contains(raw, []byte(`"tools"`)) {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Request too large. Please reduce your message size."}}`)
			return
		}
		schemaless++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"CVE-2025-29927 is a Next.js middleware bypass."}}],"usage":{"prompt_tokens":200,"completion_tokens":12}}`)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	p.NativeToolCalling = boolPtr(true)
	cfg.Providers["local"] = p

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	app.StartChat(context.Background(), "Next.js 15 CVE")
	if schemaless == 0 || !strings.Contains(out.String(), "CVE-2025-29927 is a Next.js middleware bypass.") {
		t.Fatalf("overflow should be retried without schemas: schemaless=%d out=%s", schemaless, out.String())
	}
	if strings.Contains(out.String(), "[INTERNAL ERROR]") {
		t.Fatalf("overflow ended as an internal error: %s", out.String())
	}
}

func TestChatSurfacesReasoningOnlyReply(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"","reasoning":"CVE-2025-29927 is a Next.js middleware authorization bypass."}}],"usage":{"prompt_tokens":200,"completion_tokens":12}}`)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	p.NativeToolCalling = boolPtr(false)
	cfg.Providers["local"] = p

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	app.StartChat(context.Background(), "Next.js 15 CVE")
	if calls != 1 || !strings.Contains(out.String(), "CVE-2025-29927 is a Next.js middleware authorization bypass.") {
		t.Fatalf("reasoning-only reply should be surfaced: calls=%d out=%s", calls, out.String())
	}
}

func TestChatRetriesToolChoiceRejection(t *testing.T) {
	attempts := 0
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		raw, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(raw))
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(bodies[len(bodies)-1], `"tools"`) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Tool choice is none, but model called a tool"}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"CVE-2024-56332 affects Next.js cache poisoning."}}],"usage":{"prompt_tokens":200,"completion_tokens":12}}`)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	p.NativeToolCalling = boolPtr(true)
	cfg.Providers["local"] = p

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	app.StartChat(context.Background(), "Next.js 15 CVE")
	if attempts < 2 || !strings.Contains(out.String(), "CVE-2024-56332 affects Next.js cache poisoning.") {
		t.Fatalf("tool-choice rejection should be retried tool-free: attempts=%d out=%s", attempts, out.String())
	}
	last := bodies[len(bodies)-1]
	if strings.Contains(last, `"tools"`) || !strings.Contains(last, "Tool use is unavailable") || !strings.Contains(last, "Next.js 15 CVE") {
		t.Fatalf("retry should be tool-free and restate the question: %s", last)
	}
	if strings.Contains(out.String(), "[INTERNAL ERROR]") {
		t.Fatalf("tool-choice rejection ended as an internal error: %s", out.String())
	}
}

func TestTrimChatUnderTPM(t *testing.T) {
	msgs := []model.Msg{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "the standing question"},
		{Role: "assistant", Content: strings.Repeat("a", 4000)},
		{Role: "tool", Content: strings.Repeat("r", 8000)},
		{Role: "user", Content: "final question"},
	}
	trimmed := trimChatUnderTPM(msgs, 2000, 512)
	if est := chatChars(trimmed) / 4; est >= 2000-512-64 {
		t.Fatalf("trimmed context still exceeds the TPM budget: %d tokens", est)
	}
	if len(msgs) != 5 || len(msgs[3].Content) != 8000 {
		t.Fatal("stored conversation must stay untouched by trimming")
	}
	if trimmed[0].Role != "system" || trimmed[len(trimmed)-1].Content != "final question" {
		t.Fatalf("system head and newest turn must survive trimming: %+v", trimmed)
	}
	for _, m := range trimmed {
		if m.Role == "user" && m.Content == "the standing question" {
			return // the standing question survived; trimming may also keep the newest turn
		}
	}
	t.Fatalf("the standing question must survive trimming: %+v", trimmed)
}

func TestChatAskMessagesTrimsUnderLearnedTPM(t *testing.T) {
	var buf bytes.Buffer
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&buf))
	msgs := []model.Msg{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: strings.Repeat("u", 12000)},
		{Role: "assistant", Content: strings.Repeat("a", 12000)},
		{Role: "user", Content: "final question"},
	}
	if est := chatChars(app.chatAskMessages(msgs, 512, nil)) / 4; est < 2000 {
		t.Fatalf("unthrottled chat should keep the full context, got %d tokens", est)
	}
	app.recordUsage(model.UsageRecord{RateLimitLimit: 2000, RateLimitKind: "tpm"})
	if est := chatChars(app.chatAskMessages(msgs, 512, nil)) / 4; est >= 2000-512-64 {
		t.Fatalf("learned TPM limit should trim the forwarded context, got %d tokens", est)
	}
	schema := []byte(`[{"name":"web_search"},{"name":"web_open"},{"name":"web_research"}]`)
	if est := chatChars(app.chatAskMessages(msgs, 512, schema)) / 4; est >= 2000-512-64-len(schema)/4 {
		t.Fatalf("tool schemas should be reserved from the TPM budget, got %d tokens", est)
	}
	if l, k := app.lastRateLimit(); l != 2000 || k != "tpm" {
		t.Fatalf("lastRateLimit = %d %q", l, k)
	}
}

func TestChatRateWaitAttemptsScaleWithBudget(t *testing.T) {
	if got := chatRateWaitAttempts(5 * time.Minute); got != 13 {
		t.Fatalf("5m budget attempts = %d, want 13", got)
	}
	if got := chatRateWaitAttempts(30 * time.Minute); got != 38 {
		t.Fatalf("30m budget attempts = %d, want 38", got)
	}
	t.Setenv("OSM_RATE_WAIT_SECONDS", "1800")
	if got := chatRateLimitWait(); got != 30*time.Minute {
		t.Fatalf("shared env wait = %s, want 30m", got)
	}
}

func boolPtr(v bool) *bool { return &v }

func TestCommandHelpAndAliases(t *testing.T) {
	var buf bytes.Buffer
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&buf))
	ctx := context.Background()
	for _, cmd := range []string{"/help", "/help /cost", "/help /usage", "/help /nope"} {
		if exit, _ := app.HandleInput(ctx, cmd); exit {
			t.Fatalf("unexpected exit for %q", cmd)
		}
	}
	out := buf.String()
	for _, want := range []string{"Command", "Aliases:", "/cost — show token usage", "Unknown command \"/nope\""} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in help output, got:\n%s", want, out)
		}
	}
	// Every canonical command and every alias has usage text; unknown commands fail clearly.
	for _, item := range slashMenuItems {
		if _, ok := commandUsage[item.Label]; !ok {
			t.Fatalf("missing usage for command %s", item.Label)
		}
		buf.Reset()
		app.HandleInput(ctx, "/help "+item.Label)
		if !strings.Contains(buf.String(), item.Label) {
			t.Fatalf("/help %s did not show usage: %q", item.Label, buf.String())
		}
	}
	for alias, canonical := range slashAliases {
		if _, ok := commandUsage[canonical]; !ok {
			t.Fatalf("alias %s maps to command without usage: %s", alias, canonical)
		}
		buf.Reset()
		app.HandleInput(ctx, "/help "+alias)
		if !strings.Contains(buf.String(), canonical) {
			t.Fatalf("/help %s did not resolve to %s: %q", alias, canonical, buf.String())
		}
	}
}

func TestCommandsWithMissingArgumentsRemainSafe(t *testing.T) {
	var buf bytes.Buffer
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&buf))
	ctx := context.Background()
	cmds := []string{
		"/status", "/sessions", "/open", "/scope", "/findings", "/report", "/writeup",
		"/pause", "/mode", "/new", "/retry", "/copy", "/clip", "/export", "/context",
		"/compact", "/cost", "/skills", "/lessons", "/memory", "/tools", "/doctor",
		"/recon", "/graph", "/tasks", "/goal", "/think", "/steps", "/workspace",
		"/rules", "/hooks", "/caido", "/accounts", "/mcp", "/jobs", "/agents",
		"/checkpoint", "/undo", "/version", "/resume", "/btw", "/plan", "/ctf",
		"/models", "/connect", "/test-provider", "/unknown-command",
	}
	for _, cmd := range cmds {
		if exit, _ := app.HandleInput(ctx, cmd); exit {
			t.Fatalf("unexpected exit on %q", cmd)
		}
	}
	if !strings.Contains(buf.String(), "Unknown command") {
		t.Fatal("unknown command should return a useful message")
	}
}

// TestChatSearchTokenMeasurement captures actual prompt sizes sent to the model
// for a multi-turn web-search chat, for before/after efficiency comparison.
func TestChatSearchTokenMeasurement(t *testing.T) {
	var mu sync.Mutex
	var prompts []int
	var toolPayloads []int
	searchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[` + strings.Join([]string{
			`{"title":"WAF bypass guide","url":"https://example.com/waf","content":"` + strings.Repeat("technique details ", 20) + `"}`,
			`{"title":"WAF bypass research","url":"https://example.org/research","content":"` + strings.Repeat("defensive notes ", 20) + `"}`,
			`{"title":"WAF bypass docs","url":"https://example.net/docs","content":"` + strings.Repeat("reference text ", 20) + `"}`,
			`{"title":"WAF bypass duplicate","url":"https://example.com/waf#section","content":"duplicate"}`,
		}, ",") + `]}`))
	}))
	defer searchSrv.Close()

	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Tools []any `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		chars := 0
		for _, m := range body.Messages {
			chars += len(m.Content)
			if m.Role == "tool" {
				toolPayloads = append(toolPayloads, len(m.Content))
			}
		}
		toolsJSON, _ := json.Marshal(body.Tools)
		chars += len(toolsJSON)
		mu.Lock()
		prompts = append(prompts, chars/4)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if len(prompts) == 1 {
			_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","tool_calls":[
				{"id":"c1","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"What is WAF bypass?\"}"}}
			]}}],"usage":{"prompt_tokens":`+fmt.Sprint(chars/4)+`,"completion_tokens":20}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"WAF bypass is documented at https://example.com/waf"}}],"usage":{"prompt_tokens":`+fmt.Sprint(chars/4)+`,"completion_tokens":12}}`)
	}))
	defer modelSrv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = modelSrv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.WebResearch.SearxNGEndpoint = searchSrv.URL

	var buf bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&buf))
	// Seed a multi-turn chat history with large older tool outputs.
	app.chatMsgs = []model.Msg{{Role: "system", Content: conversationalSystemPrompt}}
	for i := 0; i < 6; i++ {
		app.chatMsgs = append(app.chatMsgs,
			model.Msg{Role: "user", Content: fmt.Sprintf("previous question %d about WAF bypass", i)},
			model.Msg{Role: "assistant", Content: fmt.Sprintf("previous answer %d", i)},
			model.Msg{Role: "tool", Content: strings.Repeat(`{"title":"old result","url":"https://example.com/old","snippet":"`+strings.Repeat("x", 180)+`"}`, 4)},
		)
	}
	app.StartChat(context.Background(), "What is WAF bypass?")
	mu.Lock()
	defer mu.Unlock()
	t.Logf("search chat measurement: model_calls=%d, est_prompt_tokens_per_call=%v, tool_payload_chars=%v",
		len(prompts), prompts, toolPayloads)
	if len(prompts) != 2 {
		t.Fatalf("expected 2 model calls, got %d", len(prompts))
	}
	for _, n := range toolPayloads {
		if n > 2600 {
			t.Fatalf("tool result forwarded to model too large: %d chars", n)
		}
	}
}

func TestChatFailsFastOnQuotaError(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached for model on tokens per day (TPD): Limit 100000, Used 100000."}}`))
	}))
	defer srv.Close()

	var buf bytes.Buffer
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&buf))
	p := &model.ClientProvider{Client: &model.Client{URL: srv.URL, Model: "test", MaxRetries: 1}}
	bus := NewEventBus()
	bus.StartDispatcher(context.Background(), app.ui.HandleEvent)
	_, _, err := app.completeChat(context.Background(), p, []model.Msg{{Role: "user", Content: "hi"}}, model.Params{MaxTokens: 64}, bus, false)
	bus.Close()

	if err == nil {
		t.Fatal("expected quota error, got nil")
	}
	if calls != 1 {
		t.Fatalf("expected 1 call (fail fast on daily quota), got %d", calls)
	}
	formatted := app.ui.FormatError(err)
	if !strings.Contains(formatted, "[QUOTA EXCEEDED]") {
		t.Fatalf("expected [QUOTA EXCEEDED] message, got %q", formatted)
	}
	if strings.Contains(buf.String(), "waiting ") {
		t.Fatalf("should not wait for provider window on daily quota, got:\n%s", buf.String())
	}
}

func TestChatBusyMessageIncludesReason(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		// Fail past model.Client's single retry (calls 1 and 2) so completeChat's
		// provider-window wait loop executes and emits EvBusy with the reason.
		if calls <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"This model is currently experiencing high demand."}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hello"}}]}`))
	}))
	defer srv.Close()

	var buf bytes.Buffer
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&buf))
	p := &model.ClientProvider{Client: &model.Client{URL: srv.URL, Model: "test", MaxRetries: 1}}
	// Use a 10s wait budget so the single retry succeeds quickly.
	t.Setenv("OSM_RATE_WAIT_SECONDS", "10")
	bus := NewEventBus()
	bus.StartDispatcher(context.Background(), app.ui.HandleEvent)
	_, answer, err := app.completeChat(context.Background(), p, []model.Msg{{Role: "user", Content: "hi"}}, model.Params{MaxTokens: 64}, bus, false)
	bus.Close()

	if err != nil {
		t.Fatalf("expected success after transient 503, got %v", err)
	}
	if answer != "hello" {
		t.Fatalf("answer = %q, want hello", answer)
	}
	if !strings.Contains(buf.String(), "high demand") {
		t.Fatalf("expected busy status to include provider reason, got:\n%s", buf.String())
	}
}
