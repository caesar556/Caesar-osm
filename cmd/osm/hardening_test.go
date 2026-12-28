package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"caesar-osm/modules/config"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

func TestActivitySpinnerLifecycleAndNonTTY(t *testing.T) {
	var buf bytes.Buffer
	ui := NewUI(&buf)
	ui.StartActivity("OSM is thinking...")
	ui.SetActivity("Searching the web...")
	ui.StopActivity()
	ui.StopActivity() // idempotent cleanup
	if buf.Len() != 0 {
		t.Fatalf("non-TTY activity must not pollute piped output: %q", buf.String())
	}
	ui.Info("clean output")
	if !strings.Contains(buf.String(), "clean output") {
		t.Fatalf("clean prompt output expected, got %q", buf.String())
	}
}

func TestUIFormatsErrorsWithoutRawProviderNoise(t *testing.T) {
	raw := fmt.Errorf(`model server: HTTP 429: {"error":{"message":"Rate limit reached in organization ` + "`org_secret`" + `"}}`)
	for _, tc := range []struct {
		err  error
		want string
	}{
		{&model.RateLimitError{Limit: 2000, Used: 481, Requested: 1656, Cause: raw}, "[RATE LIMIT]"},
		{raw, "[RATE LIMIT]"},
		{fmt.Errorf("search error: not_configured: missing key"), "[SEARCH ERROR]"},
		{fmt.Errorf("provider config missing"), "[CONFIG ERROR]"},
		{fmt.Errorf("model server: HTTP 429: insufficient_quota: exceeded your current quota"), "[CONFIG ERROR]"},
		{fmt.Errorf("unexpected panic in worker"), "[INTERNAL ERROR]"},
	} {
		var buf bytes.Buffer
		ui := NewUI(&buf)
		ui.HandleEvent(UIEvent{Kind: EvDone, Err: tc.err})
		out := buf.String()
		if !strings.Contains(out, tc.want) {
			t.Fatalf("expected %q for %v, got %q", tc.want, tc.err, out)
		}
		if strings.Contains(out, "org_secret") || strings.Contains(out, `{"error"`) {
			t.Fatalf("raw provider detail leaked: %q", out)
		}
	}
	t.Setenv("OSM_DEBUG", "1")
	var buf bytes.Buffer
	ui := NewUI(&buf)
	ui.HandleEvent(UIEvent{Kind: EvDone, Err: raw})
	if !strings.Contains(buf.String(), "Rate limit reached") {
		t.Fatalf("debug mode should preserve technical detail: %q", buf.String())
	}
}

func TestBoundedChatMessagesPreservesToolCallPairs(t *testing.T) {
	msgs := []model.Msg{{Role: "system", Content: "system prompt"}}
	for i := 0; i < 10; i++ {
		msgs = append(msgs,
			model.Msg{Role: "user", Content: fmt.Sprintf("question %d", i)},
			model.Msg{Role: "assistant", Reasoning: "private chain", Content: "", ToolCalls: []model.ToolCall{{
				ID: fmt.Sprintf("c%d", i), Type: "function",
				Function: struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				}{Name: "web_search", Arguments: `{"query":"test"}`},
			}}},
			model.Msg{Role: "tool", ToolCallID: fmt.Sprintf("c%d", i), Content: strings.Repeat("x", 3000)},
		)
	}
	bounded := boundedChatMessages(msgs)
	if len(bounded) > maxChatContextMessages+1 {
		t.Fatalf("bounded history too long: %d", len(bounded))
	}
	toolCalls := map[string]bool{}
	for i, m := range bounded {
		if m.Role == "tool" {
			prev := bounded[i-1]
			found := false
			for _, c := range prev.ToolCalls {
				if c.ID == m.ToolCallID {
					toolCalls[c.ID] = true
					found = true
				}
			}
			if !found {
				t.Fatalf("orphaned tool message at %d", i)
			}
			if len(m.Content) > 1300 {
				t.Fatalf("tool output not bounded: %d chars", len(m.Content))
			}
		}
		if m.Reasoning != "" {
			t.Fatal("reasoning should not be replayed to the model")
		}
	}
	for _, m := range bounded {
		if m.Role == "assistant" {
			for _, c := range m.ToolCalls {
				if !toolCalls[c.ID] && c.Function.Name == "web_search" {
					t.Fatalf("assistant tool call %s lost its tool response", c.ID)
				}
			}
		}
	}
}

func TestCompactChatResearchResultDedupsAndBounds(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"status":    "ok",
		"query":     map[string]any{"id": "internal", "text": "q"},
		"note":      "search results only",
		"providers": []map[string]any{{"provider": "searxng", "ok": true, "hits": 8}},
		"hits": []map[string]any{
			{"title": "A", "url": "https://example.com/a#top", "snippet": strings.Repeat("a", 500), "id": "h1", "rank": 1},
			{"title": "A duplicate", "url": "https://example.com/a?utm_source=x", "snippet": "dup", "id": "h2", "rank": 2},
			{"title": "B", "url": "https://example.org/b", "snippet": strings.Repeat("b", 500), "id": "h3", "rank": 3},
			{"title": "C", "url": "https://example.net/c", "snippet": "c", "id": "h4", "rank": 4},
		},
	})
	out := compactChatResearchResult("web_search", string(raw))
	if len([]rune(out)) > 2600 {
		t.Fatalf("result too large: %d", len([]rune(out)))
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["query"]; ok {
		t.Fatal("internal query metadata leaked")
	}
	if _, ok := m["note"]; ok {
		t.Fatal("boilerplate note kept")
	}
	if _, ok := m["providers"]; ok {
		t.Fatal("provider status kept on successful search")
	}
	hits, _ := m["hits"].([]any)
	if len(hits) != 3 {
		t.Fatalf("expected 3 unique hits, got %d: %s", len(hits), out)
	}
	first := hits[0].(map[string]any)
	if first["title"] != "A" || len(first["snippet"].(string)) > 190 {
		t.Fatalf("unexpected first hit: %+v", first)
	}
	if _, ok := first["id"]; ok {
		t.Fatal("internal hit id leaked")
	}
}

func TestDuplicateResearchToolCallIsReused(t *testing.T) {
	searchCalls := 0
	searchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		searchCalls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"title":"WAF bypass guide","url":"https://example.com/waf","content":"techniques"}]}`))
	}))
	defer searchSrv.Close()

	modelCalls := 0
	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modelCalls++
		w.Header().Set("Content-Type", "application/json")
		if modelCalls == 1 {
			_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","tool_calls":[
				{"id":"c1","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"WAF bypass\"}"}},
				{"id":"c2","type":"function","function":{"name":"web_search","arguments":"{\"query\":\"WAF bypass\"}"}}
			]}}],"usage":{"prompt_tokens":100,"completion_tokens":10}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"Answer with https://example.com/waf"}}],"usage":{"prompt_tokens":150,"completion_tokens":12}}`)
	}))
	defer modelSrv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = modelSrv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.WebResearch.SearxNGEndpoint = searchSrv.URL

	var out bytes.Buffer
	app := NewApp(cfg, "", t.TempDir(), NewUI(&out))
	app.StartChat(context.Background(), "What is WAF bypass?")
	if searchCalls != 1 || modelCalls != 2 {
		t.Fatalf("expected 1 search call and 2 model calls, got %d and %d", searchCalls, modelCalls)
	}
	if !strings.Contains(out.String(), "https://example.com/waf") {
		t.Fatalf("expected source URL in answer: %s", out.String())
	}
}

// TestRateLimit429DoesNotBlindlyRetry mirrors the observed Groq TPM 429:
// Limit 2000, Used 481, Requested 1656 with a 512-token completion budget.
func TestRateLimit429DoesNotBlindlyRetry(t *testing.T) {
	attempts, budgets := 0, []int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		budgets = append(budgets, int(body["max_completion_tokens"].(float64)))
		attempts++
		w.Header().Set("Retry-After", "0")
		if budgets[len(budgets)-1] > 400 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, `{"error":{"message":"Rate limit reached for model `+"`openai/gpt-oss-safeguard-20b`"+` on tokens per minute (TPM): Limit 2000, Used 481, Requested: 1656"}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"WAF bypass overview"}}],"usage":{"prompt_tokens":1144,"completion_tokens":20}}`)
	}))
	defer srv.Close()

	rep, err := (&model.Client{URL: srv.URL, Key: "sk-test", Model: "openai/gpt-oss-safeguard-20b"}).Chat(
		context.Background(), []model.Msg{{Role: "user", Content: "What is WAF bypass?"}}, nil, model.Params{MaxTokens: 512})
	if err != nil || rep.Msg.Content != "WAF bypass overview" {
		t.Fatalf("expected reduced-budget success, got err=%v rep=%+v", err, rep)
	}
	if attempts != 2 || budgets[0] != 512 || budgets[1] > 400 {
		t.Fatalf("expected one budget reduction (512 -> <=400), got attempts=%d budgets=%v", attempts, budgets)
	}
}

func TestCancellationDuringRateLimitWait(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = fmt.Fprint(w, `{"error":{"message":"Rate limit reached"}}`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := (&model.Client{URL: srv.URL}).Chat(ctx, []model.Msg{{Role: "user", Content: "x"}}, nil, model.Params{})
	if err == nil || attempts != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("expected immediate cancellation during rate-limit wait: attempts=%d dur=%s err=%v",
			attempts, time.Since(start), err)
	}
}

func TestActivityStopsCleanlyOnAnswerAndDone(t *testing.T) {
	var buf bytes.Buffer
	ui := NewUI(&buf)
	bus := NewEventBus()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bus.StartDispatcher(ctx, ui.HandleEvent)

	bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "OSM is thinking..."})
	bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "Searching the web..."})
	bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "Processing search results..."})
	bus.EmitCritical(UIEvent{Kind: EvToolStart, Tool: "web_search", Args: `{"query":"WAF bypass"}`})
	bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "Preparing response..."})
	bus.EmitCritical(UIEvent{Kind: EvAnswer, Text: "WAF bypass is a class of techniques."})
	bus.EmitCritical(UIEvent{Kind: EvDone})
	bus.Close()
	ui.StopActivity()

	out := buf.String()
	if strings.Contains(out, "⠋") || strings.Contains(out, "⠙") || strings.Contains(out, "OSM is thinking...") {
		t.Fatalf("activity indicator leaked into output: %q", out)
	}
	if strings.Count(out, "WAF bypass is a class of techniques.") != 1 {
		t.Fatalf("expected single answer line, got: %q", out)
	}
}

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
