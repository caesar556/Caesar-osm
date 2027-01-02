package main

import (
	"bytes"
	"caesar-osm/modules/config"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// newSingleShotStreamServer returns an OpenAI-compatible SSE mock that
// streams reply as the final assistant content.
func newSingleShotStreamServer(t *testing.T, reply string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []map[string]any{
			{
				"choices": []map[string]any{{
					"index": 0, "delta": map[string]any{"role": "assistant", "content": reply},
				}},
			},
			{
				"choices": []map[string]any{{
					"index": 0, "delta": map[string]any{"content": ""}, "finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 12},
			},
		}
		for _, ch := range chunks {
			b, _ := json.Marshal(ch)
			fmt.Fprintf(w, "data: %s\n\n", b)
			if flusher != nil {
				flusher.Flush()
			}
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
}

// singleShotApp builds an app wired to the SSE mock with isolated config and
// runs directories.
func singleShotApp(t *testing.T, srv *httptest.Server) (*App, string) {
	t.Helper()
	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	return NewApp(cfg, cfgPath, filepath.Join(tmpDir, "runs"), NewUI(&bytes.Buffer{})), filepath.Join(tmpDir, "runs")
}

func TestSingleShotExtractsScopeWithoutExplicitScope(t *testing.T) {
	srv := newSingleShotStreamServer(t, "Investigation complete for example.com.")
	defer srv.Close()
	app, runsDir := singleShotApp(t, srv)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// No -scope flag: the natural-language prompt alone must route to a scoped
	// investigation, never to chat or the CTF workflow.
	code := app.RunSingleShot(ctx, "Start investigating example.com", "")
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d", code)
	}
	app.mu.Lock()
	activeCTF := app.activeCTF
	app.mu.Unlock()
	if activeCTF {
		t.Fatal("ordinary investigation prompt must not activate CTF mode")
	}
	sessions, err := ListSessions(runsDir)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected 1 persisted investigation session, got %+v (err=%v)", sessions, err)
	}
	if sessions[0].Scope != "example.com" {
		t.Fatalf("expected scope example.com extracted from the prompt, got %q", sessions[0].Scope)
	}
}

func TestSingleShotScopelessInvestigationFailsLoudly(t *testing.T) {
	var outBuf bytes.Buffer
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&outBuf))

	code := app.RunSingleShot(context.Background(), "scan for open ports", "")
	if code != 2 {
		t.Fatalf("scopeless investigation must exit non-zero in one-shot mode, got %d; output:\n%s", code, outBuf.String())
	}
	if !strings.Contains(outBuf.String(), "No target or scope found") {
		t.Fatalf("expected scope warning, got:\n%s", outBuf.String())
	}
	if app.state != nil {
		t.Fatal("scopeless investigation must not create a session or fall into chat")
	}
}

func TestNaturalLanguageSingleShotWorkflow(t *testing.T) {
	// Mock OpenAI-compatible SSE streaming server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []map[string]any{
			{
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{"role": "assistant", "content": "Investigation complete "},
				}},
			},
			{
				"choices": []map[string]any{{
					"index":         0,
					"delta":         map[string]any{"content": "for example.com."},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 12},
			},
		}
		for _, ch := range chunks {
			b, _ := json.Marshal(ch)
			fmt.Fprintf(w, "data: %s\n\n", b)
			if flusher != nil {
				flusher.Flush()
			}
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	runsDir := filepath.Join(tmpDir, "runs")

	var outBuf bytes.Buffer
	ui := NewUI(&outBuf)
	app := NewApp(cfg, cfgPath, runsDir, ui)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	code := app.RunSingleShot(ctx, "Start investigating example.com", "example.com")
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d; output:\n%s", code, outBuf.String())
	}
	// Progress lines (── step N ──) can interleave between streamed chunks;
	// strip them before checking the streamed completion itself.
	var text strings.Builder
	for _, line := range strings.Split(outBuf.String(), "\n") {
		if strings.Contains(line, "step ") && strings.Contains(line, "tokens") {
			continue
		}
		text.WriteString(line)
		text.WriteByte('\n')
	}
	if !strings.Contains(text.String(), "Investigation complete for example.com.") {
		t.Fatalf("expected streamed completion in output, got:\n%s", outBuf.String())
	}

	sessions, err := ListSessions(runsDir)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected 1 persisted Blackboard session, got %+v (err=%v)", sessions, err)
	}
}

func TestPathDirectoriesKeepsOnlyExistingDirectories(t *testing.T) {
	base := t.TempDir()
	bin := filepath.Join(base, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	dirs := strings.Join(
		[]string{bin, outside, filepath.Join(base, "missing"), bin},
		string(os.PathListSeparator),
	)
	got := pathDirectories(dirs)
	if len(got) != 2 || got[0] != bin || got[1] != outside {
		t.Fatalf("pathDirectories() = %#v, want %q and %q", got, bin, outside)
	}
}

func TestInvestigationAttemptsAllowFollowUp(t *testing.T) {
	if got := investigationAttempts(false); got != 2 {
		t.Fatalf("web investigation attempts = %d, want 2", got)
	}
	if got := investigationAttempts(true); got != 2 {
		t.Fatalf("CTF investigation attempts = %d, want 2", got)
	}
}

func TestRecapStaysConversationalWithGroundedHistory(t *testing.T) {
	var calls int
	var sysPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Messages) > 0 {
			sysPrompt = req.Messages[0].Content
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"Recap: one crawl returned HTTP 200."},"finish_reason":"stop"}],"usage":{"prompt_tokens":40,"completion_tokens":12}}`)
	}))
	defer srv.Close()

	var outBuf bytes.Buffer
	app := NewApp(evalConfig(srv.URL, true), "", t.TempDir(), NewUI(&outBuf))
	if err := evalSeedSession(app, "Investigate https://masa-platform-final.web.app", "masa-platform-final.web.app"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		app.mu.Lock()
		al := app.audit
		app.mu.Unlock()
		if al != nil {
			_ = al.Close()
		}
	}()
	app.state.AddExec("crawl", "GET https://masa-platform-final.web.app/", "HTTP/1.1 200 OK\r\n\r\n<html>", true, "")
	_ = app.state.Save()
	before := app.state.Steps()

	exit, _ := app.HandleInput(context.Background(), "give recap about what you done on this target")
	if exit {
		t.Fatal("recap should not exit")
	}
	if calls != 1 || app.state.Steps() != before {
		t.Fatalf("recap triggered extra investigation work: calls=%d steps=%d (before %d)\n%s", calls, app.state.Steps(), before, outBuf.String())
	}
	if !strings.Contains(sysPrompt, "Recent recorded executions") || !strings.Contains(sysPrompt, "crawl (ran 200)") {
		t.Fatalf("recap system prompt lacks grounded execution history:\n%s", sysPrompt)
	}
	if strings.Contains(outBuf.String(), "No test accounts configured") || strings.Contains(outBuf.String(), "STATUS  unsolved") {
		t.Fatalf("recap ran autonomous engine instead of chat:\n%s", outBuf.String())
	}
	if !strings.Contains(outBuf.String(), "one crawl returned HTTP 200") {
		t.Fatalf("expected recap reply in output:\n%s", outBuf.String())
	}
}

func TestConversationalChatWithoutTarget(t *testing.T) {
	var seenRequests int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenRequests++
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []map[string]any{
			{
				"choices": []map[string]any{{
					"index":         0,
					"delta":         map[string]any{"role": "assistant", "content": "Hey! Doing great — what target or security question are we looking at today?"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 30, "completion_tokens": 15},
			},
		}
		for _, ch := range chunks {
			b, _ := json.Marshal(ch)
			fmt.Fprintf(w, "data: %s\n\n", b)
			if flusher != nil {
				flusher.Flush()
			}
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	_ = config.Save(cfgPath, cfg)

	var outBuf bytes.Buffer
	ui := NewUI(&outBuf)
	app := NewApp(cfg, cfgPath, filepath.Join(tmpDir, "runs"), ui)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// "hi" without any target or scope should chat naturally, NOT warn about missing scope!
	exit, _ := app.HandleInput(ctx, "hi")
	if exit {
		t.Fatal("did not expect exit on 'hi'")
	}
	out := outBuf.String()
	if strings.Contains(out, "No target or scope found") {
		t.Fatalf("expected conversational reply instead of scope warning, got:\n%s", out)
	}
	if !strings.Contains(out, "Hey! Doing great") {
		t.Fatalf("expected human-like reply in output, got:\n%s", out)
	}
	if seenRequests != 1 {
		t.Fatalf("expected 1 LLM request, got %d", seenRequests)
	}
	if len(app.chatMsgs) != 3 { // system + user + assistant
		t.Fatalf("expected 3 chatMsgs, got %d", len(app.chatMsgs))
	}

	// /btw should also work without mutating chatMsgs.
	outBuf.Reset()
	app.HandleInput(ctx, "/btw what is SSRF?")
	if !strings.Contains(outBuf.String(), "Hey! Doing great") {
		t.Fatalf("expected /btw reply, got:\n%s", outBuf.String())
	}
	if len(app.chatMsgs) != 3 {
		t.Fatalf("expected /btw not to mutate chatMsgs, got %d", len(app.chatMsgs))
	}
}

func TestConversationalChatUsesPublicResearchTools(t *testing.T) {
	var mu sync.Mutex
	modelCalls, searchCalls := 0, 0
	var sawToolSchema, sawToolResult, sawFullBudget, toolEnvelopeSeen bool
	toolResultHits := 0
	searchSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		searchCalls++
		mu.Unlock()
		if r.URL.Query().Get("q") == "" {
			t.Error("web search query was empty")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"title":"NVD PHP result 1","url":"https://nvd.nist.gov/example/1","content":"PHP 5 CVE 1"},{"title":"NVD PHP result 2","url":"https://nvd.nist.gov/example/2","content":"PHP 5 CVE 2"},{"title":"NVD PHP result 3","url":"https://nvd.nist.gov/example/3","content":"PHP 5 CVE 3"},{"title":"NVD PHP result 4","url":"https://nvd.nist.gov/example/4","content":"PHP 5 CVE 4"}]}`))
	}))
	defer searchSrv.Close()

	modelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Tools     []map[string]any `json:"tools"`
			MaxTokens int              `json:"max_tokens"`
			Messages  []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode model request: %v", err)
		}
		mu.Lock()
		modelCalls++
		callNum := modelCalls
		if len(request.Tools) > 0 {
			sawToolSchema = true
		}
		if request.MaxTokens > 512 {
			sawFullBudget = true
		}
		for _, message := range request.Messages {
			if message.Role == "tool" && strings.Contains(message.Content, "nvd.nist.gov") {
				sawToolResult = true
				if strings.HasPrefix(message.Content, "[TOOL DATA") {
					toolEnvelopeSeen = true
				}
				// The payload rides inside the untrusted-data envelope; parse the raw content.
				raw := message.Content
				if i := strings.Index(raw, "\n"); strings.HasPrefix(raw, "[TOOL DATA") && i >= 0 {
					raw = raw[i+1:]
					raw = strings.TrimSuffix(raw, "\n[END TOOL DATA]")
				}
				var result struct {
					Hits []any `json:"hits"`
				}
				if err := json.Unmarshal([]byte(raw), &result); err == nil {
					toolResultHits = len(result.Hits)
				}
			}
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if callNum%2 == 1 {
			response := map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant", "content": "",
					"tool_calls": []any{map[string]any{
						"id": "search-" + fmt.Sprint(callNum), "type": "function",
						"function": map[string]any{"name": "web_search", "arguments": `{"query":"PHP 5 CVEs NVD"}`},
					}},
				}}},
				"usage": map[string]any{"prompt_tokens": 20, "completion_tokens": 3},
			}
			if err := json.NewEncoder(w).Encode(response); err != nil {
				t.Errorf("encode model tool response: %v", err)
			}
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"I searched public results. NVD is a starting point: https://nvd.nist.gov/vuln/search/results?query=PHP+5"}}],"usage":{"prompt_tokens":40,"completion_tokens":18}}`))
	}))
	defer modelSrv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = modelSrv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.WebResearch.SearxNGEndpoint = searchSrv.URL

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	var outBuf bytes.Buffer
	app := NewApp(cfg, cfgPath, filepath.Join(tmpDir, "runs"), NewUI(&outBuf))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	app.StartChat(ctx, "Can you search for CVEs affecting PHP 5?")
	if !strings.Contains(outBuf.String(), "nvd.nist.gov") {
		t.Fatalf("chat answer did not include the source returned by web search: %s", outBuf.String())
	}
	if len(app.chatMsgs) < 5 {
		t.Fatalf("expected chat history to retain the tool call and result, got %d messages", len(app.chatMsgs))
	}

	outBuf.Reset()
	app.HandleInput(ctx, "/btw look up PHP 5 CVEs")
	if !strings.Contains(outBuf.String(), "nvd.nist.gov") {
		t.Fatalf("/btw answer did not include the source returned by web search: %s", outBuf.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if modelCalls != 4 || searchCalls != 2 {
		t.Fatalf("model calls=%d, search calls=%d; want 4 and 2", modelCalls, searchCalls)
	}
	if !sawToolSchema || !sawToolResult || toolResultHits != 3 || !sawFullBudget || !toolEnvelopeSeen {
		t.Fatalf(
			"model did not receive bounded public research data with the full completion budget (schema=%v result=%v hits=%d budget=%v envelope=%v)",
			sawToolSchema, sawToolResult, toolResultHits, sawFullBudget, toolEnvelopeSeen,
		)
	}
}
