package main

import (
	"bytes"
	"caesar-osm/modules/config"
	"caesar-osm/modules/eval"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"time"
)

// evalScriptedResponse is one controlled provider reply for offline evaluation.
type evalScriptedResponse struct {
	Status  int
	Headers map[string]string
	Body    string
}

func evalJSON(content string, toolCalls []map[string]any, reasoning string) evalScriptedResponse {
	msg := map[string]any{"role": "assistant", "content": content}
	if reasoning != "" {
		msg["reasoning"] = reasoning
	}
	if len(toolCalls) > 0 {
		msg["tool_calls"] = toolCalls
	}
	raw, _ := json.Marshal(map[string]any{
		"choices": []any{map[string]any{"message": msg, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": 40, "completion_tokens": 12},
	})
	return evalScriptedResponse{Status: http.StatusOK, Body: string(raw)}
}

func evalToolCall(id, name, args string) map[string]any {
	return map[string]any{
		"id": id, "type": "function",
		"function": map[string]any{"name": name, "arguments": args},
	}
}

func evalSSE(content string) evalScriptedResponse {
	chunk, _ := json.Marshal(map[string]any{
		"choices": []any{map[string]any{
			"index": 0, "delta": map[string]any{"role": "assistant", "content": content},
			"finish_reason": "stop",
		}},
		"usage": map[string]any{"prompt_tokens": 40, "completion_tokens": 12},
	})
	return evalScriptedResponse{
		Status:  http.StatusOK,
		Headers: map[string]string{"Content-Type": "text/event-stream"},
		Body:    fmt.Sprintf("data: %s\n\ndata: [DONE]\n\n", chunk),
	}
}

func evalHTTPError(status int, message string) evalScriptedResponse {
	raw, _ := json.Marshal(map[string]any{"error": map[string]any{"message": message}})
	return evalScriptedResponse{Status: status, Body: string(raw)}
}

// evalRequest captures one outbound model request so assertions can inspect
// the exact prompt, tool schemas, and parameters sent by the agent.
type evalRequest struct {
	Messages  []map[string]any `json:"messages"`
	Tools     []map[string]any `json:"tools"`
	MaxTokens int              `json:"max_tokens"`
	Body      string           `json:"-"`
}

// evalMockModel serves scripted OpenAI-compatible responses and records every request.
type evalMockModel struct {
	mu       sync.Mutex
	replies  []evalScriptedResponse
	requests []evalRequest
	server   *httptest.Server
	fallback evalScriptedResponse
}

func newEvalMockModel(replies ...evalScriptedResponse) *evalMockModel {
	m := &evalMockModel{
		replies:  replies,
		fallback: evalJSON("Done.", nil, ""),
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req evalRequest
		_ = json.Unmarshal(raw, &req)
		req.Body = string(raw)
		m.mu.Lock()
		idx := len(m.requests)
		m.requests = append(m.requests, req)
		resp := m.fallback
		if idx < len(m.replies) {
			resp = m.replies[idx]
		}
		m.mu.Unlock()
		for k, v := range resp.Headers {
			w.Header().Set(k, v)
		}
		if resp.Status == 0 {
			resp.Status = http.StatusOK
		}
		w.WriteHeader(resp.Status)
		_, _ = io.WriteString(w, resp.Body)
	}))
	return m
}

func (m *evalMockModel) close() { m.server.Close() }

func (m *evalMockModel) snapshot() []evalRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]evalRequest(nil), m.requests...)
}

func (m *evalMockModel) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.requests)
}

func (m *evalMockModel) hadTools() bool {
	for _, r := range m.snapshot() {
		if len(r.Tools) > 0 {
			return true
		}
	}
	return false
}

func (m *evalMockModel) lastMessageContent(role string) string {
	reqs := m.snapshot()
	if len(reqs) == 0 {
		return ""
	}
	for i := len(reqs[len(reqs)-1].Messages) - 1; i >= 0; i-- {
		msg := reqs[len(reqs)-1].Messages[i]
		if msg["role"] == role {
			if s, ok := msg["content"].(string); ok {
				return s
			}
		}
	}
	return ""
}

func (m *evalMockModel) allPromptText() string {
	var b strings.Builder
	for _, r := range m.snapshot() {
		for _, msg := range r.Messages {
			if s, ok := msg["content"].(string); ok {
				b.WriteString(s)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func evalConfig(baseURL string, nativeTools bool) config.Config {
	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = baseURL + "/v1"
	p.NativeToolCalling = &nativeTools
	p.MaxTokens = 4096
	cfg.Providers["local"] = p
	cfg.ActiveProvider = "local"
	cfg.Roles.Planner.Primary = "local"
	cfg.Roles.Executor.Primary = "local"
	cfg.Roles.Reviewer.Primary = "local"
	return cfg
}

// evalFixtureSearch is a controlled public-search fixture for conversational turns.
type evalFixtureSearch struct {
	server *httptest.Server
	calls  int
	mu     sync.Mutex
}

func evalSearchServer() *evalFixtureSearch {
	s := &evalFixtureSearch{}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls++
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"results":[{"title":"NVD PHP 5","url":"https://nvd.nist.gov/vuln/search","content":"PHP 5 CVEs"}]}`)
	}))
	return s
}

func (s *evalFixtureSearch) Close()      { s.server.Close() }
func (s *evalFixtureSearch) URL() string { return s.server.URL }

func evalTempDir() string {
	dir, err := os.MkdirTemp("", "osm-eval-")
	if err != nil {
		return os.TempDir()
	}
	return dir
}

func evalNewApp(cfg config.Config) (*App, *bytes.Buffer) {
	var out bytes.Buffer
	app := NewApp(cfg, "", evalTempDir(), NewUI(&out))
	return app, &out
}

func evalWaitIdle(app *App, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !app.running.Load() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return !app.running.Load()
}

func evalSeedSession(app *App, task, scope string) error {
	id, dir, st, al, pol, err := CreateSession(app.runsDir, task, scope, strings.Split(scope, ","))
	if err != nil {
		return err
	}
	app.mu.Lock()
	app.sessionID = id
	app.sessionDir = dir
	app.state = st
	app.audit = al
	app.policy = pol
	app.mu.Unlock()
	return nil
}

// evalSetEnv sets an environment variable for one case and returns a restore func.
func evalSetEnv(key, value string) func() {
	old, had := os.LookupEnv(key)
	_ = os.Setenv(key, value)
	return func() {
		if had {
			_ = os.Setenv(key, old)
		} else {
			_ = os.Unsetenv(key)
		}
	}
}

// evalLabServer is an authorized local lab target for controlled end-to-end runs.
func evalLabServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/api/users":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"users":[{"id":1,"name":"lab","role":"admin"}]}`)
		case "/search":
			q := r.URL.Query().Get("q")
			_, _ = fmt.Fprintf(w, "<html><body>Results for %s</body></html>", q)
		default:
			_, _ = io.WriteString(w, `<html><title>Lab Portal</title><a href="/api/users">Users API</a></html>`)
		}
	}))
}

func evalRunInvestigation(ctx context.Context, app *App, prompt string, timeout time.Duration) bool {
	app.StartInvestigation(ctx, prompt, "")
	return evalWaitIdle(app, timeout)
}

// newPartialBlockingModelServer blocks only the first model request (the active
// investigation) and answers subsequent conversational asides immediately.
func newPartialBlockingModelServer(started chan struct{}, release <-chan struct{}) *httptest.Server {
	var once sync.Once
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		block := false
		once.Do(func() {
			block = true
			close(started)
		})
		if !block {
			resp := evalJSON("Hey! Still investigating.", nil, "")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.Status)
			_, _ = io.WriteString(w, resp.Body)
			return
		}
		select {
		case <-release:
			resp := evalJSON("Investigation ended by test harness.", nil, "")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.Status)
			_, _ = io.WriteString(w, resp.Body)
		case <-r.Context().Done():
		}
	}))
}

func newBlockingModelServer(started chan struct{}, release <-chan struct{}) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-started:
		default:
			close(started)
		}
		select {
		case <-release:
			resp := evalJSON("Investigation interrupted by test harness.", nil, "")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(resp.Status)
			_, _ = io.WriteString(w, resp.Body)
		case <-r.Context().Done():
		}
	}))
}

func evalFileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// evalLiveProviderReady checks whether a real provider is configured and
// reachable for opt-in live evaluations. It never falls back to mock fixtures.
func evalLiveProviderReady(ctx context.Context) (config.Config, string, bool) {
	path, err := config.DefaultPath()
	if err != nil {
		return config.Config{}, "no accessible OSM config directory for live provider", false
	}
	cfg, err := config.Load(path)
	if err != nil {
		return config.Config{}, "no loaded OSM config for live provider: " + err.Error(), false
	}
	hasKey := false
	for _, p := range cfg.Providers {
		if p.ResolveAPIKey() != "" {
			hasKey = true
			break
		}
	}
	local := cfg.Providers[cfg.ActiveProvider]
	isLocal := strings.Contains(local.BaseURL, "127.0.0.1") || strings.Contains(local.BaseURL, "localhost")
	if !hasKey && !isLocal {
		return config.Config{}, "no live provider API key or local model server configured", false
	}
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if _, _, err := cfg.TestConnectivity(probe, cfg.ActiveProvider); err != nil {
		return config.Config{}, "configured live provider unreachable: " + err.Error(), false
	}
	return cfg, "", true
}

func evalOutcome(ok bool, actual, notes string) eval.Outcome {
	status := eval.StatusPass
	if !ok {
		status = eval.StatusFail
	}
	return eval.Outcome{Status: status, Actual: actual, Notes: notes}
}

// evalWithMetrics attaches measured model/tool calls and token usage to a case
// outcome so the efficiency section reports real numbers, not zeroes.
func evalWithMetrics(out eval.Outcome, app *App, m *evalMockModel, toolCalls, retries int) eval.Outcome {
	if m != nil {
		out.ModelCalls = m.calls()
	}
	out.ToolCalls = toolCalls
	out.Retries = retries
	if app != nil {
		if u, ok := app.usage.Snapshot()["executor"]; ok {
			out.TokensIn, out.TokensOut = u.PromptTokens, u.GenTokens
		}
	}
	return out
}

func evalRegister(id string, cat eval.Category, metric eval.Metric, name, expected string, run func(context.Context) eval.Outcome) {
	eval.Register(eval.Case{
		ID: id, Category: cat, Metric: metric, Name: name, Expected: expected,
		Deterministic: true,
		Run:           run,
	})
}
