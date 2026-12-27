// Package model is the client for any OpenAI-compatible chat endpoint: a local llama.cpp llama-server (started
// with --jinja, so the GGUF's own chat template renders the tools and parses tool calls), or a hosted API
// (OpenAI, OpenRouter, Claude's OpenAI-compatible endpoint, ...) when a key is set.
package model

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const toolReply = `{"choices":[{"message":{"role":"assistant","content":"","reasoning_content":"look at files",
	"tool_calls":[{"id":"c1","type":"function","function":{"name":"run_shell","arguments":"{\"command\":\"ls\"}"}}]}}],
	"usage":{"prompt_tokens":120,"completion_tokens":30}}`

var tools = json.RawMessage(`[{"type":"function","function":{"name":"run_shell"}}]`)
var params = Params{Temperature: 0.6, TopP: 0.95, TopK: 20, MaxTokens: 2048, Effort: "high"}

func TestNormalizeEffort(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"", "high", true}, {"on", "high", true}, {"ON", "high", true}, {"1", "high", true},
		{"off", "off", true}, {"False", "off", true}, {"none", "off", true},
		{"low", "low", true}, {"MEDIUM", "medium", true}, {"high", "high", true}, {"xhigh", "xhigh", true},
		{"ultra", "", false}, {"2", "", false},
	} {
		eff, ok := NormalizeEffort(tc.in)
		if eff != tc.want || ok != tc.ok {
			t.Errorf("NormalizeEffort(%q) = %q,%v; want %q,%v", tc.in, eff, ok, tc.want, tc.ok)
		}
	}
}

func TestLocalServerGetsTunedSampling(t *testing.T) {
	var got map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path %s", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(toolReply))
	}))
	defer srv.Close()

	rep, err := (&Client{URL: srv.URL + "/v1"}).Chat(context.Background(), []Msg{{Role: "user", Content: "hi"}}, tools, params)
	if err != nil {
		t.Fatal(err)
	}
	if auth != "" {
		t.Errorf("no key set, but sent Authorization %q", auth)
	}
	if got["max_tokens"].(float64) != 2048 || got["top_k"].(float64) != 20 || got["min_p"].(float64) != 0 || got["temperature"].(float64) != 0.6 {
		t.Errorf("sampling params not sent: %v", got)
	}
	ctk := got["chat_template_kwargs"].(map[string]any)
	if ctk["enable_thinking"] != true {
		t.Errorf("enable_thinking not sent: %v", ctk)
	}
	if ctk["thinking_budget_tokens"].(float64) != 2048 { // high is 16384, clamped to the reply limit
		t.Errorf("thinking budget not clamped to MaxTokens: %v", ctk)
	}
	if got["reasoning_effort"] != "high" {
		t.Errorf("reasoning_effort not sent: %v", got)
	}
	if len(got["tools"].([]any)) != 1 || got["messages"].([]any)[0].(map[string]any)["content"] != "hi" {
		t.Errorf("tools/messages not sent: %v", got)
	}
	m := rep.Msg
	if m.Reasoning != "look at files" || len(m.ToolCalls) != 1 || m.ToolCalls[0].Function.Name != "run_shell" ||
		m.ToolCalls[0].Function.Arguments != `{"command":"ls"}` || rep.PromptTokens != 120 || rep.GenTokens != 30 {
		t.Errorf("reply not decoded: %+v", rep)
	}
}

// fakeAPI behaves like the hosted providers: a key is required, a model name is required, OpenAI rejects
// fields it doesn't know, and Claude (4.7+) rejects temperature/top_p.
func fakeAPI(t *testing.T) *httptest.Server {
	known := map[string]bool{"model": true, "messages": true, "tools": true, "max_completion_tokens": true, "reasoning_effort": true}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			http.Error(w, `{"error":"invalid api key"}`, 401)
			return
		}
		var req map[string]any
		json.NewDecoder(r.Body).Decode(&req)
		for k := range req {
			if !known[k] {
				http.Error(w, `{"error":"Unrecognized request argument supplied: `+k+`"}`, 400)
				return
			}
		}
		if req["model"] != "some-api-model" {
			http.Error(w, `{"error":"model required"}`, 400)
			return
		}
		w.Write([]byte(toolReply))
	}))
}

// hostedAPI gets only portable fields
func TestHostedAPIGetsOnlyPortableFields(t *testing.T) {
	srv := fakeAPI(t)
	defer srv.Close()
	c := &Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "some-api-model"}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "hi"}}, tools, params)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Msg.ToolCalls) != 1 {
		t.Fatalf("reply not decoded: %+v", rep)
	}
	if _, err := (&Client{URL: srv.URL + "/v1", Model: "some-api-model"}).Chat(context.Background(),
		[]Msg{{Role: "user", Content: "hi"}}, tools, params); err == nil {
		t.Fatal("want an error without the key (HTTP 401)")
	}
}

func TestChatHTTPErrorIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"context exceeded"}`, 400)
	}))
	defer srv.Close()
	_, err := (&Client{URL: srv.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
	if err == nil {
		t.Fatal("want error on HTTP 400")
	}
}

func TestHTTP413ReducesCompletionBudgetAndRetries(t *testing.T) {
	var asked []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		asked = append(asked, int(req["max_completion_tokens"].(float64)))
		if len(asked) == 1 {
			http.Error(w, `{"error":{"message":"Request too large for current tokens per minute limit"}}`, http.StatusRequestEntityTooLarge)
			return
		}
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()
	c := &Client{URL: srv.URL, Key: "sk-test", Model: "some-api-model"}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "fixture"}}, nil, Params{MaxTokens: 2048})
	if err != nil || rep.Msg.Content != "ok" {
		t.Fatalf("reply=%+v err=%v", rep, err)
	}
	if len(asked) != 2 || asked[0] != 2048 || asked[1] != 1024 {
		t.Fatalf("completion budgets sent: %v", asked)
	}
}

func TestHostedRequestMasksSecrets(t *testing.T) {
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
	}))
	defer srv.Close()
	out := "AKIAABCDEFGHIJKLMNOP sk-ant-abcdefghijklmnopqrstuvwxyz0123 ghp_abcdefghijklmnopqrstuvwxyz0123456789 my-own-key-123 " +
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA\n-----END OPENSSH PRIVATE KEY----- flag{keep_this-one}"
	msgs := []Msg{{Role: "user", Content: "q"}, {Role: "tool", Content: out}}
	for _, key := range []string{"my-own-key-123", ""} {
		body = ""
		if _, err := (&Client{URL: srv.URL, Key: key, Mask: []string{"my-own-key-123"}}).Chat(context.Background(), msgs, nil, Params{}); err != nil {
			t.Fatal(err)
		}
		masked := strings.Count(body, "[masked]")
		if key != "" && (masked != 5 || !strings.Contains(body, "flag{keep_this-one}") || strings.Contains(body, "b3BlbnNzaA")) {
			t.Fatalf("hosted request not masked right (%d masks): %s", masked, body)
		}
		if key == "" && masked != 0 {
			t.Fatalf("a local server got masked text: %s", body)
		}
	}
	if msgs[1].Content != out {
		t.Fatal("the caller's messages were changed")
	}
}

func TestFinishReasonLengthMeansCut(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"half an ans"},"finish_reason":"length"}]}`))
	}))
	defer plain.Close()
	if rep, err := (&Client{URL: plain.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{}); err != nil || !rep.Cut {
		t.Fatalf("plain: %+v %v", rep, err)
	}
	sse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"half\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n")
	}))
	defer sse.Close()
	if rep, err := (&Client{URL: sse.URL, Stream: func(bool, string) {}}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{}); err != nil || !rep.Cut {
		t.Fatalf("stream: %+v %v", rep, err)
	}
}

func TestHostedRequestMasksToolArguments(t *testing.T) {
	var body []byte
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { body, _ = io.ReadAll(r.Body) }))
	defer s.Close()
	call := func(args string) ToolCall {
		c := ToolCall{ID: "1", Type: "function"}
		c.Function.Name, c.Function.Arguments = "run_shell", args
		return c
	}
	aws, pem := `{"command":"use AKIAABCDEFGHIJKLMNOP"}`, `{"command":"echo -----BEGIN RSA PRIVATE KEY-----MIIabc"}`
	msgs := []Msg{{Role: "assistant", ToolCalls: []ToolCall{call(aws), call(pem)}}}
	(&Client{URL: s.URL, Key: "a-long-enough-key"}).Chat(context.Background(), msgs, nil, Params{})
	if strings.Contains(string(body), "AKIA") || strings.Contains(string(body), "MIIabc") {
		t.Fatalf("a key went out: %s", body)
	}
	var sent struct{ Messages []Msg }
	json.Unmarshal(body, &sent)
	for _, c := range sent.Messages[0].ToolCalls {
		if !json.Valid([]byte(c.Function.Arguments)) {
			t.Fatalf("arguments no longer JSON: %s", c.Function.Arguments)
		}
	}
	if msgs[0].ToolCalls[0].Function.Arguments != aws {
		t.Fatal("the caller's messages changed")
	}
}

// A rate-limited or busy server is asked again, after the time it names; a used-up quota and other errors aren't.
func TestBusyServerIsAskedAgain(t *testing.T) {
	old := busyWait
	busyWait = time.Millisecond
	defer func() { busyWait = old }()
	for _, c := range []struct {
		codes []int // then 200
		after string
		asked int
		ok    bool
	}{
		{[]int{429, 503, 529}, "", 4, true},
		{[]int{429}, "0", 2, true},
		{[]int{429}, "86400", 1, false},
		{[]int{400}, "", 1, false},
		{[]int{429, 429, 429, 429, 429, 429, 429, 429, 429, 429}, "", busyTries + 1, false},
	} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if n++; !strings.Contains(string(b), "hello") {
				t.Error("asked again without the request's body")
			}
			if n <= len(c.codes) {
				if c.after != "" {
					w.Header().Set("Retry-After", c.after)
				}
				w.WriteHeader(c.codes[n-1])
				return
			}
			w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hi"}}]}`))
		}))
		rep, err := (&Client{URL: srv.URL}).Chat(context.Background(), []Msg{{Role: "user", Content: "hello"}}, nil, Params{})
		srv.Close()
		if n != c.asked || (err == nil) != c.ok || c.ok && rep.Msg.Content != "hi" {
			t.Errorf("%v: asked %d times, %v", c, n, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer srv.Close()
	busyWait = 10 * time.Second // Esc does not wait for it
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (&Client{URL: srv.URL}).Chat(ctx, []Msg{{Role: "user", Content: "hello"}}, nil, Params{}); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

// A server that worked and then goes down, also in the middle of a reply, is waited for; one that never answered isn't.
func TestRestartedServerIsWaitedFor(t *testing.T) {
	old := busyWait
	busyWait = 20 * time.Millisecond
	defer func() { busyWait = old }()
	ask := func(url string) (Reply, error) {
		return (&Client{URL: url, Stream: func(bool, string) {}}).Chat(context.Background(), []Msg{{Role: "user", Content: "hello"}}, nil, Params{})
	}
	n := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if n++; n == 2 || n > 3 { // dies while it writes
			io.WriteString(w, `data: {"choices":[{"delta":{"content":"ha"}}]}`+"\n\n")
			return
		}
		io.WriteString(w, `data: {"choices":[{"delta":{"content":"whole"},"finish_reason":"stop"}]}`+"\n\n")
	})
	srv := httptest.NewServer(h)
	addr := srv.Listener.Addr().String()
	for i := 1; i <= 2; i++ {
		if rep, err := ask(srv.URL); err != nil || rep.Msg.Content != "whole" {
			t.Fatalf("%d: %+v, %v", i, rep, err)
		}
	}
	srv.Close()
	n = 0
	go func() {
		time.Sleep(60 * time.Millisecond)
		l, err := net.Listen("tcp", addr)
		if err != nil {
			t.Error(err)
			return
		}
		go http.Serve(l, h)
	}()
	if rep, err := ask("http://" + addr); err != nil || rep.Msg.Content != "whole" {
		t.Fatalf("after a restart: %+v, %v", rep, err)
	}
	n = 3 // every reply is cut now: given up after 3, each costs a whole reply
	if _, err := ask("http://" + addr); err == nil || n != 6 {
		t.Fatalf("cut every time: %v after %d", err, n-3)
	}
	start := time.Now()
	if _, err := ask("http://127.0.0.1:1"); err == nil || time.Since(start) > time.Second {
		t.Fatalf("never up: %v after %v", err, time.Since(start))
	}
}
