package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/config"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/execution"
	"caesar-osm/modules/tools"
)

func TestExtractTargetsFromPrompt(t *testing.T) {
	scopeStr, assets := ExtractTargetsFromPrompt("Investigate https://app.example.com:8443/api and 10.10.0.0/24, also check notes.md")
	if !strings.Contains(scopeStr, "app.example.com") {
		t.Fatalf("expected app.example.com in scope, got %q", scopeStr)
	}
	if !strings.Contains(scopeStr, "10.10.0.0/24") {
		t.Fatalf("expected CIDR in scope, got %q", scopeStr)
	}
	if strings.Contains(scopeStr, "notes.md") {
		t.Fatalf("did not expect notes.md in scope, got %q", scopeStr)
	}
	if len(assets) < 2 {
		t.Fatalf("expected at least 2 assets, got %v", assets)
	}
}

func TestEffectiveTargetRequestRateIsBoundedByDefault(t *testing.T) {
	if got := effectiveTargetRequestRate(0); got != defaultTargetRequestRate || got <= 0 {
		t.Fatalf("unset target request rate = %d, want positive default %d", got, defaultTargetRequestRate)
	}
	if got := effectiveTargetRequestRate(3); got != 3 {
		t.Fatalf("explicit target request rate = %d, want configured rate 3", got)
	}
}

func TestSessionLifecycleAndCrashRecovery(t *testing.T) {
	runsDir := t.TempDir()
	id, _, st, al, pol, err := CreateSession(runsDir, "Investigate example.com", "example.com", []string{"example.com"})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	defer al.Close()

	if pol.Scope().String() != "example.com" {
		t.Fatalf("unexpected scope: %q", pol.Scope().String())
	}

	st.SetPendingDestructive("http_request", "POST https://example.com/delete", "example.com")
	if err := st.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	sessions, err := ListSessions(runsDir)
	if err != nil {
		t.Fatalf("ListSessions failed: %v", err)
	}
	if len(sessions) != 1 || sessions[0].ID != id {
		t.Fatalf("expected 1 session %s, got %+v", id, sessions)
	}
	if sessions[0].PendingDestructive == nil || sessions[0].PendingDestructive.Tool != "http_request" {
		t.Fatalf("expected PendingDestructive to be persisted, got %+v", sessions[0].PendingDestructive)
	}

	_, _, loaded, al2, _, err := OpenSession(runsDir, id)
	if err != nil {
		t.Fatalf("OpenSession failed: %v", err)
	}
	defer al2.Close()
	if loaded.PendingDestructive() == nil {
		t.Fatal("expected PendingDestructive on reopened session")
	}
}

func TestOpenSessionRejectsTamperedExecutionJournal(t *testing.T) {
	runsDir := t.TempDir()
	id, dir, _, al, _, err := CreateSession(runsDir, "local fixture", "127.0.0.1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := execution.NewFileJournal(filepath.Join(dir, "execution-journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(context.Background(), execution.Job{ID: "job-1", Tool: "fixture", Worker: "fixture"}, execution.Created, time.Now()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "execution-journal.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`"tool":"fixture"`), []byte(`"tool":"tampered"`), 1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, _, err := OpenSession(runsDir, id); err == nil || !strings.Contains(err.Error(), "invalid execution journal") {
		t.Fatalf("OpenSession error = %v, want journal integrity failure", err)
	}
}

func TestOpenSessionReconcilesInterruptedExecution(t *testing.T) {
	runsDir := t.TempDir()
	id, dir, _, al, _, err := CreateSession(runsDir, "local fixture", "127.0.0.1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := al.Close(); err != nil {
		t.Fatal(err)
	}
	journal, err := execution.NewFileJournal(filepath.Join(dir, "execution-journal.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	job := execution.Job{ID: "fixture-job", Tool: "http_request", Worker: "bwrap", Input: "GET http://127.0.0.1/"}
	if err := journal.Transition(context.Background(), job, execution.Created, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := journal.Transition(context.Background(), job, execution.Running, time.Now()); err != nil {
		t.Fatal(err)
	}
	_, _, state, resumedAudit, _, err := OpenSession(runsDir, id)
	if err != nil {
		t.Fatal(err)
	}
	defer resumedAudit.Close()
	if state.Status() != "incomplete" {
		t.Fatalf("resume status = %q, want incomplete", state.Status())
	}
	failed := state.Failed()
	if len(failed) != 1 || failed[0].Reason != "interrupted_execution: result unknown; inspect process state before retry" {
		t.Fatalf("interrupted action not recorded: %+v", failed)
	}
	loaded, err := blackboard.Load(filepath.Join(dir, "state.json"))
	if err != nil || loaded.Status() != "incomplete" {
		t.Fatalf("reconciled state was not persisted: status=%v err=%v", loaded, err)
	}
	auditBytes, err := os.ReadFile(filepath.Join(dir, "audit.jsonl"))
	if err != nil || !strings.Contains(string(auditBytes), `"kind":"resume_reconciliation"`) || !strings.Contains(string(auditBytes), `"decision":"interrupted_result_unknown"`) {
		t.Fatalf("resume reconciliation was not audited: err=%v log=%s", err, auditBytes)
	}
	_, _, stateAgain, auditAgain, _, err := OpenSession(runsDir, id)
	if err != nil {
		t.Fatal(err)
	}
	defer auditAgain.Close()
	if got := len(stateAgain.Failed()); got != 1 {
		t.Fatalf("reopening duplicated interrupted-job record: %d failures", got)
	}
}

func TestEventBusStreamingConcurrencyAndNeverDropsCritical(t *testing.T) {
	bus := NewEventBus()
	var buf bytes.Buffer
	ui := NewUI(&buf)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bus.StartDispatcher(ctx, ui.HandleEvent)

	// Simulate concurrent live tool writers + high-volume output.
	live := bus.LiveToolFactory()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			w := live(tools.Call{Name: "run_shell", Args: fmt.Sprintf(`{"command":"echo worker-%d"}`, idx)})
			for j := 0; j < 200; j++ {
				_, _ = fmt.Fprintf(w, "line %d from worker %d\n", j, idx)
			}
			_ = w.Close()
		}(i)
	}
	wg.Wait()

	// Emit critical verdict event and ensure it is never dropped.
	bus.EmitCritical(UIEvent{
		Kind: EvVerdict,
		Verdict: evidence.Verdict{
			Claim:  "XSS in /search",
			OK:     true,
			ExecID: "exec-0001",
		},
	})

	// Test LLM streamer never leaks private chain-of-thought.
	streamer := bus.ModelStreamer()
	streamer(true, "SECRET_CHAIN_OF_THOUGHT_DO_NOT_PRINT")
	streamer(false, "Public streamed answer.")
	bus.EmitCritical(UIEvent{Kind: EvAnswer, Text: "Public streamed answer."})

	bus.Close()
	out := buf.String()
	if !strings.Contains(out, "EVIDENCE ACCEPTED") {
		t.Fatalf("expected critical verdict in output, got:\n%s", out)
	}
	if strings.Contains(out, "SECRET_CHAIN_OF_THOUGHT_DO_NOT_PRINT") {
		t.Fatalf("private chain-of-thought leaked into terminal output!")
	}
	if !strings.Contains(out, "Public streamed answer.") {
		t.Fatalf("expected streamed LLM answer in output, got:\n%s", out)
	}
}

func TestUIProviderMasking(t *testing.T) {
	t.Setenv("OSM_TEST_MASK_KEY", "sk-supersecretkey-999999999")
	cfg := config.DefaultConfig()
	p := cfg.Providers["openai"]
	p.APIKeyEnv = "OSM_TEST_MASK_KEY"
	cfg.Providers["openai"] = p

	var buf bytes.Buffer
	ui := NewUI(&buf)
	ui.PrintProviders(cfg)
	if strings.Contains(buf.String(), "999999999") {
		t.Fatalf("PrintProviders exposed API key in output!")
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
	if !strings.Contains(outBuf.String(), "Investigation complete for example.com.") {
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
	got := pathDirectories(strings.Join([]string{bin, outside, filepath.Join(base, "missing"), bin}, string(os.PathListSeparator)))
	if len(got) != 2 || got[0] != bin || got[1] != outside {
		t.Fatalf("pathDirectories() = %#v, want %q and %q", got, bin, outside)
	}
}

func TestInvestigationAttemptsRetryOnlyForCTF(t *testing.T) {
	if got := investigationAttempts(false); got != 1 {
		t.Fatalf("ordinary investigation attempts = %d, want 1", got)
	}
	if got := investigationAttempts(true); got != 2 {
		t.Fatalf("CTF investigation attempts = %d, want 2", got)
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
	var sawToolSchema, sawToolResult, sawSmallBudget bool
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
		if request.MaxTokens > 0 && request.MaxTokens <= 512 {
			sawSmallBudget = true
		}
		for _, message := range request.Messages {
			if message.Role == "tool" && strings.Contains(message.Content, "nvd.nist.gov") {
				sawToolResult = true
				var result struct {
					Hits []any `json:"hits"`
				}
				if err := json.Unmarshal([]byte(message.Content), &result); err == nil {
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
	if !sawToolSchema || !sawToolResult || toolResultHits != 3 || !sawSmallBudget {
		t.Fatalf("model did not receive bounded public research data (schema=%v result=%v hits=%d budget=%v)", sawToolSchema, sawToolResult, toolResultHits, sawSmallBudget)
	}
}

func TestNewSlashCommands(t *testing.T) {
	cfg := config.DefaultConfig()
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	_ = config.Save(cfgPath, cfg)

	var outBuf bytes.Buffer
	ui := NewUI(&outBuf)
	app := NewApp(cfg, cfgPath, filepath.Join(tmpDir, "runs"), ui)
	ctx := context.Background()

	cmds := []string{
		"/think medium",
		"/steps 25",
		"/models openai",
		"/rules",
		"/tools",
		"/context",
		"/cost",
		"/goal Find IDORs",
		"/goal status",
		"/version",
		"/new",
	}
	for _, c := range cmds {
		exit, _ := app.HandleInput(ctx, c)
		if exit {
			t.Fatalf("unexpected exit on command %q", c)
		}
	}

	out := outBuf.String()
	for _, want := range []string{
		"Reasoning effort set to: medium",
		"Max steps per investigation set to: 25",
		"Switched active provider to \"openai\"",
		"Active Scope",
		"caesar-osm",
		"Started a fresh conversation",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got:\n%s", want, out)
		}
	}
}

func TestSlashMenuAndNewFeatures(t *testing.T) {
	// Verify `/` autocomplete filtering
	all := filterSlashItems("/")
	if len(all) < 30 {
		t.Fatalf("expected full slash command menu for '/', got %d items", len(all))
	}
	toMatches := filterSlashItems("/to")
	if len(toMatches) != 1 || toMatches[0].Label != "/tools" {
		t.Fatalf("expected '/to' to match /tools, got %+v", toMatches)
	}

	cfg := config.DefaultConfig()
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	_ = config.Save(cfgPath, cfg)

	var outBuf bytes.Buffer
	ui := NewUI(&outBuf)
	app := NewApp(cfg, cfgPath, filepath.Join(tmpDir, "runs"), ui)
	ctx := context.Background()

	cmds := []string{
		"/workspace new acme",
		"/rules header X-Bug-Bounty: alice",
		"/rules rate 5",
		"/mcp add rea http://127.0.0.1:9000",
		"/hooks add before run_shell echo checking",
		"/mode plan",
		"/tools",
		"/ws show",
	}
	for _, c := range cmds {
		exit, _ := app.HandleInput(ctx, c)
		if exit {
			t.Fatalf("unexpected exit on command %q", c)
		}
	}

	out := outBuf.String()
	for _, want := range []string{
		`Created and switched to workspace "acme"`,
		"Added program header: X-Bug-Bounty",
		"Set rate limit to 5 req/sec",
		`Added MCP server "rea"`,
		`Added before hook for "run_shell"`,
		"Plan mode enabled",
		"os_exec",
		"exploit_attempt",
		"load:recon",
		"subfinder",
		"nmap",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got:\n%s", want, out)
		}
	}
}

func TestApprovalSummaryAndSessionAllow(t *testing.T) {
	req := buildApprovalRequest("auto_safe", "os_exec", `{"command":"dig +short example.com","cwd":"/tmp/ws"}`, false)
	if req.Action != "dig +short example.com" {
		t.Fatalf("unexpected action summary: %q", req.Action)
	}
	if req.Detail != "cwd: /tmp/ws" {
		t.Fatalf("unexpected detail: %q", req.Detail)
	}
	if !req.AllowSess {
		t.Fatal("expected AllowSess=true for non-drastic tool")
	}

	drasticReq := buildApprovalRequest("yolo", "exploit_attempt", `{"target":"https://example.com"}`, true)
	if drasticReq.AllowSess {
		t.Fatal("expected AllowSess=false for drastic tool")
	}

	var buf bytes.Buffer
	ui := NewUI(&buf)
	ui.ApprovalPanel(req)
	out := buf.String()
	for _, want := range []string{"APPROVAL REQUIRED", "os_exec", "dig +short example.com", "cwd: /tmp/ws"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in approval panel, got:\n%s", want, out)
		}
	}

	app := NewApp(config.DefaultConfig(), "", t.TempDir(), ui)
	if app.isSessionAllowed("os_exec") {
		t.Fatal("expected os_exec not to be session-allowed initially")
	}
	app.allowToolForSession("os_exec")
	if !app.isSessionAllowed("os_exec") {
		t.Fatal("expected os_exec to be session-allowed after allowToolForSession")
	}
}

func TestNonInteractiveApprovalWithoutInputDeniesImmediately(t *testing.T) {
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(&bytes.Buffer{}))
	started := time.Now()
	_, ok := app.readConfirmLine(context.Background(), "Allow? ")
	if ok {
		t.Fatal("approval without an input reader must be denied")
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("approval waited for unavailable stdin: %s", elapsed)
	}
}

func TestUIDeduplicatesStreamedToolOutputAndFormatsBusy(t *testing.T) {
	var buf bytes.Buffer
	ui := NewUI(&buf)

	ui.HandleEvent(UIEvent{Kind: EvToolStart, ExecID: "exec-0001", Tool: "http_request", Args: `{"method":"GET","url":"http://example.com"}`})
	ui.HandleEvent(UIEvent{Kind: EvToolChunk, ExecID: "exec-0001", Tool: "http_request", Chunk: "Operation not permitted"})
	ui.HandleEvent(UIEvent{
		Kind:   EvToolDone,
		ExecID: "exec-0001",
		Tool:   "http_request",
		Out:    "Operation not permitted",
		Result: tools.Result{Ran: true, Exit: 125, Took: 120 * time.Millisecond},
	})

	out := buf.String()
	if count := strings.Count(out, "Operation not permitted"); count != 1 {
		t.Fatalf("expected streamed tool output once (deduplicated), got %d times:\n%s", count, out)
	}

	buf.Reset()
	ui.HandleEvent(UIEvent{
		Kind: EvBusy,
		Text: "asking again in 16s: model server: HTTP 429: {\"error\":{\"message\":\"Rate limit reached for model `openai/gpt-oss-20b` in organization `org_123` service tier `on_demand` on tokens per minute (TPM): Limit 8000, Used 5500. Need more tokens? Upgrade today\"}}",
	})
	busyOut := buf.String()
	if strings.Contains(busyOut, `{"error"`) || strings.Contains(busyOut, "429: —") || strings.Contains(busyOut, "org_123") {
		t.Fatalf("expected clean EvBusy without raw JSON, double colon, or org ID, got:\n%s", busyOut)
	}
	if !strings.Contains(busyOut, "Rate limit reached for model") {
		t.Fatalf("expected extracted rate-limit message, got:\n%s", busyOut)
	}

	buf.Reset()
	ui.HandleEvent(UIEvent{Kind: EvLLMToken, Chunk: "Final finding summary."})
	ui.HandleEvent(UIEvent{Kind: EvStep, Step: 3, Prompt: 100, Gen: 20})
	ui.HandleEvent(UIEvent{Kind: EvAnswer, Text: "Final finding summary."})
	ansOut := buf.String()
	if count := strings.Count(ansOut, "Final finding summary."); count != 1 {
		t.Fatalf("expected streamed answer not to be duplicated after EvStep, got %d times:\n%s", count, ansOut)
	}
}

func TestModelDiscoveryAndSwitchProviderModel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"llama-3.3-70b","context_length":131072},{"id":"qwen-32b","context_length":65536}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p

	discovered := discoverProviderModels(context.Background(), cfg, "local")
	var ids []string
	for _, d := range discovered {
		ids = append(ids, d.ModelID)
	}
	joined := strings.Join(ids, ",")
	if !strings.Contains(joined, "llama-3.3-70b") || !strings.Contains(joined, "qwen-32b") {
		t.Fatalf("expected remote models to be discovered, got %v", ids)
	}

	var buf bytes.Buffer
	ui := NewUI(&buf)
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "config.json")
	_ = config.Save(cfgPath, cfg)
	app := NewApp(cfg, cfgPath, filepath.Join(tmpDir, "runs"), ui)

	app.HandleInput(context.Background(), "/models local/llama-3.3-70b")
	if app.cfg.ActiveProvider != "local" || app.cfg.Providers["local"].Model != "llama-3.3-70b" {
		t.Fatalf("expected local/llama-3.3-70b to be activated, got provider=%q model=%q",
			app.cfg.ActiveProvider, app.cfg.Providers["local"].Model)
	}

	app.HandleInput(context.Background(), "/connect lab "+srv.URL+"/v1 qwen-32b")
	if app.cfg.ActiveProvider != "lab" || app.cfg.Providers["lab"].Model != "qwen-32b" {
		t.Fatalf("expected lab/qwen-32b to be connected and active, got provider=%q model=%q",
			app.cfg.ActiveProvider, app.cfg.Providers["lab"].Model)
	}
}
