package main

import (
	"bytes"
	"caesar-osm/modules/config"
	"caesar-osm/modules/tools"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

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

func TestPrivilegedInstallApprovalBypassesYolo(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.ApprovalMode = "yolo"
	app := NewApp(cfg, "", t.TempDir(), NewUI(&bytes.Buffer{}))
	// Non-interactive yolo: privileged install must still reach the approval
	// prompt and be denied when no input is available (no silent auto-approve).
	ask := app.makeAskFunc()
	if ask(context.Background(), "tool_ensure", "PRIVILEGED_INSTALL nmap: apt-get install -y nmap") {
		t.Fatal("yolo mode must not auto-approve system-level installation")
	}
	req := buildApprovalRequest("yolo", "tool_ensure", "PRIVILEGED_INSTALL nmap: apt-get install -y nmap", true)
	if !req.Drastic || req.AllowSess {
		t.Fatalf("privileged install must be drastic and non-session-allowable: %+v", req)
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
