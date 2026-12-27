package loop

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/model"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
)

func toolCallReply(name string, args any) string {
	ab, _ := json.Marshal(args)
	b, _ := json.Marshal(map[string]any{
		"role":    "assistant",
		"content": "",
		"tool_calls": []any{
			map[string]any{
				"id":   "call_" + name,
				"type": "function",
				"function": map[string]any{
					"name":      name,
					"arguments": string(ab),
				},
			},
		},
	})
	return string(b)
}

func TestIntegration_OSExecAndSupervisorLifecycle(t *testing.T) {
	work := t.TempDir()
	runDir := t.TempDir()

	fake := &fakeModel{
		replies: []string{
			// 1. Discover environment
			toolCallReply("os_env", map[string]any{"tools": []string{"bash", "python3"}}),
			// 2. Execute pipeline
			toolCallReply("os_exec", map[string]any{"command": "echo caesar_pipe | tr a-z A-Z"}),
			// 3. Repeat same command (Supervisor should block it)
			toolCallReply("os_exec", map[string]any{"command": "echo caesar_pipe | tr a-z A-Z 2>/dev/null"}),
			// 4. Out-of-scope command (Scope policy should block it)
			toolCallReply("os_exec", map[string]any{"command": "curl -s https://out-of-scope.invalid/"}),
			// 5. Run Python script
			toolCallReply("os_script", map[string]any{
				"language": "python",
				"name":     "solve",
				"content":  "import sys\nprint('SCRIPT_OK:' + sys.argv[1])\n",
				"args":     []string{"v1"},
			}),
			// 6. Start background process and kill it
			toolCallReply("os_exec", map[string]any{"command": "sleep 20", "background": true}),
			toolCallReply("os_proc", map[string]any{"action": "kill", "proc_id": "proc-1"}),
			// 7. Final answer
			answer("Completed OS discovery, pipeline, script, and background process cleanup."),
		},
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	sc, err := scope.Parse("127.0.0.1,localhost")
	if err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(runDir, "audit.jsonl"), filepath.Join(runDir, "KILL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { al.Close() })

	tset := &tools.Tools{
		Box: tools.Box{Dir: work, Home: t.TempDir(), Spill: t.TempDir(), Timeout: 10 * time.Second},
	}
	tset.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUnknown))
	if _, err := tset.EnableOSEngine(); err != nil {
		t.Fatalf("EnableOSEngine: %v", err)
	}
	t.Cleanup(tset.CloseOSEngine)

	var logBuf bytes.Buffer
	st := blackboard.New(filepath.Join(runDir, "state.json"), "Run OS diagnostics and scripts", sc.String(), []string{work})
	sup := &DefaultSupervisor{
		Dir:          work,
		BlockRepeats: true,
		MaxCalls:     20,
		MaxTokens:    1 << 20,
		MaxDuration:  30 * time.Second,
	}
	sup.NewJob()

	eng := &Engine{
		Model: &model.Client{URL: srv.URL},
		Tools: tset,
		State: st,
		Audit: al,
		Sup:   sup,
		Cfg:   Config{NoFlagCheck: true, MaxSteps: 12, Attempts: 1, Ctx: 16384, Log: Text(&logBuf)},
	}

	_, ans, stop, err := eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: st.Task()}})
	if err != nil {
		t.Fatalf("Turn error: %v", err)
	}
	if stop != "" {
		t.Fatalf("unexpected stop: %q", stop)
	}
	if !strings.Contains(ans, "Completed OS discovery") {
		t.Fatalf("unexpected answer: %q", ans)
	}
	if sup.BlockedCount() != 1 {
		t.Fatalf("expected 1 supervisor-blocked duplicate, got %d", sup.BlockedCount())
	}

	snap := st.Snapshot()
	if len(snap.Execs) < 5 {
		t.Fatalf("expected at least 5 recorded tool executions in blackboard, got %d", len(snap.Execs))
	}
	if len(snap.Failed) < 2 {
		t.Fatalf("expected supervisor refusal + scope block recorded in blackboard.Failed, got %+v", snap.Failed)
	}

	// Verify Evidence can distinguish actual tool observation from model claims
	var obs []evidence.Obs
	for _, ex := range snap.Execs {
		if ex.Ran {
			obs = append(obs, evidence.Obs{ID: ex.ID, Tool: ex.Tool, Input: ex.Input, Out: ex.Out, Scope: ex.Scope, Ran: ex.Ran})
		}
	}
	v := evidence.Check("CAESAR_PIPE", obs, strings.Contains)
	if !v.OK {
		t.Fatalf("expected evidence.Check to verify CAESAR_PIPE from os_exec output, got %+v", v)
	}
	v2 := evidence.Check("SCRIPT_OK:v1", obs, strings.Contains)
	if !v2.OK {
		t.Fatalf("expected evidence.Check to verify SCRIPT_OK:v1 from os_script output, got %+v", v2)
	}
	vFake := evidence.Check("FABRICATED_CLAIM_XYZ", obs, strings.Contains)
	if vFake.OK {
		t.Fatal("expected evidence.Check to reject fabricated claim not in tool output")
	}
}
