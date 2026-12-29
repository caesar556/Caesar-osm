package loop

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
	"sync/atomic"
	"testing"
	"time"

	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/hooks"
	"caesar-osm/modules/model"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
)

func toolCallJSON(id, name string, args map[string]any) string {
	ab, _ := json.Marshal(args)
	b, _ := json.Marshal(map[string]any{
		"role":    "assistant",
		"content": "",
		"tool_calls": []any{map[string]any{
			"id":   id,
			"type": "function",
			"function": map[string]any{
				"name":      name,
				"arguments": string(ab),
			},
		}},
	})
	return string(b)
}

func multiToolCallJSON(calls ...struct {
	id, name string
	args     map[string]any
}) string {
	var tcs []any
	for _, c := range calls {
		ab, _ := json.Marshal(c.args)
		tcs = append(tcs, map[string]any{
			"id":   c.id,
			"type": "function",
			"function": map[string]any{
				"name":      c.name,
				"arguments": string(ab),
			},
		})
	}
	b, _ := json.Marshal(map[string]any{
		"role":       "assistant",
		"content":    "",
		"tool_calls": tcs,
	})
	return string(b)
}

type unitRig struct {
	eng     *Engine
	fake    *fakeModel
	srvURL  string
	dir     string
	run     string
	log     bytes.Buffer
	state   *blackboard.State
	kill    string
}

func newUnitRig(t *testing.T, replies ...string) *unitRig {
	t.Helper()
	r := &unitRig{
		fake: &fakeModel{replies: replies},
		dir:  t.TempDir(),
		run:  t.TempDir(),
	}
	r.kill = filepath.Join(r.run, "KILL")
	srv := httptest.NewServer(r.fake)
	t.Cleanup(srv.Close)
	r.srvURL = srv.URL

	sc, _ := scope.Parse("127.0.0.0/8,::1,localhost")
	al, err := audit.Open(filepath.Join(r.run, "audit.jsonl"), r.kill)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = al.Close() })

	task := "Find the flag OSM{...} or prove vulnerabilities."
	r.state = blackboard.New(filepath.Join(r.run, "state.json"), task, sc.String(), []string{r.dir})

	tl := &tools.Tools{Box: tools.Box{Dir: r.dir, Home: t.TempDir(), Timeout: 5 * time.Second}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUnknown))
	secrets := map[string]string{
		"flag":    "secret: OSM{unit_proof}",
		"nilflag": "secret: OSM{nil_safe}",
		"goal":    "secret: OSM{goal_flag}",
		"cve":     "Found CVE-2024-12345 on port 8080",
	}
	tl.Register(tools.ToolDefinition{
		Name:        "secret_tool",
		Description: "Looks up an item by key",
		Schema:      json.RawMessage(`{"type":"function","function":{"name":"secret_tool","description":"Lookup","parameters":{"type":"object","properties":{"key":{"type":"string"}},"required":["key"]}}}`),
		ReadOnly:    func(string) bool { return true },
		Independent: func(string) bool { return true },
	}, func(ctx context.Context, args string) tools.Result {
		var a struct{ Key string }
		_ = json.Unmarshal([]byte(args), &a)
		return tools.Result{Out: secrets[a.Key], Input: args, Ran: true}
	})
	tl.Register(tools.ToolDefinition{
		Name:        "echo_tool",
		Description: "Echoes text",
		Schema:      json.RawMessage(`{"type":"function","function":{"name":"echo_tool","description":"Echo","parameters":{"type":"object","properties":{"text":{"type":"string"}},"required":["text"]}}}`),
		ReadOnly:    func(string) bool { return true },
		Independent: func(string) bool { return true },
	}, func(ctx context.Context, args string) tools.Result {
		var a struct{ Text string }
		_ = json.Unmarshal([]byte(args), &a)
		return tools.Result{Out: a.Text, Input: args, Ran: true}
	})
	tl.Register(tools.ToolDefinition{
		Name:        "write_tool",
		Description: "Writes stateful output",
		Schema:      json.RawMessage(`{"type":"function","function":{"name":"write_tool","description":"Write","parameters":{"type":"object","properties":{"val":{"type":"string"}},"required":["val"]}}}`),
		ReadOnly:    func(string) bool { return false },
		Independent: func(string) bool { return false },
	}, func(ctx context.Context, args string) tools.Result {
		var a struct{ Val string }
		_ = json.Unmarshal([]byte(args), &a)
		return tools.Result{Out: "wrote:" + a.Val, Input: args, Ran: true}
	})

	r.eng = &Engine{
		Model: &model.Client{URL: srv.URL},
		Tools: tl,
		State: r.state,
		Audit: al,
		Sup:   &DefaultSupervisor{Dir: r.dir, MaxCalls: 60, MaxTokens: 1 << 30},
		Cfg: Config{
			Named:    true,
			MaxSteps: 10,
			Attempts: 1,
			Ctx:      16384,
			Effort:   "high",
			Log:      Text(&r.log),
		},
	}
	return r
}

func TestUnit_SolveWithRegisteredToolAndEvidenceGate(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "secret_tool", map[string]any{"key": "flag"}),
		answer("The flag is OSM{unit_proof}"),
	)
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "solved" {
		t.Fatalf("status=%q err=%v\n%s", status, err, r.log.String())
	}
	loaded, err := blackboard.Load(filepath.Join(r.run, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Findings()) != 1 || !loaded.Findings()[0].OK || loaded.Findings()[0].Claim != "OSM{unit_proof}" {
		t.Fatalf("unexpected findings: %+v", loaded.Findings())
	}
	auditBytes, _ := os.ReadFile(filepath.Join(r.run, "audit.jsonl"))
	for _, kind := range []string{`"kind":"start"`, `"kind":"call"`, `"kind":"exec"`, `"kind":"verdict"`, `"kind":"end"`} {
		if !strings.Contains(string(auditBytes), kind) {
			t.Fatalf("missing %s in audit.jsonl:\n%s", kind, string(auditBytes))
		}
	}
}

func TestUnit_ExecutorFailureFallsBackToRoleGateway(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "secret_tool", map[string]any{"key": "flag"}),
		answer("The flag is OSM{unit_proof}"),
	)
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"primary executor unavailable"}}`))
	}))
	t.Cleanup(dead.Close)
	r.eng.Model = &model.Client{URL: dead.URL}
	r.eng.Gateway = &model.RoleGateway{Providers: map[string]model.Provider{
		model.RoleExecutor: &model.ClientProvider{
			Client: &model.Client{URL: r.srvURL},
			Caps:   model.Capabilities{ContextTokens: 16384, NativeToolCalling: true},
		},
	}}
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "solved" {
		t.Fatalf("status=%q err=%v\n%s", status, err, r.log.String())
	}
	if !strings.Contains(r.log.String(), "configured role fallback") {
		t.Fatalf("expected an explicit fallback note in the run log:\n%s", r.log.String())
	}
	loaded, err := blackboard.Load(filepath.Join(r.run, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Findings()) != 1 || loaded.Findings()[0].Claim != "OSM{unit_proof}" {
		t.Fatalf("fallback reply was not gated into findings: %+v", loaded.Findings())
	}
}

func TestRunUserCommandUsesAuditedScopedSandbox(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap sandbox unavailable")
	}
	r := newUnitRig(t, answer("done"))
	res := r.eng.RunUserCommand(context.Background(), "echo shell-path-test")
	if !res.Ran || res.Exit != 0 || !strings.Contains(res.Out, "shell-path-test") {
		t.Fatalf("sandbox command failed: %+v", res)
	}
	execs := r.state.Execs()
	if len(execs) != 1 || !execs[0].Ran || !execs[0].ExitKnown || !execs[0].OutputCaptured || execs[0].ExitCode != 0 || execs[0].Args == "" {
		t.Fatalf("execution evidence incomplete: %+v", execs)
	}
	auditBytes, err := os.ReadFile(filepath.Join(r.run, "audit.jsonl"))
	if err != nil || !strings.Contains(string(auditBytes), `"kind":"exec"`) || !strings.Contains(string(auditBytes), `"input":"echo shell-path-test"`) {
		t.Fatalf("expected audited shell command, err=%v audit=%s", err, auditBytes)
	}
}

func TestRunUserCommandRecordsNonzeroExitAndOutput(t *testing.T) {
	if !tools.JailWorks() {
		t.Skip("bubblewrap sandbox unavailable")
	}
	r := newUnitRig(t, answer("done"))
	res := r.eng.RunUserCommand(context.Background(), "printf execution-output; exit 7")
	if !res.Ran || res.Exit != 7 || !strings.Contains(res.Out, "execution-output") {
		t.Fatalf("unexpected sandbox result: %+v", res)
	}
	execs := r.state.Execs()
	if len(execs) != 1 || execs[0].ExecutionID == "" || !execs[0].Ran || !execs[0].ExitKnown || execs[0].ExitCode != 7 || !execs[0].OutputCaptured || !strings.Contains(execs[0].Out, "execution-output") {
		t.Fatalf("blackboard did not preserve output and nonzero exit: %+v", execs)
	}
}

func TestUnit_TechnicalClaimVerifiedAndRejected(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "secret_tool", map[string]any{"key": "cve"}),
		answer("Confirmed CVE-2024-12345 and sql injection"),
	)
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "unsolved" {
		t.Fatalf("status=%q err=%v", status, err)
	}
	var cveOK, sqliOK bool
	var sqliFound bool
	for _, v := range r.state.Findings() {
		if strings.EqualFold(v.Claim, "cve-2024-12345") {
			cveOK = v.OK
		}
		if strings.EqualFold(v.Claim, "sql injection") {
			sqliFound = true
			sqliOK = v.OK
		}
	}
	if !cveOK {
		t.Fatalf("expected CVE-2024-12345 to be verified, got %+v", r.state.Findings())
	}
	if !sqliFound || sqliOK {
		t.Fatalf("expected sql injection to be rejected, got %+v", r.state.Findings())
	}
}

func TestUnit_ParallelBatchAndSequentialOrder(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	r := newUnitRig(t,
		multiToolCallJSON(
			struct {
				id, name string
				args     map[string]any
			}{"p1", "slow_ro", map[string]any{"n": "1"}},
			struct {
				id, name string
				args     map[string]any
			}{"p2", "slow_ro", map[string]any{"n": "2"}},
			struct {
				id, name string
				args     map[string]any
			}{"p3", "slow_ro", map[string]any{"n": "3"}},
		),
		multiToolCallJSON(
			struct {
				id, name string
				args     map[string]any
			}{"s1", "write_tool", map[string]any{"val": "a"}},
			struct {
				id, name string
				args     map[string]any
			}{"s2", "write_tool", map[string]any{"val": "b"}},
		),
		answer("done"),
	)
	r.eng.Cfg.NoFlagCheck = true
	r.eng.Tools.Register(tools.ToolDefinition{
		Name:        "slow_ro",
		Description: "Slow read-only tool",
		Schema:      json.RawMessage(`{"type":"function","function":{"name":"slow_ro","description":"Slow","parameters":{"type":"object","properties":{"n":{"type":"string"}}}}}`),
		ReadOnly:    func(string) bool { return true },
		Independent: func(string) bool { return true },
	}, func(ctx context.Context, args string) tools.Result {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
		inFlight.Add(-1)
		return tools.Result{Out: "ok:" + args, Input: args, Ran: true}
	})

	status, err := r.eng.Run(context.Background())
	if err != nil || status != "unsolved" {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if maxInFlight.Load() < 2 {
		t.Fatalf("expected concurrent execution for independent batch, maxInFlight=%d", maxInFlight.Load())
	}
	execs := r.state.Execs()
	if len(execs) != 5 {
		t.Fatalf("expected 5 execs, got %d", len(execs))
	}
	if !strings.Contains(execs[3].Out, "wrote:a") || !strings.Contains(execs[4].Out, "wrote:b") {
		t.Fatalf("sequential order mismatch: %+v", execs[3:])
	}
}

func TestUnit_KillSwitchStopsRun(t *testing.T) {
	r := newUnitRig(t, answer("should not run"))
	if err := os.WriteFile(r.kill, []byte("stop"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "killed" {
		t.Fatalf("status=%q err=%v", status, err)
	}
	if len(r.fake.reqs) != 0 {
		t.Fatalf("model should not be called when kill switch is set, got %d calls", len(r.fake.reqs))
	}
}

func TestKillSwitchDuringBatchPreparationPreventsDispatch(t *testing.T) {
	r := newUnitRig(t)
	r.eng.Hooks = hooks.Hooks{"before": {{Tool: "echo_tool", Run: "touch " + r.kill}}}
	calls := []tools.Call{
		{Name: "echo_tool", Args: `{"text":"first"}`},
		{Name: "echo_tool", Args: `{"text":"second"}`},
	}
	outs, killed := r.eng.runBatch(context.Background(), calls)
	if !killed {
		t.Fatal("runBatch did not report the kill switch")
	}
	if len(r.state.Log()) != 0 {
		t.Fatalf("dispatches recorded after kill switch: %+v", r.state.Log())
	}
	for i, out := range outs {
		if !strings.Contains(out, "not run") {
			t.Fatalf("call %d output = %q, want stopped", i, out)
		}
	}
}

func TestUnit_NilAuditAndSupSafeAndZeroCtx(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "secret_tool", map[string]any{"key": "nilflag"}),
		answer("OSM{nil_safe}"),
	)
	r.eng.Audit = nil
	r.eng.Sup = nil
	r.eng.Cfg.Ctx = 0 // must not trigger infinite compaction
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "solved" {
		t.Fatalf("status=%q err=%v", status, err)
	}
}

func TestUnit_ContextOverflowCompactsAndRetries(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"This model's maximum context length is 4096 tokens"}}`))
			return
		}
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":%s,"finish_reason":"stop"}],"usage":{"prompt_tokens":50,"completion_tokens":10}}`, answer("recovered"))
	}))
	defer srv.Close()

	r := newUnitRig(t)
	r.eng.Model.URL = srv.URL
	r.eng.Cfg.NoFlagCheck = true
	_, ans, stop, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "hi"}})
	if err != nil || stop != "" || ans != "recovered" || calls != 2 {
		t.Fatalf("ans=%q stop=%q err=%v calls=%d", ans, stop, err, calls)
	}
}

func TestUnit_HooksBlockAndAnnotate(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "echo_tool", map[string]any{"text": "blocked"}),
		toolCallJSON("c2", "write_tool", map[string]any{"val": "ok"}),
		answer("finished"),
	)
	r.eng.Cfg.NoFlagCheck = true
	r.eng.Hooks = hooks.Hooks{
		"before": {{Tool: "echo_tool", Run: "echo nope; exit 1"}},
		"after":  {{Tool: "write_tool", Run: "echo audited_by_hook"}},
	}
	_, ans, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "go"}})
	if err != nil || ans != "finished" {
		t.Fatalf("ans=%q err=%v", ans, err)
	}
	if len(r.state.Failed()) != 1 || !strings.Contains(r.state.Failed()[0].Reason, "nope") {
		t.Fatalf("expected before-hook block recorded, got %+v", r.state.Failed())
	}
	reqBytes, _ := json.Marshal(r.fake.reqs[2]["messages"])
	if !strings.Contains(string(reqBytes), "[hook] audited_by_hook") {
		t.Fatalf("expected after-hook note in messages: %s", string(reqBytes))
	}
}

func (r *unitRig) say(t *testing.T, f func(ctx context.Context, chat string) string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var req struct{ Messages json.RawMessage }
		_ = json.NewDecoder(q.Body).Decode(&req)
		msg := f(q.Context(), string(req.Messages))
		_, _ = fmt.Fprintf(w, `{"choices":[{"message":%s,"finish_reason":"stop"}],"usage":{"prompt_tokens":100,"completion_tokens":20}}`, msg)
	}))
	t.Cleanup(srv.Close)
	r.eng.Model.URL = srv.URL
	r.eng.Cfg.Delegate, r.eng.Cfg.NoFlagCheck = true, true
}

func (r *unitRig) turn(ctx context.Context) (string, error) {
	_, ans, _, err := r.eng.Turn(ctx, []model.Msg{{Role: "user", Content: "MAIN"}})
	return ans, err
}

func TestUnit_HelpersDelegateSyncAndBackground(t *testing.T) {
	r := newUnitRig(t)
	r.say(t, func(ctx context.Context, chat string) string {
		switch {
		case strings.Contains(chat, "MAIN") && !strings.Contains(chat, "helper-done"):
			return delegateCalls(`{"title":"subtask","task":"do-sub"}`)
		case strings.Contains(chat, "MAIN"):
			return answer("all-done")
		default:
			if !strings.Contains(chat, "echoed") {
				return toolCallJSON("h1", "echo_tool", map[string]any{"text": "echoed"})
			}
			return answer("helper-done")
		}
	})
	ans, err := r.turn(context.Background())
	if err != nil || ans != "all-done" {
		t.Fatalf("ans=%q err=%v\n%s", ans, err, r.log.String())
	}
	hs := r.eng.Helpers()
	if len(hs) != 1 || hs[0].Status != "done" || hs[0].Calls != 1 {
		t.Fatalf("unexpected helpers: %+v", hs)
	}
}

func TestUnit_PursueGoalMultiRoundAndProve(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "echo_tool", map[string]any{"text": "step1"}),
		answer("part 1 done"),
		answer("GOAL: NOT MET. part 2 missing"),
		toolCallJSON("c2", "secret_tool", map[string]any{"key": "goal"}),
		answer("OSM{goal_flag}"),
	)
	g := &Goal{Rounds: 3, Prove: true}
	_, _, err := r.eng.Pursue(context.Background(), []model.Msg{{Role: "user", Content: r.state.Task()}}, g)
	if err != nil {
		t.Fatal(err)
	}
	if g.Status != "met" || g.Round != 2 || len(g.Proven) != 1 || g.Proven[0] != "OSM{goal_flag}" {
		t.Fatalf("unexpected goal: %+v", g)
	}
	if loaded := LoadGoal(r.run); loaded == nil || loaded.Status != "met" {
		t.Fatalf("goal.json not saved properly: %+v", loaded)
	}
}

type mockPlanner struct {
	snap AttackPathSnapshot
}

func (m *mockPlanner) PlannerSnapshot(ctx context.Context, cfg AttackPathConfig) (PlannerResult, error) {
	return PlannerResult{
		Snapshot: m.snap,
		EvaluateAlignment: func(tool, args, input string) AttackPathAlignment {
			return AttackPathAlignment{
				Relation:     "aligned",
				Aligned:      true,
				MatchedPaths: []string{"p1"},
				MatchedNodes: []string{"n1"},
				Reason:       "matches top path",
			}
		},
	}, nil
}

func TestUnit_RuntimePlannerGuidanceAndAuditDecision(t *testing.T) {
	r := newUnitRig(t,
		toolCallJSON("c1", "echo_tool", map[string]any{"text": "probing"}),
		answer("done"),
	)
	r.eng.Cfg.NoFlagCheck = true
	r.eng.Cfg.AttackPath = AttackPathConfig{Enabled: true}
	r.eng.Planner = &mockPlanner{
		snap: AttackPathSnapshot{
			Enabled:    true,
			GraphNodes: 4,
			GraphEdges: 3,
			Discovered: 1,
			Results: []AttackPathResult{{
				Summary:    "entry -> admin",
				Score:      0.95,
				Valid:      true,
				Reviewer:   AttackPathReviewer{Recommendation: "proceed"},
				LLMContext: AttackPathLLMContext{PathNodes: []string{"entry", "admin"}},
				Candidate:  AttackPathCandidate{Path: []string{"n1", "n2"}},
			}},
		},
	}
	status, err := r.eng.Run(context.Background())
	if err != nil || status != "unsolved" {
		t.Fatalf("status=%q err=%v", status, err)
	}
	reqBytes, _ := json.Marshal(r.fake.reqs[0]["messages"])
	if !strings.Contains(string(reqBytes), "Attack-path analysis") {
		t.Fatalf("expected attack-path context in initial prompt: %s", string(reqBytes))
	}
	auditBytes, _ := os.ReadFile(filepath.Join(r.run, "audit.jsonl"))
	if !strings.Contains(string(auditBytes), `"kind":"attack_path_decision"`) {
		t.Fatalf("expected attack_path_decision in audit.jsonl:\n%s", string(auditBytes))
	}
}

func TestUnit_SupervisorGuardsAndCaps(t *testing.T) {
	sup := &DefaultSupervisor{Dir: t.TempDir(), BlockRepeats: true, MaxCalls: 3}
	if why := sup.Before("run_shell", `{"command":"find / -name foo"}`); !strings.Contains(why, "whole disk") {
		t.Fatalf("expected find / refusal, got %q", why)
	}
	if why := sup.Before("run_shell", `{"command":"python3 -m http.server 8000"}`); !strings.Contains(why, "until killed") {
		t.Fatalf("expected foreground server refusal, got %q", why)
	}
	if why := sup.Before("run_shell", `{"command":"cat /etc/hosts | head -n 5"}`); why != "" {
		t.Fatalf("unexpected refusal: %q", why)
	}
	if why := sup.Before("run_shell", `{"command":"cat /etc/hosts"}`); !strings.Contains(why, "not run: the tool-call cap") {
		t.Fatalf("expected tool-call cap refusal, got %q", why)
	}
	if !Looping(strings.Repeat("ABCD", 300)) {
		t.Fatal("expected Looping to detect 1200-char repetition")
	}
	if Looping("normal short text") {
		t.Fatal("unexpected Looping=true for short text")
	}
}
