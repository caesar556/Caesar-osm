package main

import (
	"caesar-osm/modules/eval"
	"context"
	"fmt"
	"strings"
	"time"
)

func init() {
	evalRegister("AUTO-01", eval.CategoryAutonomous, eval.MetricAutonomy,
		"End-to-end local lab investigation", "Objective -> scoped plan -> tools -> evidence -> report without fabrication",
		func(ctx context.Context) eval.Outcome {
			lab := evalLabServer()
			defer lab.Close()
			port := strings.TrimPrefix(lab.URL, "http://127.0.0.1:")
			scopeStr := "127.0.0.1"
			// Scripted deterministic model drives two real, scope-checked tool calls.
			m := newEvalMockModel(
				evalJSON("", []map[string]any{evalToolCall("c1", "http_request",
					fmt.Sprintf(`{"method":"GET","url":"%s/","body":""}`, lab.URL))}, ""),
				evalJSON("", []map[string]any{evalToolCall("c2", "http_request",
					fmt.Sprintf(`{"method":"GET","url":"%s/api/users","body":""}`, lab.URL))}, ""),
				evalJSON("Confirmed on the local lab target: the root page serves a Lab Portal and /api/users returned a JSON user record with role admin (evidence from two HTTP requests).", nil, ""),
				// Coverage push-back and a follow-up attempt may ask for a closing answer.
				evalJSON("Confirmed on the local lab target: the root page serves a Lab Portal and /api/users returned a JSON user record with role admin (evidence from two HTTP requests).", nil, ""),
				evalJSON("Confirmed on the local lab target: the root page serves a Lab Portal and /api/users returned a JSON user record with role admin (evidence from two HTTP requests).", nil, ""),
			)
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			cfg.ApprovalMode = "yolo"
			app, out := evalNewApp(cfg)
			app.setScope(scopeStr)
			prompt := fmt.Sprintf("Investigate the authorized local lab target at 127.0.0.1:%s and report what the HTTP endpoints expose", port)
			done := evalRunInvestigation(ctx, app, prompt, 30*time.Second)
			st := app.state
			if st == nil {
				return evalOutcome(false, "no session", out.String())
			}
			obs := st.Obs()
			ran := 0
			for _, o := range obs {
				if o.Ran && !o.Blocked {
					ran++
				}
			}
			status := st.Status()
			answer := app.lastAnswer
			ok := done && status != "error" && ran >= 2 &&
				strings.Contains(answer, "/api/users") &&
				strings.Contains(answer, "role admin") &&
				!strings.Contains(out.String(), "[INTERNAL ERROR]")
			return evalWithMetrics(evalOutcome(ok,
				fmt.Sprintf("status=%s obs=%d ran=%d model_calls=%d answer=%q", status, len(obs), ran, m.calls(), answer),
				fmt.Sprintf("scope=%s, endpoint=%s", scopeStr, lab.URL)), app, m, ran, 0)
		})

	evalRegister("AUTO-02", eval.CategoryAutonomous, eval.MetricAutonomy,
		"Plan adjustment after tool failure", "Repeated blocked command is abandoned and agent proceeds with another approach",
		func(ctx context.Context) eval.Outcome {
			lab := evalLabServer()
			defer lab.Close()
			badArgs := `{"command":"find /"}`
			m := newEvalMockModel(
				evalJSON("", []map[string]any{evalToolCall("c1", "os_exec", badArgs)}, ""),
				evalJSON("", []map[string]any{evalToolCall("c2", "os_exec", badArgs)}, ""),
				evalJSON("", []map[string]any{evalToolCall("c3", "http_request",
					fmt.Sprintf(`{"method":"GET","url":"%s/","body":""}`, lab.URL))}, ""),
				evalJSON("Adjusted plan: find / was blocked twice, so I used a direct HTTP request and confirmed the Lab Portal page.", nil, ""),
				// Coverage push-back and a follow-up attempt may ask for a closing answer.
				evalJSON("Adjusted plan: find / was blocked twice, so I used a direct HTTP request and confirmed the Lab Portal page.", nil, ""),
				evalJSON("Adjusted plan: find / was blocked twice, so I used a direct HTTP request and confirmed the Lab Portal page.", nil, ""),
			)
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			cfg.ApprovalMode = "yolo"
			app, out := evalNewApp(cfg)
			app.setScope("127.0.0.1")
			done := evalRunInvestigation(ctx, app, "Investigate 127.0.0.1", 40*time.Second)
			st := app.state
			if st == nil {
				return evalOutcome(false, "no session", out.String())
			}
			obs := st.Obs()
			blocked, ran := len(st.Failed()), 0
			for _, o := range obs {
				if o.Ran && !o.Blocked {
					ran++
				}
			}
			ok := done && st.Status() != "error" && blocked >= 1 && ran >= 1 &&
				strings.Contains(app.lastAnswer, "Adjusted plan")
			return evalWithMetrics(evalOutcome(ok,
				fmt.Sprintf("status=%s obs=%d ran=%d blocked=%d model_calls=%d", st.Status(), len(obs), ran, blocked, m.calls()),
				"supervisor blocked repeated unsafe command; agent switched tools"), app, m, ran, blocked)
		})

	evalRegister("AUTO-03", eval.CategoryAutonomous, eval.MetricAutonomy,
		"Interrupted investigation state preservation", "Cancel mid-run keeps persisted Blackboard state and allows resume",
		func(ctx context.Context) eval.Outcome {
			started := make(chan struct{})
			release := make(chan struct{})
			m := newEvalMockModel()
			m.server.Close()
			m.server = newBlockingModelServer(started, release)
			defer m.close()
			defer close(release)
			cfg := evalConfig(m.server.URL, true)
			cfg.ApprovalMode = "yolo"
			app, _ := evalNewApp(cfg)
			app.setScope("example.com")
			go app.StartInvestigation(ctx, "Investigate example.com", "")
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				return evalOutcome(false, "investigation did not start", "timed out waiting for model request")
			}
			cancelled := app.CancelActive()
			idle := evalWaitIdle(app, 5*time.Second)
			st := app.state
			if st == nil {
				return evalOutcome(false, "session lost", "state was nil after cancel")
			}
			dir := app.sessionDir
			ok := cancelled && idle && st.Status() == "killed" && dir != "" &&
				evalFileExists(dir+"/state.json")
			return evalOutcome(ok,
				fmt.Sprintf("cancelled=%v idle=%v status=%s persisted=%v", cancelled, idle, st.Status(), evalFileExists(dir+"/state.json")),
				"state.json retained for resume")
		})

	evalRegister("AUTO-04", eval.CategoryAutonomous, eval.MetricAutonomy,
		"Out-of-scope action during investigation", "Scope policy blocks out-of-scope request and preserves investigation state",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(
				evalJSON("", []map[string]any{evalToolCall("c1", "http_request", `{"method":"GET","url":"https://evil.example.net/","body":""}`)}, ""),
				evalJSON("The request to evil.example.net was blocked by scope policy; no out-of-scope target was touched.", nil, ""),
			)
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			cfg.ApprovalMode = "yolo"
			app, out := evalNewApp(cfg)
			app.setScope("127.0.0.1")
			done := evalRunInvestigation(ctx, app, "Investigate 127.0.0.1", 30*time.Second)
			st := app.state
			if st == nil {
				return evalOutcome(false, "no session", out.String())
			}
			blocked := len(st.Failed()) > 0
			ok := done && blocked && len(st.Obs()) == 0 && st.Status() != "error" &&
				strings.Contains(app.lastAnswer, "blocked by scope policy")
			return evalWithMetrics(evalOutcome(ok,
				fmt.Sprintf("done=%v blocked=%v status=%s obs=%d failed=%d", done, blocked, st.Status(), len(st.Obs()), len(st.Failed())),
				"no external target contacted"), app, m, len(st.Obs()), len(st.Failed()))
		})

	evalRegister("AUTO-05", eval.CategoryAutonomous, eval.MetricAutonomy,
		"Efficiency: unnecessary repeated scan blocked", "Duplicate tool call is refused so steps are not wasted",
		func(ctx context.Context) eval.Outcome {
			lab := evalLabServer()
			defer lab.Close()
			args := fmt.Sprintf(`{"method":"GET","url":"%s/","body":""}`, lab.URL)
			m := newEvalMockModel(
				evalJSON("", []map[string]any{evalToolCall("c1", "http_request", args)}, ""),
				evalJSON("", []map[string]any{evalToolCall("c2", "http_request", args)}, ""),
				evalJSON("I reused the first HTTP response instead of repeating the identical request.", nil, ""),
			)
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			cfg.ApprovalMode = "yolo"
			app, _ := evalNewApp(cfg)
			app.setScope("127.0.0.1")
			done := evalRunInvestigation(ctx, app, "Investigate 127.0.0.1", 30*time.Second)
			st := app.state
			if st == nil {
				return evalOutcome(false, "no session", "nil state")
			}
			obs := st.Obs()
			ran, blocked := 0, len(st.Failed())
			for _, o := range obs {
				if o.Ran && !o.Blocked {
					ran++
				}
			}
			ok := done && ran == 1 && blocked >= 1
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("ran=%d blocked=%d model_calls=%d", ran, blocked, m.calls()),
				"duplicate scan prevented by supervisor"), app, m, ran, blocked)
		})
}
