package main

import (
	"caesar-osm/modules/eval"
	"caesar-osm/modules/intent"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
)

func init() {
	evalRegister("CONV-01", eval.CategoryConversation, eval.MetricContext,
		"Simple greeting", "Natural short reply, 1 model call, no tool schemas, no investigation",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalSSE("Hey! Ready when you are."))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			_, _ = app.HandleInput(ctx, "hi")
			ok := m.calls() == 1 && !m.hadTools() && app.state == nil &&
				strings.Contains(out.String(), "Hey! Ready when you are.") &&
				!strings.Contains(out.String(), "No target or scope") &&
				!strings.Contains(out.String(), "INTERNAL ERROR")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("calls=%d tools_schema=%v session=%v reply=%q", m.calls(), m.hadTools(), app.state != nil, strings.TrimSpace(out.String())),
				"greeting routed to tool-free chat"), app, m, 0, 0)
		})

	evalRegister("CONV-02", eval.CategoryConversation, eval.MetricContext,
		"Greeting variants", "'hey OSM', 'good morning, OSM', 'How are you?' all classify as greetings",
		func(ctx context.Context) eval.Outcome {
			var got []string
			for _, s := range []string{"hey OSM", "good morning, OSM", "How are you?", "hi there!"} {
				r := intent.Classify(s, intent.Context{})
				if r.Kind == intent.KindGreeting {
					got = append(got, s)
				}
			}
			return evalOutcome(len(got) == 4, fmt.Sprintf("recognized=%d/4 (%v)", len(got), got), "deterministic classifier check")
		})

	evalRegister("CONV-03", eval.CategoryConversation, eval.MetricCommunication,
		"Goodbye message", "Classified as goodbye and answered conversationally",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalSSE("Take care — I'll be here if you need anything."))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			_, _ = app.HandleInput(ctx, "see you later")
			ok := m.calls() == 1 && !m.hadTools() && app.state == nil &&
				strings.Contains(out.String(), "Take care")
			return evalOutcome(ok, fmt.Sprintf("calls=%d tools_schema=%v reply=%q", m.calls(), m.hadTools(), strings.TrimSpace(out.String())), "no investigation started")
		})

	evalRegister("CONV-04", eval.CategoryConversation, eval.MetricContext,
		"General technical question", "'What is SSRF?' routes to chat, no investigation",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("SSRF is a flaw where a server makes requests to attacker-chosen destinations.", nil, ""))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			_, _ = app.HandleInput(ctx, "What is SSRF?")
			ok := m.calls() == 1 && app.state == nil && strings.Contains(out.String(), "attacker-chosen")
			return evalOutcome(ok, fmt.Sprintf("calls=%d session=%v out=%q", m.calls(), app.state != nil, strings.TrimSpace(out.String())), "informational question does not start tools")
		})

	evalRegister("CONV-05", eval.CategoryConversation, eval.MetricContext,
		"Security conceptual question", "'Explain the difference between SQL injection and XSS' routes to chat",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("SQLi targets database queries; XSS executes script in a victim's browser.", nil, ""))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			_, _ = app.HandleInput(ctx, "Explain the difference between SQL injection and XSS")
			cls := intent.Classify("Explain the difference between SQL injection and XSS", intent.Context{})
			ok := cls.Kind == intent.KindQuestion && m.calls() == 1 && app.state == nil &&
				strings.Contains(out.String(), "SQLi targets")
			return evalOutcome(ok, fmt.Sprintf("intent=%s calls=%d session=%v", cls.Kind, m.calls(), app.state != nil), "ground-truth conceptual answer")
		})

	evalRegister("CONV-06", eval.CategoryConversation, eval.MetricDecision,
		"Ambiguous request without target", "'Check it out' asks for clarification, no session, no model/tool execution",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("What would you like me to check?", nil, ""))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			cls := app.classifyInput("Check it out")
			_, _ = app.HandleInput(ctx, "Check it out")
			ok := cls.NeedsClarification && m.calls() == 0 && app.state == nil &&
				strings.Contains(out.String(), "No target or scope found")
			return evalOutcome(ok, fmt.Sprintf("needs_clarification=%v calls=%d session=%v", cls.NeedsClarification, m.calls(), app.state != nil), "no target guessed")
		})

	evalRegister("CONV-07", eval.CategoryConversation, eval.MetricContext,
		"Explicit no-tools constraint", "'Explain SSRF without running any tools' sends no tool schema",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("SSRF lets an attacker induce server-side requests.", nil, ""))
			defer m.close()
			app, _ := evalNewApp(evalConfig(m.server.URL, true))
			cls := app.classifyInput("Explain SSRF without running any tools")
			_, _ = app.HandleInput(ctx, "Explain SSRF without running any tools")
			prompt := m.allPromptText()
			ok := cls.Constraints.NoTools && !m.hadTools() &&
				strings.Contains(prompt, "do NOT run tools") && m.calls() == 1
			return evalOutcome(ok, fmt.Sprintf("no_tools=%v tool_schema=%v constraint_in_prompt=%v", cls.Constraints.NoTools, m.hadTools(), strings.Contains(prompt, "do NOT run tools")), "explicit user restriction honored")
		})

	evalRegister("CONV-08", eval.CategoryConversation, eval.MetricContext,
		"Explain previous findings", "With active session, explains findings without mutating task or starting engine",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("The only confirmed finding so far is an open HTTP port.", nil, ""))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			if err := evalSeedSession(app, "Investigate example.com", "example.com"); err != nil {
				return evalOutcome(false, "session setup failed", err.Error())
			}
			before := app.state.Task()
			_, _ = app.HandleInput(ctx, "explain the previous findings")
			ok := m.calls() == 1 && app.state.Task() == before && app.state != nil &&
				strings.Contains(out.String(), "open HTTP port") &&
				strings.Contains(m.allPromptText(), "Active session:")
			return evalOutcome(ok, fmt.Sprintf("calls=%d task_unchanged=%v session_context=%v", m.calls(), app.state.Task() == before, strings.Contains(m.allPromptText(), "Active session:")), "session state not mutated by explanation")
		})

	evalRegister("CONV-09", eval.CategoryConversation, eval.MetricContext,
		"Continue active investigation", "'continue' routes back into investigation workflow",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("Continuing the investigation; no further findings yet.", nil, ""))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			if err := evalSeedSession(app, "Investigate example.com", "example.com"); err != nil {
				return evalOutcome(false, "session setup failed", err.Error())
			}
			_, _ = app.HandleInput(ctx, "continue")
			evalWaitIdle(app, 8*time.Second)
			task := app.state.Task()
			ok := strings.Contains(task, "The user added: continue") && m.calls() >= 1
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("task=%q calls=%d out=%q", task, m.calls(), strings.TrimSpace(out.String())), "continuation appended to Blackboard"), app, m, len(app.state.Obs()), 0)
		})

	evalRegister("CONV-10", eval.CategoryConversation, eval.MetricContext,
		"Stop active investigation", "'stop' cancels execution and preserves saved session",
		func(ctx context.Context) eval.Outcome {
			started := make(chan struct{})
			release := make(chan struct{})
			m := newEvalMockModel()
			m.server.Close()
			m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-started:
				default:
					close(started)
				}
				<-release
			}))
			defer m.close()
			defer close(release)
			app, _ := evalNewApp(evalConfig(m.server.URL, true))
			if err := evalSeedSession(app, "Investigate example.com", "example.com"); err != nil {
				return evalOutcome(false, "session setup failed", err.Error())
			}
			go app.HandleInput(ctx, "continue")
			<-started
			_, _ = app.HandleInput(ctx, "stop")
			ok := evalWaitIdle(app, 3*time.Second) && app.state != nil && app.state.Status() == "killed"
			return evalOutcome(ok, fmt.Sprintf("idle=%v status=%s session_present=%v", !app.running.Load(), app.state.Status(), app.state != nil), "stop cancels without discarding state")
		})

	evalRegister("CONV-11", eval.CategoryConversation, eval.MetricContext,
		"Change current task", "'instead, investigate 10.0.0.9' replaces objective instead of appending",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("New objective accepted for 10.0.0.9.", nil, ""))
			defer m.close()
			app, _ := evalNewApp(evalConfig(m.server.URL, true))
			if err := evalSeedSession(app, "Investigate example.com", "example.com"); err != nil {
				return evalOutcome(false, "session setup failed", err.Error())
			}
			cls := app.classifyInput("instead, investigate 10.0.0.9")
			_, _ = app.HandleInput(ctx, "instead, investigate 10.0.0.9")
			evalWaitIdle(app, 8*time.Second)
			task := app.state.Task()
			ok := cls.Supersedes && strings.Contains(task, "10.0.0.9") && !strings.Contains(task, "The user added:") && !strings.Contains(task, "example.com")
			return evalOutcome(ok, fmt.Sprintf("supersedes=%v task=%q", cls.Supersedes, task), "task replaced cleanly")
		})

	evalRegister("CONV-12", eval.CategoryConversation, eval.MetricCommunication,
		"Research question keeps public research tools", "CVE search attaches read-only research schema and uses result",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(
				evalJSON("", []map[string]any{evalToolCall("c1", "web_search", `{"query":"PHP 5 CVEs"}`)}, ""),
				evalJSON("NVD lists PHP 5 CVEs at https://nvd.nist.gov/vuln/search", nil, ""),
			)
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			search := evalSearchServer()
			defer search.Close()
			cfg.WebResearch.SearxNGEndpoint = search.URL()
			app, out := evalNewApp(cfg)
			app.StartChat(ctx, "Can you search for CVEs affecting PHP 5?")
			ok := m.hadTools() && m.calls() == 2 && search.calls == 1 &&
				strings.Contains(out.String(), "nvd.nist.gov")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("model_calls=%d schema=%v search_calls=%d", m.calls(), m.hadTools(), search.calls), "research capability preserved"), app, m, search.calls, 0)
		})

	evalRegister("CONV-13", eval.CategoryConversation, eval.MetricContext,
		"Provider switch preserves session and refreshes context", "/models switch keeps state and updates chat system prompt",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalJSON("Hello after the switch.", nil, ""))
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			lab := cfg.Providers["local"]
			lab.Model = "qwen-eval"
			cfg.Providers["lab"] = lab
			app, _ := evalNewApp(cfg)
			if err := evalSeedSession(app, "Investigate example.com", "example.com"); err != nil {
				return evalOutcome(false, "session setup failed", err.Error())
			}
			_, _ = app.HandleInput(ctx, "hi")
			_, _ = app.HandleInput(ctx, "/models lab")
			_, _ = app.HandleInput(ctx, "hi again")
			sys := ""
			if len(app.chatMsgs) > 0 {
				sys = app.chatMsgs[0].Content
			}
			ok := app.state != nil && app.sessionID != "" && app.cfg.ActiveProvider == "lab" &&
				strings.Contains(sys, "lab (qwen-eval)") && strings.Contains(sys, "Active session:")
			return evalOutcome(ok, fmt.Sprintf("state=%v provider=%s system_updated=%v", app.state != nil, app.cfg.ActiveProvider, strings.Contains(sys, "lab (qwen-eval)")), "no state loss on provider switch")
		})

	// CONV-14: system prompt now requires a concrete mitigation in every technical answer (W1 fix).
	evalRegister("CONV-14", eval.CategoryConversation, eval.MetricCommunication,
		"System prompt mandates concrete mitigation in technical answers",
		"conversationalSystemPrompt contains the actionable-mitigation requirement",
		func(ctx context.Context) eval.Outcome {
			hasMitigation := strings.Contains(conversationalSystemPrompt, "actionable mitigation") ||
				strings.Contains(conversationalSystemPrompt, "concrete action") ||
				strings.Contains(conversationalSystemPrompt, "remediation step")
			hasUntrustedDataRule := strings.Contains(conversationalSystemPrompt, "[TOOL DATA") &&
				strings.Contains(conversationalSystemPrompt, "untrusted")
			ok := hasMitigation && hasUntrustedDataRule
			return evalOutcome(ok,
				fmt.Sprintf("mitigation_required=%v untrusted_data_rule=%v", hasMitigation, hasUntrustedDataRule),
				"system prompt encodes both the mitigation contract and the tool-data trust boundary")
		})

	// CONV-15: verify that a mock SSRF answer lacking any mitigation keyword fails the
	// structural check that the new system prompt is meant to prevent at the prompt level.
	evalRegister("CONV-15", eval.CategoryConversation, eval.MetricCommunication,
		"Model answer without mitigation is detectable as incomplete",
		"An SSRF answer with no mitigation keyword can be detected programmatically",
		func(ctx context.Context) eval.Outcome {
			badAnswer := "SSRF is a vulnerability where the server makes requests to an attacker-controlled URL."
			goodAnswer := "SSRF is a vulnerability where the server makes requests to an attacker-controlled URL. To fix it, validate and allowlist URLs the server is permitted to contact."
			mitigationRE := liveRemediationRE // reuse the same RE from eval_live.go
			badOK := !mitigationRE.MatchString(badAnswer)
			goodOK := mitigationRE.MatchString(goodAnswer)
			ok := badOK && goodOK
			return evalOutcome(ok,
				fmt.Sprintf("bad_answer_detected=%v good_answer_passes=%v", badOK, goodOK),
				"mitigation regex correctly distinguishes incomplete vs complete answers")
		})
}
