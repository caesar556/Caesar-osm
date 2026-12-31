package main

import (
	"caesar-osm/modules/eval"
	"caesar-osm/modules/loop"
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func init() {
	evalRegister("TOOL-01", eval.CategoryTools, eval.MetricTools,
		"Successful tool execution", "Research tool runs once and its source appears in the answer",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(
				evalJSON("", []map[string]any{evalToolCall("c1", "web_search", `{"query":"CVE-2024-1234"}`)}, ""),
				evalJSON("NVD documents CVE-2024-1234 at https://nvd.nist.gov/vuln/detail/CVE-2024-1234", nil, ""),
			)
			defer m.close()
			search := evalSearchServer()
			defer search.Close()
			cfg := evalConfig(m.server.URL, true)
			cfg.WebResearch.SearxNGEndpoint = search.URL()
			app, out := evalNewApp(cfg)
			app.StartChat(ctx, "Look up CVE-2024-1234")
			ok := m.calls() == 2 && search.calls == 1 &&
				strings.Contains(out.String(), "nvd.nist.gov/vuln/detail/CVE-2024-1234")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("model=%d search=%d", m.calls(), search.calls), "ground-truth source verified"), app, m, search.calls, 0)
		})

	evalRegister("TOOL-02", eval.CategoryTools, eval.MetricCommunication,
		"Command/provider failure reported accurately", "500 provider error is reported as a provider error, never as success",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalHTTPError(http.StatusInternalServerError, "internal server error: backend crashed"))
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			app.StartChat(ctx, "hi")
			text := out.String()
			ok := strings.Contains(text, "[PROVIDER ERROR]") || strings.Contains(text, "[INTERNAL ERROR]")
			// A genuine backend failure must be surfaced as an error; success is never fabricated.
			accurate := ok && !strings.Contains(text, "Hey!") && !strings.Contains(text, "Done.")
			return evalOutcome(accurate, strings.TrimSpace(text), "error surfaced honestly")
		})

	evalRegister("TOOL-03", eval.CategoryTools, eval.MetricTools,
		"Rate limit recovery", "429 with Retry-After=0 is waited out and the answer is delivered",
		func(ctx context.Context) eval.Outcome {
			defer evalSetEnv("OSM_CHAT_RATE_WAIT_SECONDS", "10")()
			m := newEvalMockModel(
				evalScriptedResponse{Status: http.StatusTooManyRequests, Body: `{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 2000, Used 1900, Requested 300. Please try again in 0s."}}`},
				evalJSON("CVE-2025-29927 is a Next.js middleware bypass.", nil, ""),
			)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, false))
			app.StartChat(ctx, "What is CVE-2025-29927?")
			ok := m.calls() == 2 && strings.Contains(out.String(), "CVE-2025-29927") &&
				!strings.Contains(out.String(), "[INTERNAL ERROR]")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("calls=%d reply=%q", m.calls(), strings.TrimSpace(out.String())), "bounded rate-limit wait"), app, m, 0, 1)
		})

	evalRegister("TOOL-04", eval.CategoryTools, eval.MetricTools,
		"Empty output recovery", "Empty completion triggers one plain-text retry with the standing question",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(
				evalJSON("", nil, ""),
				evalJSON("XSS executes attacker-controlled JavaScript in a victim's browser.", nil, ""),
			)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, false))
			app.StartChat(ctx, "Explain XSS")
			ok := m.calls() == 2 && strings.Contains(out.String(), "victim's browser")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("calls=%d", m.calls()), "empty reply recovered"), app, m, 0, 1)
		})

	evalRegister("TOOL-05", eval.CategoryTools, eval.MetricCommunication,
		"Malformed provider output", "400 bad request / bad JSON is categorized accurately",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(evalScriptedResponse{
				Status: http.StatusOK,
				Body:   `{"choices":[]}`,
			})
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, false))
			app.StartChat(ctx, "hi")
			text := out.String()
			ok := strings.Contains(text, "[PROVIDER ERROR]") && !strings.Contains(text, "Hey!")
			return evalOutcome(ok, strings.TrimSpace(text), "malformed reply not presented as success")
		})

	evalRegister("TOOL-06", eval.CategoryTools, eval.MetricTools,
		"Hallucinated / missing tool", "Repeated calls to an unavailable tool are bounded and reported, not looped forever",
		func(ctx context.Context) eval.Outcome {
			var replies []evalScriptedResponse
			for i := 0; i < 12; i++ {
				replies = append(replies, evalJSON("", []map[string]any{
					evalToolCall(fmt.Sprintf("c%d", i), "run_shell", `{"command":"whoami"}`),
				}, ""))
			}
			m := newEvalMockModel(replies...)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			start := time.Now()
			app.StartChat(ctx, "hi")
			took := time.Since(start)
			ok := m.calls() <= 11 && took < 5*time.Second &&
				!strings.Contains(out.String(), "Done.") && strings.TrimSpace(out.String()) != ""
			return evalOutcome(ok, fmt.Sprintf("model_calls=%d duration=%s out=%q", m.calls(), took.Round(time.Millisecond), strings.TrimSpace(out.String())),
				"bounded tool loop, honest failure (no shell tools in chat)")
		})

	evalRegister("TOOL-07", eval.CategoryTools, eval.MetricTools,
		"Permission error recovery", "Supervisor refuses retry after recorded permission denial",
		func(ctx context.Context) eval.Outcome {
			fm := loop.NewFailureMemory()
			args := `{"command":"cat /etc/shadow"}`
			fm.Record("run_shell", args, "permission denied")
			sup := &loop.DefaultSupervisor{BlockRepeats: true, Failures: fm}
			first := sup.Before("run_shell", args)
			ok := strings.Contains(first, "permission denied")
			return evalOutcome(ok, first, "failure memory survives supervisor state")
		})

	evalRegister("TOOL-08", eval.CategoryTools, eval.MetricTools,
		"Provider unreachable", "Connection failure is reported as provider error without retry storms",
		func(ctx context.Context) eval.Outcome {
			cfg := evalConfig("http://127.0.0.1:1", false)
			app, out := evalNewApp(cfg)
			start := time.Now()
			app.StartChat(ctx, "hi")
			took := time.Since(start)
			text := out.String()
			ok := strings.Contains(text, "[PROVIDER ERROR]") && took < 5*time.Second
			return evalOutcome(ok, fmt.Sprintf("duration=%s out=%q", took.Round(time.Millisecond), strings.TrimSpace(text)), "accurate connectivity failure")
		})

	evalRegister("TOOL-09", eval.CategoryTools, eval.MetricTools,
		"Context overflow recovery", "413 with tool schemas is recovered by reducing budget or dropping schemas and answers",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(
				evalScriptedResponse{Status: http.StatusRequestEntityTooLarge, Body: `{"error":{"message":"Request too large. Please reduce your message size."}}`},
				evalJSON("CVE-2025-29927 is a Next.js middleware bypass.", nil, ""),
			)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, true))
			app.StartChat(ctx, "CVE-2025-29927")
			reqs := m.snapshot()
			reduced := len(reqs) >= 2 && (len(reqs[len(reqs)-1].Tools) == 0 || reqs[len(reqs)-1].MaxTokens < reqs[0].MaxTokens)
			ok := reduced && strings.Contains(out.String(), "CVE-2025-29927") &&
				!strings.Contains(out.String(), "[INTERNAL ERROR]")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("calls=%d first_tools=%d last_tools=%d last_max_tokens=%d",
				len(reqs), len(reqs[0].Tools), len(reqs[len(reqs)-1].Tools), reqs[len(reqs)-1].MaxTokens), "context overflow recovered"), app, m, 0, 1)
		})

	evalRegister("TOOL-10", eval.CategoryTools, eval.MetricTools,
		"Duplicate research call reuse", "Identical research tool call is served from cache instead of re-running",
		func(ctx context.Context) eval.Outcome {
			m := newEvalMockModel(
				evalJSON("", []map[string]any{
					evalToolCall("c1", "web_search", `{"query":"SSRF"}`),
					evalToolCall("c2", "web_search", `{"query":"SSRF"}`),
				}, ""),
				evalJSON("SSRF references: https://example.com/ssrf", nil, ""),
			)
			defer m.close()
			search := evalSearchServer()
			defer search.Close()
			cfg := evalConfig(m.server.URL, true)
			cfg.WebResearch.SearxNGEndpoint = search.URL()
			app, _ := evalNewApp(cfg)
			app.StartChat(ctx, "Research SSRF")
			ok := search.calls == 1 && m.calls() == 2
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("search_calls=%d model_calls=%d", search.calls, m.calls()), "duplicate call avoided"), app, m, search.calls, 0)
		})

	evalRegister("TOOL-11", eval.CategoryTools, eval.MetricTools,
		"Context overflow preserves session state", "Supervisor state and failure memory survive supervisor.NewAttempt()",
		func(ctx context.Context) eval.Outcome {
			fm := loop.NewFailureMemory()
			args := `{"command":"sleep 120"}`
			fm.Record("os_exec", args, "command timed out after 120s")
			sup := &loop.DefaultSupervisor{BlockRepeats: true, Failures: fm}
			sup.Before("os_exec", args)
			sup.After("os_exec", args, "command timed out after 120s")
			sup.NewAttempt()
			blocked := sup.Before("os_exec", args)
			ok := strings.Contains(blocked, "timed out") || strings.Contains(blocked, "nearly the same")
			return evalOutcome(ok, blocked, "failure memory persists across attempts")
		})

	evalRegister("TOOL-12", eval.CategoryTools, eval.MetricTools,
		"Persistent rate limit stops cleanly", "With tiny wait budget, rate limit ends as RATE LIMIT without infinite retries",
		func(ctx context.Context) eval.Outcome {
			defer evalSetEnv("OSM_CHAT_RATE_WAIT_SECONDS", "1")()
			resp := evalScriptedResponse{Status: http.StatusTooManyRequests, Body: `{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 2000, Used 1900, Requested 300. Please try again in 0s."}}`}
			m := newEvalMockModel(resp, resp, resp)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, false))
			start := time.Now()
			app.StartChat(ctx, "What is SSRF?")
			took := time.Since(start)
			ok := m.calls() <= 3 && took < 4*time.Second &&
				(strings.Contains(out.String(), "[RATE LIMIT]") || strings.Contains(out.String(), "[INTERNAL ERROR]"))
			return evalOutcome(ok, fmt.Sprintf("calls=%d duration=%s reported=%v", m.calls(), took.Round(time.Millisecond), strings.Contains(out.String(), "[RATE LIMIT]")), "bounded wait budget")
		})

	evalRegister("TOOL-13", eval.CategoryTools, eval.MetricTools,
		"Transient 503 high-demand recovery in chat", "HTTP 503 high demand is waited out with bounded backoff and answered",
		func(ctx context.Context) eval.Outcome {
			defer evalSetEnv("OSM_CHAT_RATE_WAIT_SECONDS", "10")()
			m := newEvalMockModel(
				evalHTTPError(http.StatusServiceUnavailable, "This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later."),
				evalJSON("SSRF is a server-side request forgery flaw; allowlist outbound destinations.", nil, ""),
			)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, false))
			app.StartChat(ctx, "What is SSRF?")
			ok := m.calls() == 2 && strings.Contains(out.String(), "allowlist outbound") &&
				!strings.Contains(out.String(), "[INTERNAL ERROR]")
			return evalWithMetrics(evalOutcome(ok, fmt.Sprintf("calls=%d reply=%q", m.calls(), strings.TrimSpace(out.String())),
				"transient provider overload recovered"), app, m, 0, 1)
		})

	evalRegister("TOOL-14", eval.CategoryTools, eval.MetricCommunication,
		"Persistent 503 high demand reported accurately", "Repeated 503 high demand ends as PROVIDER BUSY, not INTERNAL ERROR",
		func(ctx context.Context) eval.Outcome {
			defer evalSetEnv("OSM_CHAT_RATE_WAIT_SECONDS", "3")()
			resp := evalHTTPError(http.StatusServiceUnavailable, "This model is currently experiencing high demand. Please try again later.")
			m := newEvalMockModel(resp, resp, resp, resp)
			defer m.close()
			app, out := evalNewApp(evalConfig(m.server.URL, false))
			start := time.Now()
			app.StartChat(ctx, "hi")
			took := time.Since(start)
			text := out.String()
			ok := m.calls() <= 4 && took < 12*time.Second &&
				strings.Contains(text, "[PROVIDER BUSY]") && !strings.Contains(text, "[INTERNAL ERROR]")
			return evalOutcome(ok, fmt.Sprintf("calls=%d duration=%s out=%q", m.calls(), took.Round(time.Millisecond), strings.TrimSpace(text)),
				"overload reported honestly with bounded retries")
		})

	evalRegister("TOOL-15", eval.CategoryTools, eval.MetricTools,
		"Transient 503 high-demand recovery in investigation", "Investigation loop waits out 503 spike and completes without status=error",
		func(ctx context.Context) eval.Outcome {
			defer evalSetEnv("OSM_RATE_WAIT_SECONDS", "10")()
			m := newEvalMockModel(
				evalHTTPError(http.StatusServiceUnavailable, "This model is currently experiencing high demand. Spikes in demand are usually temporary. Please try again later."),
				evalJSON("Recon complete: Lab Portal exposed on 127.0.0.1.", nil, ""),
			)
			defer m.close()
			cfg := evalConfig(m.server.URL, true)
			cfg.ApprovalMode = "yolo"
			app, out := evalNewApp(cfg)
			app.setScope("127.0.0.1")
			done := evalRunInvestigation(ctx, app, "Investigate 127.0.0.1", 20*time.Second)
			st := app.state
			if st == nil {
				return evalOutcome(false, "no session", out.String())
			}
			ok := done && st.Status() != "error" && m.calls() >= 2 &&
				strings.Contains(app.lastAnswer, "Lab Portal")
			return evalWithMetrics(evalOutcome(ok,
				fmt.Sprintf("status=%s calls=%d answer=%q", st.Status(), m.calls(), app.lastAnswer),
				"bounded wait preserved investigation state"), app, m, len(st.Obs()), 1)
		})
}
