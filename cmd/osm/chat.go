package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

const conversationalSystemPrompt = `You are Caesar OSM, an autonomous security investigation assistant and knowledgeable security partner.

Style & tone:
- Speak naturally, warmly, and concisely like a skilled human colleague.
- When the user greets you (e.g. "hi", "hello", "how are you?") or makes casual conversation, respond like a friendly human — brief, natural, and approachable. Do NOT dump command manuals or refuse to chat just because no target is set.
- When the user asks security questions (concepts, methodologies, vulnerabilities, remediation, tool usage), answer clearly and accurately.
- When asked what you can do or how you test/exploit authorized targets, explain Caesar OSM's workflow: explicit scope allowlist (/scope or target in prompt) -> recon & attack-surface mapping -> vulnerability scanning (nuclei, crawl, HTTP probing) -> hypothesis-driven verification via exploit_attempt (with prerequisite, scope, human-approval, and evidence gates) and prove_* tools -> verified findings & reports (/report).
- For current, unfamiliar, or version-specific technical/security questions (including CVEs, advisories, scripts, and compatibility), use the public web research tools when available. Read primary sources and include source URLs in the answer. These tools research public information; they do not test targets.
- If the user wants to run an active security investigation, let them know they can simply name a domain, IP, CIDR, or URL (for example, "Investigate example.com") or set a scope with /scope <target>.
- IMPORTANT: In this conversational mode you do NOT have shell or filesystem tools attached. NEVER invent, guess, or fabricate directory listings, file contents, command outputs, or scan results. If the user asks to run a local shell command (such as ls, pwd, cat), tell them to prefix it with ! (for example: !ls) or start an investigation.`

// isConversationalGreeting returns true for short casual greetings/smalltalk that should
// be answered conversationally even when an investigation session is already active.
func isConversationalGreeting(input string) bool {
	s := strings.ToLower(strings.TrimSpace(input))
	s = strings.TrimRight(s, "!?.,")
	switch s {
	case "hi", "hello", "hey", "yo", "sup", "hola", "salam", "assalamualaikum",
		"good morning", "good afternoon", "good evening",
		"how are you", "how r u", "whats up", "what's up",
		"who are you", "what are you", "thanks", "thank you", "thx", "ty", "ok", "okay", "cool", "nice":
		return true
	}
	return false
}

// StartChat runs a conversational LLM turn without requiring a target or scope.
// It streams tokens via EventBus and maintains multi-turn history in a.chatMsgs.
func (a *App) StartChat(ctx context.Context, input string) {
	bus := NewEventBus()
	gw, _, execCfg, err := a.cfg.BuildGateway(
		bus.ModelStreamer(),
		func(why string) {
			bus.EmitCritical(UIEvent{Kind: EvBusy, Text: why})
		},
	)
	if err != nil {
		bus.Close()
		a.ui.Err("Failed to initialize model provider: " + err.Error())
		return
	}
	a.attachGatewayUsage(gw)
	defer a.ui.StopActivity()

	a.mu.Lock()
	if len(a.chatMsgs) == 0 {
		sys := conversationalSystemPrompt
		if a.state != nil && a.policy != nil {
			sys += fmt.Sprintf("\n\nActive session: %s (scope: %s, status: %s).",
				a.sessionID, a.policy.Scope().String(), a.state.Status())
		}
		a.chatMsgs = append(a.chatMsgs, model.Msg{Role: "system", Content: sys})
	}
	a.chatMsgs = append(a.chatMsgs, model.Msg{Role: "user", Content: input})
	msgs := make([]model.Msg, len(a.chatMsgs))
	copy(msgs, a.chatMsgs)
	effort := cmp.Or(a.effortOverride, execCfg.Effort, "medium")
	maxTok := execCfg.MaxTokens
	if maxTok <= 0 {
		maxTok = 2048
	}
	a.mu.Unlock()

	runCtx, cancel := context.WithCancel(ctx)
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()

	a.running.Store(true)
	bus.StartDispatcher(runCtx, a.ui.HandleEvent)

	defer func() {
		bus.Close()
		a.running.Store(false)
		a.mu.Lock()
		a.cancel = nil
		a.mu.Unlock()
		cancel()
	}()

	msgs, answer, err := a.completeChat(runCtx, gw.For("executor"), msgs, model.Params{
		MaxTokens: maxTok,
		Effort:    effort,
	}, bus)
	if err != nil {
		bus.EmitCritical(UIEvent{Kind: EvDone, Err: err})
		return
	}
	answer = strings.TrimSpace(answer)

	a.mu.Lock()
	a.chatMsgs = msgs
	a.lastAnswer = answer
	a.mu.Unlock()

	bus.EmitCritical(UIEvent{Kind: EvAnswer, Text: answer})
}

// runBTW answers a quick side question using current context without mutating investigation state.
func (a *App) runBTW(ctx context.Context, question string) {
	question = strings.TrimSpace(question)
	if question == "" {
		a.ui.Warn("Usage: /btw <question>")
		return
	}

	bus := NewEventBus()
	gw, _, execCfg, err := a.cfg.BuildGateway(
		bus.ModelStreamer(),
		func(why string) {
			bus.EmitCritical(UIEvent{Kind: EvBusy, Text: why})
		},
	)
	if err != nil {
		bus.Close()
		a.ui.Err("Failed to initialize model provider: " + err.Error())
		return
	}
	a.attachGatewayUsage(gw)
	defer a.ui.StopActivity()

	a.mu.Lock()
	var msgs []model.Msg
	msgs = append(msgs, model.Msg{
		Role:    "system",
		Content: "You are Caesar OSM answering a quick side question (/btw). Be concise, direct, and helpful. For current, unfamiliar, or version-specific technical/security questions, use the public web research tools when available, read primary sources, and include source URLs. These tools do public research only; they do not test targets.",
	})
	if a.state != nil {
		snap := a.state.Snapshot()
		msgs = append(msgs, model.Msg{
			Role: "system",
			Content: fmt.Sprintf("Context — Session: %s, Scope: %s, Status: %s, Steps: %d, Findings: %d.",
				a.sessionID, snap.Scope, snap.Status, snap.Steps, len(snap.Findings)),
		})
	}
	// Include last few chat turns if any.
	if len(a.chatMsgs) > 1 {
		start := max(1, len(a.chatMsgs)-6)
		msgs = append(msgs, a.chatMsgs[start:]...)
	}
	msgs = append(msgs, model.Msg{Role: "user", Content: question})
	maxTok := execCfg.MaxTokens
	if maxTok <= 0 {
		maxTok = 1024
	}
	a.mu.Unlock()

	bus.StartDispatcher(ctx, a.ui.HandleEvent)
	defer bus.Close()

	msgs, answer, err := a.completeChat(ctx, gw.For("executor"), msgs, model.Params{
		MaxTokens: maxTok,
		Effort:    "low",
	}, bus)
	if err != nil {
		bus.EmitCritical(UIEvent{Kind: EvDone, Err: err})
		return
	}

	answer = strings.TrimSpace(answer)
	a.mu.Lock()
	a.lastAnswer = answer
	a.mu.Unlock()
	bus.EmitCritical(UIEvent{Kind: EvAnswer, Text: answer})
}

// maxChatContextMessages bounds the conversation forwarded to the model. Full
// history is still retained locally for /export and /context.
const maxChatContextMessages = 12

// defaultChatRateLimitWait bounds total time spent waiting for provider
// per-minute windows within one conversational turn. Override with
// OSM_CHAT_RATE_WAIT_SECONDS (0/unset = default).
const defaultChatRateLimitWait = 5 * time.Minute

func chatRateLimitWait() time.Duration {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv("OSM_CHAT_RATE_WAIT_SECONDS"))); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return defaultChatRateLimitWait
}

// boundedChatMessages builds a compact, tool-call-safe copy of msgs for one model
// request: no reasoning replay, older turns dropped, old tool outputs bounded.
func boundedChatMessages(msgs []model.Msg) []model.Msg {
	out := make([]model.Msg, len(msgs))
	copy(out, msgs)
	for i := range out {
		out[i].Reasoning = ""
		if out[i].Role == "tool" {
			out[i].Content = truncateChatText(out[i].Content, 1200)
		}
	}
	if len(out) <= maxChatContextMessages {
		return out
	}
	start := len(out) - maxChatContextMessages
	for start < len(out) && out[start].Role == "tool" {
		start++
	}
	if start >= len(out)-1 {
		return out
	}
	var system []model.Msg
	for _, m := range out {
		if m.Role == "system" {
			system = append(system, m)
		}
	}
	return append(system, out[start:]...)
}

// completeChat attaches only read-only public research tools to conversational turns.
// It does not expose shell, target, or exploit tools in free-form chat.
func (a *App) completeChat(ctx context.Context, provider model.Provider, msgs []model.Msg, params model.Params, bus *EventBus) ([]model.Msg, string, error) {
	if provider == nil {
		return msgs, "", fmt.Errorf("model provider is unavailable")
	}
	// Leave room for prompt and tool results under hosted-provider TPM caps.
	if params.MaxTokens <= 0 || params.MaxTokens > 512 {
		params.MaxTokens = 512
	}
	params.Operation = "chat_research"
	for i := range msgs {
		if msgs[i].Role == "tool" {
			msgs[i].Content = truncateChatText(msgs[i].Content, 1200)
		}
	}
	var researchTools *tools.Tools
	var cleanup func()
	var schema json.RawMessage
	if provider.Capabilities().NativeToolCalling {
		if dir, err := os.MkdirTemp("", "caesar-osm-chat-research-"); err == nil {
			cfg := a.cfg.WebResearch
			researchTools = &tools.Tools{Extra: &tools.Extra{
				RunDir: dir, Investigation: "chat",
				WebResearch: tools.WebResearchConfig{
					GoogleAPIKey: cfg.GoogleAPIKey, GoogleCSEID: cfg.GoogleCSEID,
					NVDAPIKey: cfg.NVDAPIKey, GitHubToken: cfg.GitHubToken,
					SearxNGEndpoint: cfg.SearxNGEndpoint,
					MaxResults:      cfg.MaxResults, TimeoutSeconds: cfg.TimeoutSeconds,
				},
			}}
			cleanup = func() { _ = os.RemoveAll(dir) }
			researchTools.Call(ctx, "load", `{"name":"web_research"}`)
			schema = tools.PublicResearchSchemas()
		}
	}
	if cleanup != nil {
		defer cleanup()
	}

	toolCalls := 0
	seenCalls := map[string]string{} // name + args -> compacted result, prevents duplicate work
	seenResults := map[string]bool{} // identical compacted payloads seen in this operation
	rateWaited := time.Duration(0)
	rateBudget := chatRateLimitWait()
	for turn := 0; turn < 14; turn++ {
		if turn == 0 {
			bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "OSM is thinking..."})
		} else {
			bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "Preparing response..."})
		}
		rep, err := provider.Complete(ctx, boundedChatMessages(msgs), schema, params)
		// Wait out provider per-minute windows and continue the same operation
		// instead of cutting the user's work off after a few short retries.
		for err != nil && ctx.Err() == nil {
			_, _, _, wait, hasLimit := model.RateLimitDetails(err)
			if !hasLimit && !isRateLimitText(err.Error()) {
				break
			}
			if wait < 0 {
				wait = 3 * time.Second
			}
			if wait > 30*time.Second {
				wait = 30 * time.Second
			}
			if rateWaited+wait > rateBudget {
				var rl *model.RateLimitError
				if errors.As(err, &rl) {
					return msgs, "", err
				}
				return msgs, "", &model.RateLimitError{RetryAfter: wait, Cause: err}
			}
			rateWaited += wait
			bus.EmitCritical(UIEvent{Kind: EvBusy, Text: fmt.Sprintf("waiting %s for the provider window, then continuing (%s / %s)",
				wait.Round(time.Second), rateWaited.Round(time.Second), rateBudget.Round(time.Second))})
			select {
			case <-time.After(wait + time.Duration(rand.Int63n(int64(wait)/5+1))):
			case <-ctx.Done():
				return msgs, "", err
			}
			rep, err = provider.Complete(ctx, boundedChatMessages(msgs), schema, params)
		}
		if err != nil {
			return msgs, "", err
		}
		a.usage.Record("executor", rep)
		msg := rep.Msg
		msgs = append(msgs, msg)
		if len(msg.ToolCalls) == 0 {
			return msgs, msg.Content, nil
		}
		if researchTools == nil {
			return msgs, msg.Content, nil
		}
		bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "Searching the web..."})
		limitReached := false
		for _, call := range msg.ToolCalls {
			id := bus.NextExecID()
			args := compactChatResearchArgs(call.Function.Name, call.Function.Arguments)
			bus.EmitCritical(UIEvent{Kind: EvToolStart, ExecID: id, Tool: call.Function.Name, Args: args})
			var result tools.Result
			key := call.Function.Name + "\x00" + args
			if cached, ok := seenCalls[key]; ok {
				result = tools.Result{Out: cached, Ran: true}
			} else if toolCalls >= 12 {
				limitReached = true
				result = tools.Result{Out: "(not run: public research call limit reached)"}
			} else {
				toolCalls++
				started := time.Now()
				result = researchTools.Call(ctx, call.Function.Name, args)
				result.Took = time.Since(started)
				compacted := compactChatResearchResult(call.Function.Name, result.Out)
				seenCalls[key] = compacted
				if seenResults[compacted] {
					result.Out = `{"status":"duplicate","note":"identical to a result already returned in this reply; use the earlier source"}`
				} else {
					seenResults[compacted] = true
					result.Out = compacted
				}
			}
			bus.EmitCritical(UIEvent{Kind: EvToolDone, ExecID: id, Tool: call.Function.Name, Args: args, Out: result.Out, Result: result})
			msgs = append(msgs, model.Msg{Role: "tool", ToolCallID: call.ID, Content: result.Out})
		}
		if limitReached {
			msgs = append(msgs, model.Msg{Role: "user", Content: "[osm] The public research call limit for this reply has been reached. Summarize the sources and findings already returned."})
			schema = nil
		}
		bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "Processing search results..."})
	}
	return msgs, "", fmt.Errorf("public research tool loop exceeded its reply limit")
}

func compactChatResearchArgs(name, raw string) string {
	var args map[string]any
	if err := json.Unmarshal([]byte(raw), &args); err != nil || args == nil {
		return raw
	}
	switch name {
	case "web_search":
		args["limit"] = 3
	case "web_research":
		args["max_queries"], args["max_pages"] = 2, 2
	}
	b, err := json.Marshal(args)
	if err != nil {
		return raw
	}
	return string(b)
}

func compactChatResearchResult(name, raw string) string {
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return truncateChatText(raw, 3500)
	}
	switch name {
	case "web_search":
		if hits, ok := out["hits"].([]any); ok {
			deduped := make([]any, 0, min(len(hits), 3))
			seen := map[string]bool{}
			for _, item := range hits {
				hit, ok := item.(map[string]any)
				if !ok {
					continue
				}
				url, _ := hit["url"].(string)
				key := normalizeResearchURL(url)
				if key == "" || seen[key] {
					continue
				}
				seen[key] = true
				clean := map[string]any{"title": hit["title"], "url": url, "provider": hit["provider"]}
				if snippet, ok := hit["snippet"].(string); ok {
					clean["snippet"] = truncateChatText(snippet, 180)
				}
				deduped = append(deduped, clean)
				if len(deduped) >= 3 {
					break
				}
			}
			out["hits"] = deduped
		}
		delete(out, "query")
		delete(out, "note")
		if out["status"] == "ok" {
			delete(out, "providers")
		}
	case "web_open":
		delete(out, "artifact_path")
		delete(out, "body_hash")
		delete(out, "links")
		if text, ok := out["extracted_text"].(string); ok {
			out["extracted_text"] = truncateChatText(text, 2500)
		}
		if blocks, ok := out["code_blocks"].([]any); ok {
			if len(blocks) > 2 {
				blocks = blocks[:2]
			}
			for _, item := range blocks {
				if block, ok := item.(map[string]any); ok {
					if text, ok := block["content"].(string); ok {
						block["content"] = truncateChatText(text, 800)
					}
					if text, ok := block["context"].(string); ok {
						block["context"] = truncateChatText(text, 160)
					}
				}
			}
			out["code_blocks"] = blocks
		}
	case "web_research":
		delete(out, "correlations")
		for _, key := range []string{"queries", "documents", "findings", "provider_status", "next_steps"} {
			if items, ok := out[key].([]any); ok {
				maxItems := 4
				if key == "provider_status" {
					maxItems = 5
				}
				if len(items) > maxItems {
					items = items[:maxItems]
				}
				if key == "findings" {
					for _, item := range items {
						if finding, ok := item.(map[string]any); ok {
							delete(finding, "conditions")
							delete(finding, "affected_ranges")
							delete(finding, "prerequisites")
							delete(finding, "exploit_conditions")
							delete(finding, "references")
						}
					}
				}
				out[key] = items
			}
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return truncateChatText(raw, 2600)
	}
	serialized := string(b)
	if len([]rune(serialized)) > 2600 {
		bounded, _ := json.Marshal(map[string]string{
			"status": "truncated",
			"result": truncateChatText(serialized, 1800),
		})
		return string(bounded)
	}
	return serialized
}

func normalizeResearchURL(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimRight(s, "/")
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	return s
}

func truncateChatText(text string, maxChars int) string {
	runes := []rune(text)
	if len(runes) <= maxChars {
		return text
	}
	const suffix = "… [truncated]"
	suffixRunes := len([]rune(suffix))
	if maxChars <= suffixRunes {
		return string(runes[:maxChars])
	}
	return string(runes[:maxChars-suffixRunes]) + suffix
}

// clearConversation resets chat history and active session state (/new, /clear).
func (a *App) clearConversation(clearScreen bool) {
	if a.running.Load() {
		a.CancelActive()
	}
	a.mu.Lock()
	if a.audit != nil {
		_ = a.audit.Close()
		a.audit = nil
	}
	a.sessionID = ""
	a.sessionDir = ""
	a.state = nil
	a.policy = nil
	a.tools = nil
	a.engine = nil
	a.graph = nil
	a.reconMap = nil
	a.chatMsgs = nil
	a.msgs = nil
	a.pendingScope = ""
	a.activeGoal = ""
	a.lastAnswer = ""
	a.sessionAllowedTools = nil
	a.mu.Unlock()
	if clearScreen {
		a.ui.ClearScreen()
		a.showBanner()
	}
	a.ui.Success("Started a fresh conversation.")
}

// compactConversation trims intermediate messages to free context space (/compact).
func (a *App) compactConversation() {
	a.mu.Lock()
	before := len(a.chatMsgs)
	if before <= 3 {
		a.mu.Unlock()
		a.ui.Info("Nothing to compact yet.")
		return
	}
	// Keep system prompt + last 4 messages (2 turns).
	kept := make([]model.Msg, 0, 5)
	kept = append(kept, a.chatMsgs[0])
	kept = append(kept, a.chatMsgs[before-4:]...)
	a.chatMsgs = kept
	after := len(a.chatMsgs)
	a.mu.Unlock()
	a.ui.Success(fmt.Sprintf("Compacted conversation: %d messages -> %d", before, after))
}

// showContext displays context window budget and estimated message token usage (/context).
func (a *App) showContext() {
	a.mu.Lock()
	msgs := make([]model.Msg, len(a.chatMsgs))
	copy(msgs, a.chatMsgs)
	p := a.cfg.Providers[a.cfg.ActiveProvider]
	eng := a.engine
	a.mu.Unlock()

	win := p.ContextTokens
	if win <= 0 {
		win = 32768
	}
	totalChars := 0
	for _, m := range msgs {
		totalChars += len(m.Content)
	}
	estTokens := totalChars / 4

	var schemaBytes int
	if eng != nil {
		var raw json.RawMessage = eng.Schema()
		schemaBytes = len(raw)
	}

	rows := [][]string{
		{"Provider / Model", fmt.Sprintf("%s (%s)", a.cfg.ActiveProvider, cmp.Or(p.Model, "default"))},
		{"Context Window", fmt.Sprintf("%d tokens", win)},
		{"Chat Messages", fmt.Sprintf("%d", len(msgs))},
		{"Estimated Chat Tokens", fmt.Sprintf("~%d tokens (%d chars)", estTokens, totalChars)},
		{"Tool Schema Size", fmt.Sprintf("%d bytes (~%d tokens)", schemaBytes, schemaBytes/4)},
	}
	a.ui.RenderTable([]string{"Context Metric", "Value"}, rows)
}

// showCost displays token usage and call counts per role (/cost).
func (a *App) showCost() {
	snap := a.usage.Snapshot()
	if len(snap) == 0 {
		a.ui.Info("No LLM calls recorded in this session yet.")
		return
	}
	var rows [][]string
	var totalIn, totalOut, totalCalls int
	for role, ru := range snap {
		rows = append(rows, []string{
			role,
			fmt.Sprintf("%d", ru.Calls),
			fmt.Sprintf("%d", ru.PromptTokens),
			fmt.Sprintf("%d", ru.GenTokens),
			fmt.Sprintf("%d", ru.PromptTokens+ru.GenTokens),
		})
		totalIn += ru.PromptTokens
		totalOut += ru.GenTokens
		totalCalls += ru.Calls
	}
	rows = append(rows, []string{
		"TOTAL",
		fmt.Sprintf("%d", totalCalls),
		fmt.Sprintf("%d", totalIn),
		fmt.Sprintf("%d", totalOut),
		fmt.Sprintf("%d", totalIn+totalOut),
	})
	a.ui.RenderTable([]string{"Role", "Calls", "Prompt Tokens", "Completion Tokens", "Total Tokens"}, rows)

	samples, rateEvents := a.usageSamples()
	if len(samples) == 0 {
		return
	}
	var recent [][]string
	var in, out int
	for _, s := range samples {
		in += s.PromptTokens
		out += s.GenTokens
	}
	recent = append(recent, []string{
		"recent attempts", fmt.Sprintf("%d", len(samples)), fmt.Sprintf("%d", in), fmt.Sprintf("%d", out),
		fmt.Sprintf("%d rate-limit", rateEvents),
	})
	byOp := map[string]int{}
	for _, s := range samples {
		op := cmp.Or(s.Operation, "unspecified")
		byOp[op] += s.TotalTokens
	}
	for op, tokens := range byOp {
		recent = append(recent, []string{"operation: " + op, "", "", "", fmt.Sprintf("%d tokens", tokens)})
	}
	a.ui.RenderTable([]string{"Sample", "Attempts", "Input", "Output", "Notes"}, recent)
}

// copyLastAnswer copies the last assistant response to the system clipboard (/copy).
func (a *App) copyLastAnswer() {
	a.mu.Lock()
	ans := a.lastAnswer
	a.mu.Unlock()
	if strings.TrimSpace(ans) == "" {
		a.ui.Info("No assistant response to copy yet.")
		return
	}
	candidates := [][]string{
		{"wl-copy"},
		{"xclip", "-selection", "clipboard"},
		{"xsel", "--clipboard", "--input"},
		{"pbcopy"},
	}
	for _, c := range candidates {
		if path, err := exec.LookPath(c[0]); err == nil {
			cmd := exec.Command(path, c[1:]...)
			cmd.Stdin = strings.NewReader(ans)
			if err := cmd.Run(); err == nil {
				a.ui.Success(fmt.Sprintf("Copied last response (%d chars) to clipboard via %s.", len(ans), c[0]))
				return
			}
		}
	}
	a.ui.Warn("No clipboard utility found (tried wl-copy, xclip, xsel, pbcopy).")
}

// exportConversation exports the chat history and session summary to Markdown (/export).
func (a *App) exportConversation(file string) {
	file = cmp.Or(strings.TrimSpace(file), "osm-export-"+time.Now().Format("20060102-150405")+".md")

	a.mu.Lock()
	msgs := make([]model.Msg, len(a.chatMsgs))
	copy(msgs, a.chatMsgs)
	st := a.state
	id := a.sessionID
	a.mu.Unlock()

	if len(msgs) == 0 && st == nil {
		a.ui.Info("Nothing to export yet.")
		return
	}

	var b strings.Builder
	b.WriteString("# Caesar OSM Session Export\n\n")
	b.WriteString(fmt.Sprintf("- Exported: %s\n", time.Now().Format(time.RFC3339)))
	if id != "" {
		b.WriteString(fmt.Sprintf("- Session: `%s`\n", id))
	}
	if st != nil {
		snap := st.Snapshot()
		b.WriteString(fmt.Sprintf("- Scope: `%s`\n", snap.Scope))
		b.WriteString(fmt.Sprintf("- Status: `%s` (steps: %d, findings: %d)\n", snap.Status, snap.Steps, len(snap.Findings)))
	}
	b.WriteString("\n## Conversation\n\n")
	for _, m := range msgs {
		if m.Role == "system" {
			continue
		}
		b.WriteString(fmt.Sprintf("### %s\n\n%s\n\n", strings.ToUpper(m.Role), m.Content))
	}
	if st != nil {
		findings := st.Findings()
		if len(findings) > 0 {
			b.WriteString("## Findings\n\n")
			for _, f := range findings {
				verdict := "REJECTED"
				if f.OK {
					verdict = "ACCEPTED"
				}
				b.WriteString(fmt.Sprintf("- **[%s]** %s (proof: `%s`) — %s\n", verdict, f.Claim, f.ExecID, f.Reason))
			}
		}
	}

	if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
		a.ui.Err("Export failed: " + err.Error())
		return
	}
	a.ui.Success("Exported session to " + file)
}
