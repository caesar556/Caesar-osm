package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"caesar-osm/modules/model"
)

const conversationalSystemPrompt = `You are Caesar OSM, an autonomous security investigation assistant and knowledgeable security partner.

Style & tone:
- Speak naturally, warmly, and concisely like a skilled human colleague.
- When the user greets you (e.g. "hi", "hello", "how are you?") or makes casual conversation, respond like a friendly human — brief, natural, and approachable. Do NOT dump command manuals or refuse to chat just because no target is set.
- When the user asks security questions (concepts, methodologies, vulnerabilities, remediation, tool usage), answer clearly and accurately.
- When asked what you can do or how you test/exploit authorized targets, explain Caesar OSM's workflow: explicit scope allowlist (/scope or target in prompt) -> recon & attack-surface mapping -> vulnerability scanning (nuclei, crawl, HTTP probing) -> hypothesis-driven verification via exploit_attempt (with prerequisite, scope, human-approval, and evidence gates) and prove_* tools -> verified findings & reports (/report).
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

	rep, err := gw.For("executor").Complete(runCtx, msgs, nil, model.Params{
		MaxTokens: maxTok,
		Effort:    effort,
	})
	if err != nil {
		bus.EmitCritical(UIEvent{Kind: EvDone, Err: err})
		return
	}

	a.usage.Record("executor", rep)
	answer := strings.TrimSpace(rep.Msg.Content)

	a.mu.Lock()
	a.chatMsgs = append(a.chatMsgs, model.Msg{Role: "assistant", Content: answer})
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

	a.mu.Lock()
	var msgs []model.Msg
	msgs = append(msgs, model.Msg{
		Role:    "system",
		Content: "You are Caesar OSM answering a quick side question (/btw). Be concise, direct, and helpful. Do not assume you are running tools.",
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

	rep, err := gw.For("executor").Complete(ctx, msgs, nil, model.Params{
		MaxTokens: maxTok,
		Effort:    "low",
	})
	if err != nil {
		bus.EmitCritical(UIEvent{Kind: EvDone, Err: err})
		return
	}

	a.usage.Record("executor", rep)
	answer := strings.TrimSpace(rep.Msg.Content)
	a.mu.Lock()
	a.lastAnswer = answer
	a.mu.Unlock()
	bus.EmitCritical(UIEvent{Kind: EvAnswer, Text: answer})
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
