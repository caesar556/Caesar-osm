package main

import (
	"caesar-osm/modules/model"
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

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
	a.ctfKind = ""
	a.lastAnswer = ""
	a.sessionAllowedTools = nil
	a.failureMemory = nil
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
