package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/lipgloss"
	"github.com/pterm/pterm"
	"golang.org/x/term"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/config"
	"caesar-osm/modules/loop"
	"caesar-osm/modules/model"
)

const appVersion = "2.0.0"

// Theme defines Caesar OSM's visual hierarchy using Lip Gloss.
type Theme struct {
	Brand      lipgloss.Style
	Subtitle   lipgloss.Style
	Panel      lipgloss.Style
	WarnPanel  lipgloss.Style
	PassPanel  lipgloss.Style
	FailPanel  lipgloss.Style
	Prompt     lipgloss.Style
	AgentBadge lipgloss.Style
	ToolBadge  lipgloss.Style
	ExecID     lipgloss.Style
	StreamPipe lipgloss.Style
	Dim        lipgloss.Style
	Success    lipgloss.Style
	Warning    lipgloss.Style
	Error      lipgloss.Style
	Accent     lipgloss.Style
	Key        lipgloss.Style
	Val        lipgloss.Style
}

func defaultTheme() Theme {
	return Theme{
		Brand: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#F8FAFC")).
			Background(lipgloss.Color("#1E293B")).
			Padding(0, 1),
		Subtitle: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#94A3B8")),
		Panel: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#334155")).
			Padding(0, 1),
		WarnPanel: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#F59E0B")).
			Padding(0, 1),
		PassPanel: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#10B981")).
			Padding(0, 1),
		FailPanel: lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#EF4444")).
			Padding(0, 1),
		Prompt: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#38BDF8")),
		AgentBadge: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#0F172A")).
			Background(lipgloss.Color("#38BDF8")).
			Padding(0, 1),
		ToolBadge: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#0F172A")).
			Background(lipgloss.Color("#A78BFA")).
			Padding(0, 1),
		ExecID: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#818CF8")).
			Bold(true),
		StreamPipe: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#475569")),
		Dim: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#64748B")),
		Success: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#10B981")),
		Warning: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#F59E0B")),
		Error: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#EF4444")),
		Accent: lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#38BDF8")),
		Key: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#94A3B8")).
			Width(14),
		Val: lipgloss.NewStyle().
			Foreground(lipgloss.Color("#F1F5F9")),
	}
}

// UI is the thread-safe CLI presentation layer (normal CLI, not a full-screen TUI).
type UI struct {
	mu            sync.Mutex
	out           io.Writer
	theme         Theme
	md            *glamour.TermRenderer
	width         int
	streamed      bool            // true when live LLM tokens were printed in the current turn
	thinking      bool            // true when a transient thinking indicator is active
	streamedExecs map[string]bool // execIDs that already printed live EvToolChunk lines
	streamBuf     strings.Builder // accumulates streamed LLM tokens to avoid duplicate EvAnswer prints
}

// NewUI initializes the terminal renderer with Glamour, Lip Gloss, and PTerm.
func NewUI(out io.Writer) *UI {
	if out == nil {
		out = os.Stdout
	}
	w := detectWidth()
	md, _ := glamour.NewTermRenderer(
		glamour.WithAutoStyle(),
		glamour.WithWordWrap(max(60, min(w-4, 110))),
	)
	return &UI{
		out:           out,
		theme:         defaultTheme(),
		md:            md,
		width:         w,
		streamedExecs: make(map[string]bool),
	}
}

func detectWidth() int {
	if w, _, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 0 {
		return w
	}
	return 100
}

// Banner prints the startup branding and environment summary once at launch.
func (u *UI) Banner(providerName, modelName, approvalMode string, jailOK bool, sessionID, scopeStr string) {
	u.mu.Lock()
	defer u.mu.Unlock()

	title := u.theme.Brand.Render("CAESAR OSM") + " " + u.theme.Subtitle.Render("v"+appVersion+" · Autonomous Security Investigation CLI")
	jailStatus := u.theme.Success.Render("bubblewrap jail active")
	if !jailOK {
		jailStatus = u.theme.Warning.Render("jail unavailable (target tools blocked)")
	}
	sessLine := u.theme.Dim.Render("none (start by describing your target)")
	if sessionID != "" {
		sessLine = u.theme.Val.Render(sessionID)
		if scopeStr != "" {
			sessLine += u.theme.Dim.Render(" · scope: ") + u.theme.Accent.Render(scopeStr)
		}
	}

	body := strings.Join([]string{
		title,
		"",
		u.theme.Key.Render("Provider") + u.theme.Val.Render(providerName) + u.theme.Dim.Render(" ("+modelName+")"),
		u.theme.Key.Render("Approval") + u.theme.Val.Render(approvalMode),
		u.theme.Key.Render("Sandbox") + jailStatus,
		u.theme.Key.Render("Session") + sessLine,
		"",
		u.theme.Dim.Render("Chat naturally (e.g. \"hi\"), describe a target (\"Investigate example.com\"), or type /help."),
	}, "\n")

	fmt.Fprintln(u.out, u.theme.Panel.Render(body))
	fmt.Fprintln(u.out)
}

// PromptString returns the styled CLI prompt.
func (u *UI) PromptString(target string) string {
	if target != "" {
		return u.theme.Prompt.Render("OSM") + u.theme.Dim.Render("["+target+"]") + u.theme.Prompt.Render(" > ")
	}
	return u.theme.Prompt.Render("OSM > ")
}

// RenderMarkdown renders Markdown text using Glamour, falling back to plain text on error.
func (u *UI) RenderMarkdown(src string) string {
	src = strings.TrimSpace(src)
	if src == "" {
		return ""
	}
	if u.md != nil {
		if rendered, err := u.md.Render(src); err == nil {
			return strings.TrimRight(rendered, "\n")
		}
	}
	return src
}

// HandleEvent renders one typed UIEvent from the EventBus.
func (u *UI) HandleEvent(ev UIEvent) {
	u.mu.Lock()
	defer u.mu.Unlock()

	switch ev.Kind {
	case EvPhase:
		u.endStreamLocked()
		u.streamBuf.Reset()
		fmt.Fprintf(u.out, "\n%s %s\n", u.theme.AgentBadge.Render("PHASE"), u.theme.Accent.Render(ev.Text))

	case EvStep:
		u.endStreamLocked()
		tps := ""
		if ev.TPS > 0 {
			tps = fmt.Sprintf(" · %.1f tok/s", ev.TPS)
		}
		prefix := ""
		if ev.Sub > 0 {
			prefix = fmt.Sprintf("[helper-%d] ", ev.Sub)
		}
		fmt.Fprintf(u.out, "%s\n", u.theme.Dim.Render(fmt.Sprintf("── %sstep %d · %d in / %d out tokens%s ──", prefix, ev.Step, ev.Prompt, ev.Gen, tps)))

	case EvToolStart:
		u.endStreamLocked()
		u.streamBuf.Reset()
		args := compactToolArgs(ev.Tool, ev.Args, 90)
		fmt.Fprintf(u.out, "%s %s %s\n",
			u.theme.ToolBadge.Render(ev.Tool),
			u.theme.ExecID.Render("["+ev.ExecID+"]"),
			u.theme.Dim.Render(args))

	case EvToolChunk:
		u.clearThinkingLocked()
		if ev.Chunk == "" {
			return
		}
		clean := loop.Clean(ev.Chunk)
		printed := false
		for _, line := range strings.Split(clean, "\n") {
			if line == "" {
				continue
			}
			fmt.Fprintf(u.out, "  %s %s %s\n",
				u.theme.ExecID.Render(ev.ExecID),
				u.theme.StreamPipe.Render("│"),
				truncateRunes(line, max(40, u.width-18)))
			printed = true
		}
		if printed && ev.ExecID != "" {
			if u.streamedExecs == nil {
				u.streamedExecs = make(map[string]bool)
			}
			u.streamedExecs[ev.ExecID] = true
		}

	case EvToolDone:
		u.endStreamLocked()
		status := u.theme.Success.Render("done")
		if ev.Result.Blocked != "" {
			status = u.theme.Warning.Render("blocked: " + ev.Result.Blocked)
		} else if !ev.Result.Ran {
			status = u.theme.Warning.Render("not run")
		} else if ev.Result.Exit != 0 {
			status = u.theme.Error.Render(fmt.Sprintf("exit %d", ev.Result.Exit))
		}
		took := ""
		if ev.Result.Took > 0 {
			took = fmt.Sprintf(" (%s)", ev.Result.Took.Round(time.Millisecond))
		}
		idPart := ""
		if ev.ExecID != "" {
			idPart = " " + u.theme.ExecID.Render("["+ev.ExecID+"]")
		} else if args := compactToolArgs(ev.Tool, ev.Args, 70); args != "" {
			idPart = " " + u.theme.Dim.Render(args)
		}
		fmt.Fprintf(u.out, "  %s%s %s%s\n",
			u.theme.ToolBadge.Render(ev.Tool),
			idPart,
			status,
			u.theme.Dim.Render(took))

		alreadyStreamed := ev.ExecID != "" && u.streamedExecs[ev.ExecID]
		if ev.ExecID != "" {
			delete(u.streamedExecs, ev.ExecID)
		}
		if !alreadyStreamed && ev.Result.Blocked == "" {
			if preview := formatToolPreview(loop.Clean(ev.Out), 4, max(50, u.width-10)); preview != "" {
				for _, line := range strings.Split(preview, "\n") {
					fmt.Fprintf(u.out, "    %s %s\n", u.theme.StreamPipe.Render("⎿"), u.theme.Dim.Render(line))
				}
			}
		}

	case EvLLMThinking:
		if !u.streamed && !u.thinking {
			u.thinking = true
			fmt.Fprintf(u.out, "%s\n", u.theme.Dim.Render("  ◌ Agent reasoning..."))
		}

	case EvLLMToken:
		u.clearThinkingLocked()
		if !u.streamed {
			u.streamBuf.Reset()
			fmt.Fprintf(u.out, "\n%s\n", u.theme.AgentBadge.Render("OSM"))
			u.streamed = true
		}
		clean := loop.Clean(ev.Chunk)
		u.streamBuf.WriteString(clean)
		fmt.Fprint(u.out, clean)

	case EvAnswer:
		wasStreamed := u.streamed
		streamedText := strings.TrimSpace(u.streamBuf.String())
		u.endStreamLocked()
		u.streamBuf.Reset()
		cleanText := strings.TrimSpace(loop.Clean(ev.Text))
		if !wasStreamed && cleanText != "" && streamedText != cleanText {
			fmt.Fprintf(u.out, "\n%s\n%s\n", u.theme.AgentBadge.Render("OSM"), u.RenderMarkdown(cleanText))
		} else if wasStreamed {
			fmt.Fprintln(u.out)
		}

	case EvVerdict:
		u.endStreamLocked()
		v := ev.Verdict
		if v.OK {
			content := fmt.Sprintf("%s\nClaim: %s\nProof: %s",
				u.theme.Success.Render("✓ EVIDENCE ACCEPTED"),
				loop.Clean(v.Claim),
				u.theme.ExecID.Render(v.ExecID))
			fmt.Fprintln(u.out, u.theme.PassPanel.Render(content))
		} else {
			content := fmt.Sprintf("%s\nClaim: %s\nReason: %s",
				u.theme.Error.Render("✗ EVIDENCE REJECTED"),
				loop.Clean(v.Claim),
				loop.Clean(v.Reason))
			fmt.Fprintln(u.out, u.theme.FailPanel.Render(content))
		}

	case EvNote:
		u.endStreamLocked()
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Dim.Render("•"), u.theme.Dim.Render(loop.Clean(ev.Text)))

	case EvUser:
		u.endStreamLocked()
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Accent.Render("↳ Queued instruction:"), loop.Clean(ev.Text))

	case EvBusy:
		u.endStreamLocked()
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Warning.Render("⏳"), u.theme.Dim.Render(formatBusyMessage(ev.Text, max(50, u.width-6))))

	case EvDone:
		u.endStreamLocked()
		if ev.Err != nil {
			fmt.Fprintln(u.out, u.theme.FailPanel.Render(u.theme.Error.Render("Investigation Error: ")+ev.Err.Error()))
		} else if ev.Status != "" {
			fmt.Fprintf(u.out, "\n%s %s\n", u.theme.AgentBadge.Render("STATUS"), u.theme.Val.Render(ev.Status))
		}
	}
}

func (u *UI) clearThinkingLocked() {
	u.thinking = false
}

func (u *UI) endStreamLocked() {
	u.thinking = false
	if u.streamed {
		fmt.Fprintln(u.out)
		u.streamed = false
	}
}

// ClearScreen clears the terminal viewport when output is a TTY.
func (u *UI) ClearScreen() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if f, ok := u.out.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(u.out, "\x1b[2J\x1b[H")
	}
}

// Note prints a concise dimmed status note safely.
func (u *UI) Note(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.endStreamLocked()
	fmt.Fprintf(u.out, "%s %s\n", u.theme.Dim.Render("•"), u.theme.Dim.Render(msg))
}

// ApprovalPanel renders a clear, structured human-in-the-loop approval request.
func (u *UI) ApprovalPanel(req ApprovalRequest) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.endStreamLocked()

	header := u.theme.Warning.Render("APPROVAL REQUIRED")
	if req.Drastic {
		header = u.theme.Error.Render("DESTRUCTIVE ACTION — APPROVAL REQUIRED")
	}
	lines := []string{
		header,
		u.theme.Key.Render("Tool") + u.theme.Accent.Render(req.Tool),
		u.theme.Key.Render("Reason") + u.theme.Dim.Render(req.Reason),
		u.theme.Key.Render("Action") + u.theme.Val.Render(req.Action),
	}
	if req.Detail != "" {
		lines = append(lines, u.theme.Key.Render("Detail")+u.theme.Dim.Render(req.Detail))
	}
	panel := u.theme.WarnPanel
	if req.Drastic {
		panel = u.theme.FailPanel
	}
	fmt.Fprintln(u.out, panel.Render(strings.Join(lines, "\n")))
}

// Info prints an informational line safely.
func (u *UI) Info(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(u.out, u.theme.Val.Render(msg))
}

// Warn prints a warning panel safely.
func (u *UI) Warn(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(u.out, u.theme.WarnPanel.Render(u.theme.Warning.Render("⚠ WARNING: ")+msg))
}

// Err prints an error panel safely.
func (u *UI) Err(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(u.out, u.theme.FailPanel.Render(u.theme.Error.Render("✗ ERROR: ")+msg))
}

// Success prints a success message safely.
func (u *UI) Success(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(u.out, u.theme.Success.Render("✓ ")+msg)
}

// PrintMarkdown renders a Markdown document using Glamour.
func (u *UI) PrintMarkdown(md string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintln(u.out, u.RenderMarkdown(md))
}

// RenderTable prints structured tabular data using PTerm.
func (u *UI) RenderTable(headers []string, rows [][]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	data := make([][]string, 0, len(rows)+1)
	data = append(data, headers)
	data = append(data, rows...)
	rendered, err := pterm.DefaultTable.WithHasHeader(true).WithBoxed(true).WithData(data).Srender()
	if err != nil {
		for _, r := range data {
			fmt.Fprintln(u.out, strings.Join(r, " | "))
		}
		return
	}
	fmt.Fprintln(u.out, rendered)
}

// PrintInvestigationState displays a structured summary of the blackboard state.
func (u *UI) PrintInvestigationState(sessionID string, snap blackboard.Snapshot, usage map[string]model.RoleUsage) {
	u.mu.Lock()
	var lines []string
	lines = append(lines, u.theme.Accent.Render("Investigation State"))
	lines = append(lines, u.theme.Key.Render("Session")+u.theme.Val.Render(sessionID))
	lines = append(lines, u.theme.Key.Render("Status")+u.theme.Val.Render(snap.Status))
	lines = append(lines, u.theme.Key.Render("Scope")+u.theme.Val.Render(snap.Scope))
	lines = append(lines, u.theme.Key.Render("Assets")+u.theme.Val.Render(strings.Join(snap.Assets, ", ")))
	lines = append(lines, u.theme.Key.Render("Progress")+u.theme.Val.Render(fmt.Sprintf("attempt %d · %d steps · %d executions · %d blocked",
		snap.Attempt, snap.Steps, len(snap.Execs), len(snap.Failed))))
	lines = append(lines, u.theme.Key.Render("Coverage")+u.theme.Val.Render(fmt.Sprintf("%d cells · %d hypotheses · %d findings",
		len(snap.Coverage), len(snap.Hypotheses), len(snap.Findings))))
	if len(usage) > 0 {
		var parts []string
		for role, ru := range usage {
			parts = append(parts, fmt.Sprintf("%s=%d/%d(%d)", role, ru.PromptTokens, ru.GenTokens, ru.Calls))
		}
		lines = append(lines, u.theme.Key.Render("Tokens")+u.theme.Val.Render(strings.Join(parts, " ")))
	}
	panel := u.theme.Panel.Render(strings.Join(lines, "\n"))
	fmt.Fprintln(u.out, panel)
	u.mu.Unlock()

	if len(snap.Findings) > 0 {
		rows := make([][]string, 0, len(snap.Findings))
		for _, f := range snap.Findings {
			st := "REJECTED"
			if f.OK {
				st = "ACCEPTED"
			}
			rows = append(rows, []string{st, truncateRunes(f.Claim, 45), f.ExecID, truncateRunes(f.Reason, 40)})
		}
		u.RenderTable([]string{"Verdict", "Claim", "Proof ID", "Reason"}, rows)
	}
}

// PrintProviders displays configured providers and role assignments without exposing API keys.
func (u *UI) PrintProviders(cfg config.Config) {
	rows := make([][]string, 0, len(cfg.Providers))
	for name, p := range cfg.Providers {
		active := ""
		if name == cfg.ActiveProvider {
			active = "★ active"
		}
		rows = append(rows, []string{
			name,
			p.Type,
			p.Model,
			p.BaseURL,
			p.MaskedKeySummary(),
			active,
		})
	}
	u.RenderTable([]string{"Provider", "Type", "Model", "Base URL", "API Key", "State"}, rows)

	roleRows := [][]string{
		{"planner", cfg.Roles.Planner.Primary, cfg.Roles.Planner.Fallback},
		{"executor", cfg.Roles.Executor.Primary, cfg.Roles.Executor.Fallback},
		{"reviewer", cfg.Roles.Reviewer.Primary, cfg.Roles.Reviewer.Fallback},
	}
	u.RenderTable([]string{"Role", "Primary", "Fallback"}, roleRows)
}

func compactToolArgs(tool, raw string, maxLen int) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) == nil && len(m) > 0 {
		if cmd, ok := m["command"].(string); ok && cmd != "" {
			return truncateRunes(strings.ReplaceAll(cmd, "\n", " "), maxLen)
		}
		if u, ok := m["url"].(string); ok && u != "" {
			method, _ := m["method"].(string)
			if method != "" {
				return truncateRunes(method+" "+u, maxLen)
			}
			return truncateRunes(u, maxLen)
		}
	}
	return truncateRunes(strings.ReplaceAll(raw, "\n", " "), maxLen)
}

func formatToolPreview(s string, maxLines, maxWidth int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	// If tool returned a JSON envelope (e.g. os_exec), extract human-readable fields.
	if strings.HasPrefix(s, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			var parts []string
			for _, k := range []string{"error", "stderr", "stdout", "message", "summary"} {
				if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
					parts = append(parts, strings.TrimSpace(v))
				}
			}
			if len(parts) > 0 {
				return previewOutput(strings.Join(parts, "\n"), maxLines, maxWidth)
			}
		}
	}
	return previewOutput(s, maxLines, maxWidth)
}

func formatBusyMessage(raw string, maxWidth int) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "{"); idx >= 0 {
		prefix := strings.TrimSpace(strings.TrimRight(s[:idx], ": "))
		// Extract wait duration if present (e.g. "asking again in 16s: model server: HTTP 429")
		var msg string
		var env struct {
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal([]byte(s[idx:]), &env) == nil {
			msg = cmpOr(env.Error.Message, env.Message)
		} else if mIdx := strings.Index(s[idx:], `"message":`); mIdx >= 0 {
			// Handle truncated JSON error bodies (e.g. %.300s from model.Client).
			rest := strings.TrimSpace(s[idx+mIdx+len(`"message":`):])
			rest = strings.TrimPrefix(rest, `"`)
			if end := strings.Index(rest, `"`); end >= 0 {
				msg = rest[:end]
			} else {
				msg = rest
			}
		}
		if msg != "" {
			if cut := strings.Index(msg, " Need more tokens?"); cut > 0 {
				msg = msg[:cut]
			}
			msg = stripOrgTierNoise(msg)
			if prefix != "" {
				s = prefix + " — " + msg
			} else {
				s = msg
			}
		}
	}
	return truncateRunes(strings.ReplaceAll(s, "\n", " "), maxWidth)
}

func stripOrgTierNoise(msg string) string {
	if i := strings.Index(msg, " in organization `"); i >= 0 {
		if j := strings.Index(msg[i:], " on tokens per minute"); j >= 0 {
			msg = msg[:i] + msg[i+j:]
		} else if j := strings.Index(msg[i:], " service tier "); j >= 0 {
			if k := strings.Index(msg[i+j:], "` "); k >= 0 {
				msg = msg[:i] + msg[i+j+k+1:]
			} else {
				msg = msg[:i]
			}
		}
	}
	return strings.TrimSpace(msg)
}

func cmpOr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func previewOutput(s string, maxLines, maxWidth int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	if len(lines) > maxLines {
		omitted := len(lines) - maxLines
		lines = append(lines[:maxLines], fmt.Sprintf("… (%d more lines)", omitted))
	}
	for i := range lines {
		lines[i] = truncateRunes(lines[i], maxWidth)
	}
	return strings.Join(lines, "\n")
}

func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return "…"
	}
	return string(r[:n-1]) + "…"
}
