package main

import (
	"cmp"
	"encoding/json"
	"errors"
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

var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

const spinnerInterval = 120 * time.Millisecond

// activityState owns one compact single-line loading indicator.
type activityState struct {
	text   string
	frame  int
	active bool
	tty    bool
	stop   chan struct{}
	done   chan struct{}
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
	activity      *activityState
}

func (u *UI) isTTY() bool {
	f, ok := u.out.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// StartActivity begins (or retitles) a compact single-line spinner. Non-TTY output
// stays clean: no transient frames are printed into piped output.
func (u *UI) StartActivity(text string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.startActivityLocked(text)
}

func (u *UI) startActivityLocked(text string) {
	if u.activity != nil && u.activity.active {
		u.activity.text = text
		u.activity.frame = 0
		if u.activity.tty {
			u.drawActivityLocked(u.activity)
		}
		return
	}
	st := &activityState{text: text, active: true, tty: u.isTTY()}
	u.activity = st
	if !st.tty {
		return
	}
	st.stop, st.done = make(chan struct{}), make(chan struct{})
	u.drawActivityLocked(st)
	go func() {
		defer close(st.done)
		ticker := time.NewTicker(spinnerInterval)
		defer ticker.Stop()
		for {
			select {
			case <-st.stop:
				return
			case <-ticker.C:
				u.mu.Lock()
				if u.activity == st && st.active {
					st.frame = (st.frame + 1) % len(spinnerFrames)
					u.drawActivityLocked(st)
				}
				u.mu.Unlock()
			}
		}
	}()
}

func (u *UI) drawActivityLocked(st *activityState) {
	fmt.Fprintf(u.out, "\r\x1b[2K%s %s", spinnerFrames[st.frame%len(spinnerFrames)], st.text)
}

// SetActivity updates the short description without creating extra loading lines.
func (u *UI) SetActivity(text string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.setActivityLocked(text)
}

func (u *UI) setActivityLocked(text string) {
	if u.activity == nil || !u.activity.active {
		u.startActivityLocked(text)
		return
	}
	u.activity.text = text
	u.activity.frame = 0
	if u.activity.tty {
		u.drawActivityLocked(u.activity)
	}
}

// StopActivity clears the indicator line and restores a clean prompt boundary.
// Safe to call repeatedly and safe when no indicator is active.
func (u *UI) StopActivity() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stopActivityLocked()
}

func (u *UI) stopActivityLocked() {
	st := u.activity
	if st == nil || !st.active {
		return
	}
	st.active = false
	if st.tty {
		fmt.Fprint(u.out, "\r\x1b[2K")
	}
	if st.stop != nil {
		close(st.stop)
		<-st.done
	}
	u.activity = nil
}

// beginOutputLocked clears a transient indicator line before writing other output;
// endOutputLocked redraws it on the single current line if still active.
func (u *UI) beginOutputLocked() {
	if u.activity != nil && u.activity.active && u.activity.tty {
		fmt.Fprint(u.out, "\r\x1b[2K")
	}
}

func (u *UI) endOutputLocked() {
	if u.activity != nil && u.activity.active && u.activity.tty && !u.streamed {
		u.drawActivityLocked(u.activity)
	}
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
	u.beginOutputLocked()
	defer u.endOutputLocked()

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
	if ev.Kind == EvActivity {
		u.setActivityLocked(ev.Text)
		return
	}
	u.beginOutputLocked()
	defer u.endOutputLocked()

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
			clean := loop.Clean(ev.Out)
			if preview := formatToolPreview(ev.Tool, clean, 4, max(50, u.width-10)); preview != "" {
				for _, line := range strings.Split(preview, "\n") {
					fmt.Fprintf(u.out, "    %s %s\n", u.theme.StreamPipe.Render("⎿"), u.theme.Dim.Render(line))
				}
			}
			if debugEnabled() && clean != "" {
				for _, line := range strings.Split(previewOutput(clean, 12, max(120, u.width)), "\n") {
					fmt.Fprintf(u.out, "    %s %s\n", u.theme.Dim.Render("debug:"), u.theme.Dim.Render(line))
				}
			}
		}

	case EvLLMThinking:
		if !u.streamed && !u.thinking {
			u.thinking = true
			u.setActivityLocked("OSM is thinking...")
		}

	case EvLLMToken:
		u.clearThinkingLocked()
		u.stopActivityLocked()
		if !u.streamed {
			u.streamBuf.Reset()
			fmt.Fprintf(u.out, "\n%s\n", u.theme.AgentBadge.Render("OSM"))
			u.streamed = true
		}
		clean := loop.Clean(ev.Chunk)
		u.streamBuf.WriteString(clean)
		fmt.Fprint(u.out, clean)

	case EvAnswer:
		u.stopActivityLocked()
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
		msg := formatBusyMessage(ev.Text, max(50, u.width-6))
		if isRateLimitText(ev.Text) && !strings.HasPrefix(msg, "[") {
			msg = "[RATE LIMIT] " + msg
		}
		fmt.Fprintf(u.out, "%s %s\n", u.theme.Warning.Render("⏳"), u.theme.Dim.Render(msg))

	case EvDone:
		u.stopActivityLocked()
		u.endStreamLocked()
		if ev.Err != nil {
			fmt.Fprintln(u.out, u.theme.FailPanel.Render(u.theme.Error.Render(u.FormatError(ev.Err))))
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

// FormatError turns a raw failure into a short, categorized, terminal-facing message.
// Technical details are preserved only when OSM_DEBUG is enabled.
func (u *UI) FormatError(err error) string {
	if err == nil {
		return ""
	}
	var rl *model.RateLimitError
	if errors.As(err, &rl) {
		msg := "[RATE LIMIT] Model request temporarily limited."
		if rl.RetryAfter > 0 {
			msg += fmt.Sprintf(" Retry after %s.", rl.RetryAfter.Round(time.Second))
		} else {
			msg += " Try again shortly."
		}
		return debugSuffix(msg, err.Error())
	}
	raw := strings.TrimSpace(err.Error())
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "insufficient_quota") || strings.Contains(lower, "quota exceeded") || strings.Contains(lower, "credit balance"):
		return debugSuffix("[CONFIG ERROR] Provider quota exhausted. Check billing or API limits.", raw)
	case strings.Contains(lower, "429") || strings.Contains(lower, "rate limit") || strings.Contains(lower, "tpm"):
		return debugSuffix("[RATE LIMIT] Model request temporarily limited. Try again shortly.", raw)
	case strings.Contains(lower, "search error") || strings.Contains(lower, "search provider") || strings.Contains(lower, "not_configured"):
		return debugSuffix("[SEARCH ERROR] Search provider is unavailable.", raw)
	case strings.Contains(lower, "configuration") || strings.Contains(lower, "config ") ||
		strings.Contains(lower, "provider") && strings.Contains(lower, "not found"):
		return debugSuffix("[CONFIG ERROR] Check provider configuration.", raw)
	default:
		return debugSuffix("[INTERNAL ERROR] Operation failed. Enable debug mode for details.", raw)
	}
}

func debugEnabled() bool {
	v := strings.TrimSpace(os.Getenv("OSM_DEBUG"))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

func debugSuffix(short, detail string) string {
	if !debugEnabled() {
		return short
	}
	clean := strings.TrimSpace(formatBusyMessage(detail, 400))
	if clean == "" || clean == short {
		return short
	}
	return short + "\n  detail: " + clean
}

func isRateLimitText(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "429") || strings.Contains(lower, "rate limit") || strings.Contains(lower, "tpm")
}

// ClearScreen clears the terminal viewport when output is a TTY.
func (u *UI) ClearScreen() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.stopActivityLocked()
	if u.isTTY() {
		fmt.Fprint(u.out, "\x1b[2J\x1b[H")
	}
}

// Note prints a concise dimmed status note safely.
func (u *UI) Note(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
	u.endStreamLocked()
	fmt.Fprintf(u.out, "%s %s\n", u.theme.Dim.Render("•"), u.theme.Dim.Render(msg))
}

// ApprovalPanel renders a clear, structured human-in-the-loop approval request.
func (u *UI) ApprovalPanel(req ApprovalRequest) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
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
	u.beginOutputLocked()
	defer u.endOutputLocked()
	fmt.Fprintln(u.out, u.theme.Val.Render(msg))
}

// Warn prints a warning panel safely.
func (u *UI) Warn(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
	fmt.Fprintln(u.out, u.theme.WarnPanel.Render(u.theme.Warning.Render("⚠ WARNING: ")+msg))
}

// Err prints an error panel safely, stripping raw provider JSON noise.
func (u *UI) Err(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
	if strings.Contains(msg, "{") || strings.Contains(msg, "HTTP 429") {
		msg = formatBusyMessage(msg, max(80, u.width-6))
	}
	fmt.Fprintln(u.out, u.theme.FailPanel.Render(u.theme.Error.Render("✗ ERROR: ")+msg))
}

// Success prints a success message safely.
func (u *UI) Success(msg string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
	fmt.Fprintln(u.out, u.theme.Success.Render("✓ ")+msg)
}

// PrintMarkdown renders a Markdown document using Glamour.
func (u *UI) PrintMarkdown(md string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
	fmt.Fprintln(u.out, u.RenderMarkdown(md))
}

// RenderTable prints structured tabular data using PTerm.
func (u *UI) RenderTable(headers []string, rows [][]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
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
	defer u.mu.Unlock()
	u.beginOutputLocked()
	defer u.endOutputLocked()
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
	if strings.HasPrefix(tool, "web_") {
		return compactWebToolArgs(tool, raw, maxLen)
	}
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

func compactWebToolArgs(tool, raw string, maxLen int) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil || m == nil {
		return truncateRunes(strings.ReplaceAll(raw, "\n", " "), maxLen)
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	switch tool {
	case "web_search":
		if q := str("query"); q != "" {
			return fmt.Sprintf("Searching for %q", truncateRunes(q, max(20, maxLen-16)))
		}
	case "web_open":
		if u := str("url"); u != "" {
			return "Reading " + truncateRunes(u, max(20, maxLen-8))
		}
	case "web_research":
		for _, k := range []string{"question", "technology", "gap"} {
			if v := str(k); v != "" {
				return "Researching " + truncateRunes(v, max(20, maxLen-12))
			}
		}
	case "web_intel":
		return "Reading stored research"
	}
	return truncateRunes(strings.ReplaceAll(raw, "\n", " "), maxLen)
}

func formatToolPreview(tool, s string, maxLines, maxWidth int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(tool, "web_") {
		return formatWebToolPreview(s, maxWidth)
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

// formatWebToolPreview shows a short, human-readable research summary instead of
// dumping raw JSON search payloads into normal terminal output.
func formatWebToolPreview(s string, maxWidth int) string {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) != nil || m == nil {
		return ""
	}
	if m["status"] == "truncated" {
		return "Result truncated; enable debug mode for details."
	}
	str := func(k string) string {
		v, _ := m[k].(string)
		return strings.TrimSpace(v)
	}
	count := func(k string) int {
		switch v := m[k].(type) {
		case float64:
			return int(v)
		case []any:
			return len(v)
		}
		return 0
	}
	var lines []string
	if err := str("error"); err != "" {
		return "Failed: " + truncateRunes(err, maxWidth)
	}
	status := str("status")
	switch {
	case strings.Contains(s, `"hits"`):
		hits, _ := m["hits"].([]any)
		if status == "no_results" || len(hits) == 0 {
			lines = append(lines, "Completed (no results)")
		} else {
			lines = append(lines, fmt.Sprintf("Completed (%d results)", len(hits)))
			for i, item := range hits {
				if i >= 2 {
					break
				}
				hit, ok := item.(map[string]any)
				if !ok {
					continue
				}
				title, _ := hit["title"].(string)
				url, _ := hit["url"].(string)
				entry := cmp.Or(strings.TrimSpace(title), truncateRunes(url, maxWidth-8))
				if url != "" {
					entry += " — " + url
				}
				lines = append(lines, "  "+truncateRunes(entry, maxWidth))
			}
		}
	case strings.Contains(s, `"opened_docs"`):
		lines = append(lines, fmt.Sprintf("Completed (%d hits, %d sources)", count("hits_count"), count("opened_docs")))
	case strings.Contains(s, `"extracted_text"`):
		title := str("title")
		if title == "" {
			title = str("url")
		}
		lines = append(lines, "Completed ("+truncateRunes(title, maxWidth-12)+")")
	case strings.Contains(s, `"findings"`):
		lines = append(lines, fmt.Sprintf("Completed (%d findings, %d documents)", count("findings"), count("documents")))
	default:
		return ""
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n")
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
			if idx := strings.Index(strings.ToLower(msg), "please try again in "); idx > 0 {
				msg = strings.TrimSpace(msg[:idx])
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
