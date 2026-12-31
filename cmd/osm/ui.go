package main

import (
	"fmt"
	"github.com/charmbracelet/glamour"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"
	"io"
	"os"
	"strings"
	"sync"
	"time"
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
	// suppressActivity pauses spinner redraws while an interactive approval
	// prompt owns the current output line.
	suppressActivity func() bool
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
	if u.suppressActivity != nil && u.suppressActivity() {
		return
	}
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

	title := u.theme.Brand.Render("CAESAR OSM") + " " +
		u.theme.Subtitle.Render("v"+appVersion+" · Autonomous Security Investigation CLI")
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
