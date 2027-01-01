package main

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"caesar-osm/modules/tools"
)

// ApprovalRequest describes a human-in-the-loop tool approval prompt in human-readable form.
type ApprovalRequest struct {
	Mode      string
	Tool      string
	Reason    string
	Action    string // Primary human-readable summary (e.g. "dig +short example.com" or "POST https://example.com/api")
	Detail    string // Optional secondary detail (e.g. working directory or body snippet)
	Drastic   bool
	AllowSess bool // Whether "[a] allow tool this session" is permitted
}

func (a *App) makeAskFunc() func(ctx context.Context, tool, input string) bool {
	return func(ctx context.Context, tool, input string) bool {
		mode := strings.ToLower(cmp.Or(a.cfg.ApprovalMode, "auto_safe"))
		drastic := tools.Drastic(tool, input) || tools.Guesses(tool, input) || strings.HasPrefix(input, "PRIVILEGED_INSTALL ")

		if !drastic {
			if mode == "yolo" {
				return true
			}
			if mode == "auto_safe" && a.isReadOnlyCall(tool, input) {
				return true
			}
			if a.isSessionAllowed(tool) {
				return true
			}
		}

		// Destructive actions ALWAYS require explicit confirmation, even in yolo mode.
		if drastic && a.state != nil {
			a.state.SetPendingDestructive(tool, input, a.currentTargetLabel())
			_ = a.state.Save()
			defer func() {
				a.state.ClearPendingDestructive()
				_ = a.state.Save()
			}()
		}

		req := buildApprovalRequest(mode, tool, input, drastic)
		return a.confirmApproval(ctx, req)
	}
}

func (a *App) isSessionAllowed(tool string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessionAllowedTools != nil && a.sessionAllowedTools[tool]
}

func (a *App) allowToolForSession(tool string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.sessionAllowedTools == nil {
		a.sessionAllowedTools = make(map[string]bool)
	}
	a.sessionAllowedTools[tool] = true
}

func (a *App) isReadOnlyCall(tool, input string) bool {
	if a.tools != nil && a.tools.ReadOnly(tool, input) {
		return true
	}
	switch tool {
	case "read", "grep", "glob", "recon_lookup", "recon_probe", "recon_ports", "recon_map",
		"web_search", "web_open", "web_research", "web_intel", "msf_search", "msf_info",
		"crawl", "os_env", "os_proc":
		return true
	}
	if tool == "tool_ensure" || tool == "failure_recover" {
		var m map[string]any
		if json.Unmarshal([]byte(input), &m) == nil && len(m) > 0 {
			act, _ := m["action"].(string)
			return act == "inspect" || act == "list" || act == "classify" || act == "research_technique"
		}
		return false // fail closed: raw installer commands are never read-only
	}
	return false
}

func buildApprovalRequest(mode, tool, rawInput string, drastic bool) ApprovalRequest {
	reason := fmt.Sprintf("mode=%s (requires confirmation)", mode)
	if drastic {
		reason = "destructive or high-impact action"
	} else if mode == "auto_safe" {
		reason = "write/execution tool in auto_safe mode"
	}

	action, detail := summarizeToolInput(tool, rawInput)
	return ApprovalRequest{
		Mode:      mode,
		Tool:      tool,
		Reason:    reason,
		Action:    action,
		Detail:    detail,
		Drastic:   drastic,
		AllowSess: !drastic,
	}
}

func summarizeToolInput(tool, raw string) (action, detail string) {
	if strings.HasPrefix(strings.TrimSpace(raw), "PRIVILEGED_INSTALL ") {
		return truncateRunes(strings.TrimSpace(raw), 180), "system-level tool installation; explicit approval required"
	}
	raw = strings.TrimSpace(raw)
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err == nil && len(m) > 0 {
		if cmd, _ := m["command"].(string); cmd != "" {
			action = strings.ReplaceAll(strings.TrimSpace(cmd), "\n", " ")
			if cwd, _ := m["cwd"].(string); cwd != "" {
				detail = "cwd: " + cwd
			}
			return truncateRunes(action, 160), detail
		}
		if u, _ := m["url"].(string); u != "" {
			method, _ := m["method"].(string)
			if method != "" {
				action = strings.ToUpper(method) + " " + u
			} else {
				action = u
			}
			if body, _ := m["body"].(string); body != "" {
				detail = "body: " + truncateRunes(strings.ReplaceAll(body, "\n", " "), 100)
			}
			return truncateRunes(action, 160), detail
		}
		for _, key := range []string{"target", "host", "path", "query", "script", "action"} {
			if v, _ := m[key].(string); v != "" {
				return truncateRunes(key+": "+strings.ReplaceAll(strings.TrimSpace(v), "\n", " "), 160), ""
			}
		}
	}
	if raw == "" {
		return tool, ""
	}
	return truncateRunes(strings.ReplaceAll(raw, "\n", " "), 160), ""
}

// confirmAction prompts the user for a simple yes/no decision (used by crash recovery).
func (a *App) confirmAction(message string) bool {
	return a.confirmApproval(context.Background(), ApprovalRequest{
		Mode:   cmp.Or(a.cfg.ApprovalMode, "auto_safe"),
		Tool:   "crash_recovery",
		Reason: "interrupted destructive action",
		Action: message,
	})
}

// confirmApproval serializes interactive confirmation prompts so concurrent tool calls
// never interleave on stdin/stdout, and reads cleanly without racing the REPL prompt.
func (a *App) confirmApproval(ctx context.Context, req ApprovalRequest) bool {
	a.confirmMu.Lock()
	defer a.confirmMu.Unlock()

	a.confirming.Store(true)
	defer a.confirming.Store(false)
	// Clear any spinner line before drawing the approval panel so the prompt
	// remains readable and editable; spinner redraws stay suppressed until the
	// confirmation finishes.
	a.ui.StopActivity()
	a.ui.ApprovalPanel(req)

	prompt := "Allow? [y]es / [N]o: "
	if req.AllowSess {
		prompt = fmt.Sprintf("Allow? [y]es / [a]lways (%s) / [N]o: ", req.Tool)
	}

	line, ok := a.readConfirmLine(ctx, prompt)
	if !ok {
		a.ui.Info("  ✗ Denied (cancelled or timed out)")
		return false
	}

	ans := strings.ToLower(strings.TrimSpace(line))
	switch ans {
	case "y", "yes":
		a.ui.Success("Allowed once")
		return true
	case "a", "always":
		if req.AllowSess {
			a.allowToolForSession(req.Tool)
			a.ui.Success(fmt.Sprintf("Allowed %s for this session", req.Tool))
			return true
		}
		a.ui.Info("  ✗ Denied (session-allow not permitted for destructive actions)")
		return false
	default:
		a.ui.Info("  ✗ Denied")
		return false
	}
}

func (a *App) readConfirmLine(ctx context.Context, prompt string) (string, bool) {
	// Non-TTY / piped mode: StartStdinReader owns os.Stdin and feeds a.lineCh.
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		// -prompt and other one-shot flows never start the REPL input reader.
		// Deny the approval immediately instead of waiting for a channel that
		// has no producer. An approval must be interactive or already covered by
		// the configured/session policy.
		if !a.interactive.Load() {
			return "", false
		}
		fmt.Print(prompt)
		select {
		case <-ctx.Done():
			fmt.Println()
			return "", false
		case line, ok := <-a.lineCh:
			if !ok {
				return "", false
			}
			return line, true
		case <-time.After(2 * time.Minute):
			fmt.Println()
			a.ui.Warn("Confirmation timed out; denying action.")
			return "", false
		}
	}

	// Interactive TTY mode: read in cbreak mode with a synchronous poll loop.
	// Unlike a bufio.Scanner goroutine, this never leaks a stdin reader after
	// cancellation or timeout (which would steal keystrokes from the next
	// prompt and make the terminal appear frozen) and always restores termios.
	return readConfirmLineTTY(ctx, prompt)
}

func readConfirmLineTTY(ctx context.Context, prompt string) (string, bool) {
	fd := int(os.Stdin.Fd())
	oldState, err := enableCbreak(fd)
	if err != nil {
		fmt.Print(prompt)
		sc := bufio.NewScanner(os.Stdin)
		if !sc.Scan() {
			return "", false
		}
		return sc.Text(), true
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, unix.TCSETS, oldState)
		restoreTerminalState()
	}()

	fmt.Print(prompt)
	deadline := time.Now().Add(2 * time.Minute)
	var raw []byte
	for {
		if ctx.Err() != nil {
			fmt.Println()
			return "", false
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			fmt.Println()
			fmt.Println("Confirmation timed out; denying action.")
			return "", false
		}
		waitMS := int(min(200*time.Millisecond, remaining).Milliseconds())
		if waitMS < 1 {
			waitMS = 1
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, waitMS)
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			continue
		}
		if fds[0].Revents&(unix.POLLHUP|unix.POLLERR|unix.POLLNVAL) != 0 {
			fmt.Println()
			return "", false
		}
		var b [1]byte
		nr, err := unix.Read(fd, b[:])
		if err != nil || nr == 0 {
			fmt.Println()
			return "", false
		}
		c := b[0]
		switch {
		case c == 3: // Ctrl+C: deny without killing the terminal
			fmt.Println("^C")
			return "", false
		case c == 13 || c == 10: // Enter
			fmt.Println()
			return strings.TrimSpace(string(raw)), true
		case c == 127 || c == 8: // Backspace
			if len(raw) > 0 {
				raw = raw[:len(raw)-1]
				fmt.Print("\b \b")
			}
		case c >= 32:
			raw = append(raw, c)
			fmt.Print(string(c))
		}
	}
}
