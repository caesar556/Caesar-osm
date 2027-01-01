package main

import (
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/config"
	"caesar-osm/modules/model"
	"errors"
	"fmt"
	"github.com/pterm/pterm"
	"os"
	"strings"
	"time"
)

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
		msg += " Raise OSM_RATE_WAIT_SECONDS to keep waiting through the provider's per-minute windows."
		return debugSuffix(msg, err.Error())
	}
	raw := strings.TrimSpace(err.Error())
	lower := strings.ToLower(raw)
	switch {
	case model.IsDailyQuotaError(err):
		return debugSuffix("[QUOTA EXCEEDED] Daily provider quota reached. Wait for reset or switch providers with /provider.", raw)
	case strings.Contains(lower, "insufficient_quota") ||
		strings.Contains(lower, "exceeded your current quota") ||
		strings.Contains(lower, "quota exceeded") ||
		strings.Contains(lower, "credit balance") ||
		strings.Contains(lower, "billing hard limit"):
		return debugSuffix("[CONFIG ERROR] Provider quota exhausted. Check billing or API limits.", raw)
	case strings.Contains(lower, "thought_signature"):
		return debugSuffix("[CONFIG ERROR] Gemini thinking mode is incompatible with multi-turn tool calls. Set \"effort\": \"off\" and \"supports_reasoning\": false in your Gemini provider config.", raw)
	case strings.Contains(lower, "429") || strings.Contains(lower, "rate limit") || strings.Contains(lower, "tpm"):
		return debugSuffix("[RATE LIMIT] Model request temporarily limited. Try again shortly.", raw)
	case strings.Contains(lower, "search error") ||
		strings.Contains(lower, "search provider") ||
		strings.Contains(lower, "not_configured"):
		return debugSuffix("[SEARCH ERROR] Search provider is unavailable.", raw)
	case strings.Contains(lower, "unauthorized") || strings.Contains(lower, "invalid_api_key") ||
		strings.Contains(lower, "authentication") || strings.Contains(lower, "401") || strings.Contains(lower, "403"):
		return debugSuffix("[AUTH ERROR] The model provider rejected the request. Check the API key and permissions.", raw)
	case strings.Contains(lower, "model not found") || strings.Contains(lower, "invalid model") ||
		strings.Contains(lower, "configuration") || strings.Contains(lower, "config ") ||
		strings.Contains(lower, "provider") && strings.Contains(lower, "not found"):
		return debugSuffix("[CONFIG ERROR] Check provider and model configuration.", raw)
	case strings.Contains(lower, "deadline exceeded") || strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "timed out"):
		return debugSuffix("[TIMEOUT] The model provider did not respond in time. Try again or switch providers.", raw)
	case strings.Contains(lower, "503") || strings.Contains(lower, "502") ||
		strings.Contains(lower, "529") || strings.Contains(lower, "high demand") ||
		strings.Contains(lower, "spikes in demand") || strings.Contains(lower, "overloaded") ||
		strings.Contains(lower, "temporarily unavailable") || strings.Contains(lower, "service unavailable"):
		return debugSuffix("[PROVIDER BUSY] The model provider is temporarily overloaded. Retrying or switching providers may help.", raw)
	case strings.Contains(lower, "empty response") || strings.Contains(lower, "empty stream") ||
		strings.Contains(lower, "eof"):
		return debugSuffix("[PROVIDER ERROR] The model provider returned an empty response. Try again or switch models.", raw)
	case strings.Contains(lower, "connection refused") || strings.Contains(lower, "no such host") ||
		strings.Contains(lower, "dial tcp") || strings.Contains(lower, "network is unreachable"):
		return debugSuffix("[PROVIDER ERROR] Could not reach the model provider. Check its URL and availability.", raw)
	case strings.Contains(lower, "bad stream chunk") || strings.Contains(lower, "no choices") ||
		strings.Contains(lower, "bad json") || strings.Contains(lower, "unexpected end of json") ||
		strings.Contains(lower, "invalid request") || strings.Contains(lower, "unsupported parameter") ||
		strings.Contains(lower, "max_completion_tokens") || strings.Contains(lower, "400"):
		return debugSuffix("[PROVIDER ERROR] The model provider rejected the request format. Try another model or disable reasoning effort.", raw)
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
	return model.IsRateLimitText(s)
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
