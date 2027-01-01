package main

import (
	"caesar-osm/modules/report"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
	"cmp"
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

func (a *App) queueInbox(msg string) {
	a.inboxMu.Lock()
	a.inbox = append(a.inbox, msg)
	a.inboxMu.Unlock()
}

func (a *App) drainInbox() []string {
	a.inboxMu.Lock()
	defer a.inboxMu.Unlock()
	if len(a.inbox) == 0 {
		return nil
	}
	out := a.inbox
	a.inbox = nil
	return out
}

// CancelActive cancels the running investigation and saves state.
// Returns true if an active investigation was running.
func (a *App) CancelActive() bool {
	a.mu.Lock()
	cancel := a.cancel
	st := a.state
	a.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	a.ui.StopActivity()
	if st != nil {
		a.ui.Note("Stopping investigation and saving state...")
		_ = st.Save()
	} else {
		a.ui.Note("Request canceled.")
	}
	return true
}

// ResumeSession loads an existing Blackboard session by ID or state.json path.
func (a *App) ResumeSession(idOrPath string) error {
	id, dir, st, al, pol, err := OpenSession(a.runsDir, idOrPath)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.audit != nil {
		_ = a.audit.Close()
	}
	a.sessionID = id
	a.sessionDir = dir
	a.state = st
	a.audit = al
	a.policy = pol
	a.failureMemory = nil
	a.mu.Unlock()

	a.ui.Success(fmt.Sprintf("Opened session %s (status: %s, scope: %s)", id, st.Status(), pol.Scope().String()))
	a.showStatus()
	return nil
}

func (a *App) listSessions() {
	sessions, err := ListSessions(a.runsDir)
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	if len(sessions) == 0 {
		a.ui.Info("No saved investigation sessions found.")
		return
	}
	rows := make([][]string, 0, len(sessions))
	for _, s := range sessions {
		updated := "-"
		if !s.Updated.IsZero() {
			updated = s.Updated.Format("2006-01-02 15:04")
		}
		rows = append(rows, []string{
			s.ID,
			truncateRunes(s.Scope, 30),
			s.Status,
			fmt.Sprintf("%d", s.Steps),
			fmt.Sprintf("%d/%d", s.FindingsOK, s.FindingsTotal),
			updated,
		})
	}
	a.ui.RenderTable([]string{"Session ID", "Scope", "Status", "Steps", "Findings", "Updated"}, rows)
}

func (a *App) setScope(scopeStr string) {
	pol, err := scope.ParsePolicy(scopeStr, scope.SourceUser)
	if err != nil {
		a.ui.Err("Invalid scope: " + err.Error())
		return
	}
	a.mu.Lock()
	if a.policy != nil {
		a.policy.Update(pol.Scope(), scope.SourceUser)
	} else {
		a.pendingScope = pol.Scope().String()
	}
	a.mu.Unlock()
	a.ui.Success("Active scope set to: " + pol.Scope().String())
}

func (a *App) setMode(mode string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "auto" {
		mode = "auto_safe"
	}
	switch mode {
	case "ask", "auto_safe", "yolo":
		a.planMode = false
		a.cfg.ApprovalMode = mode
		a.saveCfg()
		a.ui.Success("Approval mode set to: " + mode)
	case "plan":
		a.planMode = true
		a.ui.Success("Plan mode enabled (read-only tools only).")
	default:
		a.ui.Warn("Usage: /mode <ask|auto_safe|yolo|plan>")
	}
}

func (a *App) testProvider(ctx context.Context, name string) {
	status, lat, err := a.cfg.TestConnectivity(ctx, name)
	if err != nil {
		a.ui.Err(fmt.Sprintf("Provider %q connectivity failed (%s): %v", name, lat.Round(time.Millisecond), err))
		return
	}
	a.ui.Success(fmt.Sprintf("Provider %q reachable: %s (%s)", name, status, lat.Round(time.Millisecond)))
}

func (a *App) showStatus() {
	a.mu.Lock()
	st := a.state
	id := a.sessionID
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session. Describe an objective to start, or use /sessions to list saved sessions.")
		return
	}
	a.ui.PrintInvestigationState(id, st.Snapshot(), a.usage.Snapshot())
}

func (a *App) showFindings() {
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session.")
		return
	}
	findings := st.Findings()
	if len(findings) == 0 {
		a.ui.Info("No findings or verdicts recorded yet.")
		return
	}
	rows := make([][]string, 0, len(findings))
	for _, f := range findings {
		verdict := "REJECTED"
		if f.OK {
			verdict = "ACCEPTED"
		}
		rows = append(rows, []string{verdict, truncateRunes(f.Claim, 50), f.ExecID, truncateRunes(f.Reason, 40)})
	}
	a.ui.RenderTable([]string{"Verdict", "Claim", "Proof ID", "Reason"}, rows)
}

func (a *App) generateReport(file string) {
	a.mu.Lock()
	st := a.state
	sessionDir := a.sessionDir
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session to report.")
		return
	}
	fs := report.From(st)
	if len(fs) == 0 {
		a.ui.Warn("No verified findings in Blackboard yet. Evidence Gate must accept at least one finding before generating a vulnerability report.")
		return
	}
	// If no explicit output file was given, write into the session directory
	// alongside state.json so the report is always co-located with its evidence.
	if strings.TrimSpace(file) == "" {
		ts := time.Now().Format("20060102-150405")
		if sessionDir != "" {
			file = sessionDir + "/report-" + ts + ".md"
		} else {
			file = "report-" + ts + ".md"
		}
	}
	b, err := report.Write(file, fs, appVersion)
	if err != nil {
		a.ui.Err("Report generation failed: " + err.Error())
		return
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		a.ui.Err("Failed to write report file: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Saved %d verified finding(s) to %s", len(fs), file))
}

func (a *App) showBanner() {
	p := a.cfg.Providers[a.cfg.ActiveProvider]
	a.mu.Lock()
	id := a.sessionID
	sc := ""
	if a.policy != nil {
		sc = a.policy.Scope().String()
	}
	a.mu.Unlock()
	a.ui.Banner(
		a.cfg.ActiveProvider,
		cmp.Or(p.Model, "default"),
		cmp.Or(a.cfg.ApprovalMode, "auto_safe"),
		tools.JailWorks(),
		id,
		sc,
	)
}

func (a *App) currentTargetLabel() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.policy != nil {
		if s := a.policy.Scope().String(); s != "" {
			return truncateRunes(s, 28)
		}
	}
	if a.pendingScope != "" {
		return truncateRunes(a.pendingScope, 28)
	}
	return ""
}

// commandUsage gives concise, actionable usage for slash commands.
var commandUsage = map[string]string{
	"/models":        "/models [provider|provider/model] — list providers or switch active model",
	"/connect":       "/connect [provider] — connect a preset or custom LLM provider",
	"/test-provider": "/test-provider [name] — test connectivity to an LLM provider",
	"/new":           "/new — start a fresh conversation and session",
	"/clear":         "/clear — clear screen and start a fresh conversation",
	"/resume":        "/resume [session-id] — continue an earlier investigation",
	"/sessions":      "/sessions — list saved Blackboard investigation sessions",
	"/open":          "/open <session-id> — open a saved session",
	"/retry":         "/retry — send your last message again",
	"/compact":       "/compact — keep conversation summary, drop older messages",
	"/goal":          "/goal [max N | status | clear | TEXT] — work toward a persistent objective",
	"/ctf":           "/ctf [URL] [description] — solve a CTF challenge",
	"/recon":         "/recon [TARGET] — inspect or open recon maps",
	"/graph":         "/graph — inspect the active attack surface graph",
	"/think":         "/think [off|low|medium|high|xhigh] — reasoning effort (bare cycles)",
	"/steps":         "/steps [N] — max tool steps per investigation",
	"/scope":         "/scope <TARGETS | file PATH> — hosts/CIDRs/wildcards the agent may touch (!HOST excludes)",
	"/workspace":     "/workspace [NAME | new NAME | show | delete NAME] — per-target scope, rules, and accounts",
	"/accounts":      "/accounts [add NAME | from ID NAME | private NAME VAL | renew NAME CMD | forget NAME] — test accounts",
	"/mode":          "/mode [ask|auto_safe|yolo|plan] — human-in-the-loop approval mode",
	"/plan":          "/plan <task> — look only: read and plan without making changes",
	"/tasks":         "/tasks — show the Blackboard task list",
	"/findings":      "/findings — show Evidence Gate verdicts and verified findings",
	"/btw":           "/btw <question> — side question without mutating investigation state",
	"/clip":          "/clip — show the last copied text (~/.osm/clipboard.txt)",
	"/copy":          "/copy — copy the last assistant answer to clipboard",
	"/context":       "/context — show context window budget and token estimate",
	"/status":        "/status — show active session, scope, coverage, findings, and usage",
	"/cost":          "/cost — show token usage and call counts per role",
	"/doctor":        "/doctor — check model server, sandbox, config, skills, and CLI tools",
	"/skills":        "/skills — list playbooks in ./skills and ~/.osm/skills",
	"/lessons":       "/lessons [forget NAME] — list or remove learned lessons",
	"/memory":        "/memory [show | add <note> | clear] — persistent notes",
	"/report":        "/report [FILE] — export verified findings (.md, .json, .sarif)",
	"/writeup":       "/writeup [FILE] — write a security report or CTF writeup",
	"/export":        "/export [FILE] — export conversation and findings as Markdown",
	"/save-session":  "/save-session [PARENT] — save full recon and session data",
	"/jobs":          "/jobs [stop N] — list or stop background OS/agent jobs",
	"/agents":        "/agents [N | stop N | max N] — inspect or control helper agents",
	"/checkpoint":    "/checkpoint — save a snapshot of the working directory",
	"/undo":          "/undo [list | N] — restore working directory from a checkpoint",
	"/hooks":         "/hooks [add <before|after> <tool_glob> <cmd> | clear] — tool hooks",
	"/rules":         "/rules [header K: V | rate N | note TEXT | onebug | done H B | callback ADDR | clear] — program rules",
	"/caido":         "/caido [connect [URL] | scope | off] — Caido proxy integration",
	"/mcp":           "/mcp [add <name> <url|cmd...> | remove <name>] — MCP servers",
	"/tools":         "/tools — show all agent tool groups and external pentest binaries",
	"/install-tools": "/install-tools [all | NAME...] — install missing CLI tools",
	"/update-tools":  "/update-tools — update installed CLI tools",
	"/pause":         "/pause — stop the active investigation and save state",
	"/version":       "/version — show version",
	"/help":          "/help [command] — list commands or show usage for one command",
	"/exit":          "/exit — quit OSM",
}

func (a *App) handleHelp(arg string) {
	fields := strings.Fields(arg)
	cmd := ""
	if len(fields) > 0 {
		cmd = strings.ToLower(fields[0])
	}
	if cmd != "" {
		if canonical, ok := slashAliases[cmd]; ok {
			cmd = canonical
		}
		if usage, ok := commandUsage[cmd]; ok {
			a.ui.Info(usage)
		} else {
			a.ui.Warn(fmt.Sprintf("Unknown command %q. Type /help to list commands.", cmd))
		}
		return
	}
	a.showHelp()
	rows := make([][]string, 0, len(slashMenuItems))
	for _, it := range slashMenuItems {
		rows = append(rows, []string{it.Label, it.Detail})
	}
	a.ui.RenderTable([]string{"Command", "Usage"}, rows)
	var aliases []string
	for k, v := range slashAliases {
		if k != v {
			aliases = append(aliases, k+" → "+v)
		}
	}
	slices.Sort(aliases)
	a.ui.Info("Aliases: " + strings.Join(aliases, ", "))
}

func (a *App) showHelp() {
	helpMD := `## Caesar OSM Commands & Natural Language

**Conversational & Natural Language**
Talk naturally (e.g. ` + "`hi`" + `, ` + "`explain SSRF`" + `) or describe an investigation target:
- ` + "`Investigate example.com`" + `
- ` + "`Check https://app.example.com/api for IDOR and SSRF`" + `
- ` + "`What have you found so far?`" + `
- ` + "`Generate a report`" + `

**Conversation & Context**
- ` + "`/new`" + ` / ` + "`/clear`" + ` — Reset conversation and active session
- ` + "`/btw <question>`" + ` — Ask a quick side question without mutating investigation state
- ` + "`/retry`" + ` — Re-run the last prompt
- ` + "`/copy`" + ` — Copy the last assistant response to clipboard
- ` + "`/export [file]`" + ` — Export conversation and findings to Markdown
- ` + "`/save-session [parent]`" + ` — Copy the complete session, recon map, and evidence under a target-named folder
- ` + "`/context`" + ` — Show context window budget and estimated tokens
- ` + "`/compact`" + ` — Trim older chat messages to free context space
- ` + "`/cost`" + ` — Show token usage and call counts per role

**Investigation, Recon & Reporting**
- ` + "`/status`" + ` — Show active session, scope, coverage, findings, and token usage
- ` + "`/sessions`" + ` — List saved Blackboard investigation sessions
- ` + "`/open <id>`" + ` — Resume a saved session (with crash-recovery checks)
- ` + "`/scope <list>`" + ` — Set or update the active target scope
- ` + "`/goal [obj|status|clear]`" + ` — Set or inspect the investigation goal
- ` + "`/tasks`" + ` — Show Blackboard task list
- ` + "`/recon [target]`" + ` — Inspect recon maps (assets, steps, leads)
- ` + "`/graph`" + ` — Inspect the active attack surface graph
- ` + "`/findings`" + ` — Display Evidence Gate verdicts and verified findings
- ` + "`/report [file]`" + ` — Export verified findings (Markdown, JSON, or SARIF by extension)
- ` + "`/writeup [file]`" + ` — Generate a security investigation writeup
- ` + "`/plan <task>`" + ` — Run a task in safe/ask planning mode

**Tools, Knowledge & Runtime**
- ` + "`/tools`" + ` — List registered agent tools
- ` + "`/skills`" + ` — List available security playbooks in ./skills and ~/.osm/skills
- ` + "`/memory [show|add|clear]`" + ` — View or update persistent ~/.osm/memory.md
- ` + "`/doctor`" + ` — Run environment, sandbox, provider, and CLI tool diagnostics
- ` + "`/rules`" + ` — Show active scope, approval, and evidence gate rules
- ` + "`/hooks`" + ` / ` + "`/caido`" + ` / ` + "`/accounts`" + ` / ` + "`/mcp`" + ` — Integration status

**Providers & Settings**
- ` + "`/models [provider]`" + ` / ` + "`/providers`" + ` — List providers or switch active provider
- ` + "`/connect <name> <url> <model> [key_env]`" + ` — Add/update a provider and activate it
- ` + "`/test-provider [name]`" + ` — Test connectivity to an LLM provider
- ` + "`/mode <ask|auto_safe|yolo>`" + ` — Set human-in-the-loop approval tier
- ` + "`/think [off|low|medium|high|xhigh]`" + ` — Set or cycle reasoning effort
- ` + "`/steps [N]`" + ` — Set max tool steps per investigation
- ` + "`/pause`" + ` / ` + "`/cancel`" + ` — Stop the active task and save state
- ` + "`/version`" + ` / ` + "`/exit`" + ` — Show version or quit OSM`
	a.ui.PrintMarkdown(helpMD)
}
