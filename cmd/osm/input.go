package main

import (
	"golang.org/x/term"
	"os"
	"strings"
)

// SlashItem describes one slash command in the interactive `/` autocomplete menu.
type SlashItem struct {
	Label  string
	Detail string
}

var slashMenuItems = []SlashItem{
	{Label: "/models", Detail: "[provider|provider/model]  pick model or switch provider"},
	{Label: "/connect", Detail: "[provider]  connect a preset or custom LLM provider"},
	{Label: "/test-provider", Detail: "[name]  test connectivity to an LLM provider"},
	{Label: "/new", Detail: "start a fresh conversation and session"},
	{Label: "/clear", Detail: "clear screen and start a fresh conversation"},
	{Label: "/resume", Detail: "[session-id]  continue an earlier investigation"},
	{Label: "/sessions", Detail: "list saved Blackboard investigation sessions"},
	{Label: "/open", Detail: "<session-id>  open a saved session"},
	{Label: "/retry", Detail: "send your last message again"},
	{Label: "/compact", Detail: "keep conversation summary, drop older messages"},
	{Label: "/goal", Detail: "[max N | status | clear | TEXT]  work toward a persistent objective"},
	{Label: "/ctf", Detail: "[URL] [description]  solve a CTF challenge in this folder or at URL"},
	{Label: "/recon", Detail: "[TARGET]  inspect or open recon maps"},
	{Label: "/graph", Detail: "inspect the active attack surface graph"},
	{Label: "/think", Detail: "[off|low|medium|high|xhigh]  reasoning effort (bare cycles)"},
	{Label: "/steps", Detail: "[N]  max tool steps per investigation"},
	{Label: "/scope", Detail: "<TARGETS | file PATH>  hosts/CIDRs/wildcards the agent may touch (!HOST excludes)"},
	{Label: "/workspace", Detail: "[NAME | new NAME | show | delete NAME]  per-target scope, rules, and accounts"},
	{
		Label:  "/accounts",
		Detail: "[add NAME | from ID NAME | private NAME VAL | renew NAME CMD | forget NAME]  test accounts",
	},
	{Label: "/mode", Detail: "[ask|auto_safe|yolo|plan]  human-in-the-loop approval mode"},
	{Label: "/plan", Detail: "<task>  look only: read and plan without making changes"},
	{Label: "/tasks", Detail: "show the Blackboard task list"},
	{Label: "/findings", Detail: "show Evidence Gate verdicts and verified findings"},
	{Label: "/btw", Detail: "<question>  side question without mutating investigation state"},
	{Label: "/clip", Detail: "show the last copied text (~/.osm/clipboard.txt)"},
	{Label: "/copy", Detail: "copy the last assistant answer to clipboard"},
	{Label: "/context", Detail: "show context window budget and token estimate"},
	{Label: "/status", Detail: "show active session, scope, coverage, findings, and usage"},
	{Label: "/cost", Detail: "show token usage and call counts per role"},
	{Label: "/doctor", Detail: "check model server, sandbox, config, skills, and CLI tools"},
	{Label: "/skills", Detail: "list playbooks in ./skills and ~/.osm/skills"},
	{Label: "/lessons", Detail: "[forget NAME]  list or remove learned lessons (~/.osm/lessons)"},
	{Label: "/memory", Detail: "[show | add <note> | clear]  persistent notes"},
	{Label: "/report", Detail: "[FILE]  export verified findings (.md, .json, .sarif)"},
	{Label: "/writeup", Detail: "[FILE]  write a security report or CTF writeup"},
	{Label: "/export", Detail: "[FILE]  export conversation and findings as Markdown"},
	{Label: "/save-session", Detail: "[PARENT]  save full recon and session data under TARGET/SESSION-ID"},
	{Label: "/jobs", Detail: "[stop N]  list or stop background OS/agent jobs"},
	{Label: "/agents", Detail: "[N | stop N | max N]  inspect or control helper agents"},
	{Label: "/checkpoint", Detail: "save a snapshot of the working directory"},
	{Label: "/undo", Detail: "[list | N]  restore working directory from a checkpoint"},
	{Label: "/hooks", Detail: "[add <before|after> <tool_glob> <cmd> | clear]  tool hooks"},
	{
		Label:  "/rules",
		Detail: "[header K: V | rate N | note TEXT | onebug | done H B | callback ADDR | clear]  program rules",
	},
	{Label: "/caido", Detail: "[connect [URL] | scope | off]  Caido proxy integration"},
	{Label: "/mcp", Detail: "[add <name> <url|cmd...> | remove <name>]  MCP servers"},
	{Label: "/tools", Detail: "show all agent tool groups and external pentest binaries"},
	{Label: "/install-tools", Detail: "[all | NAME...]  install missing pentest/recon CLI tools"},
	{Label: "/update-tools", Detail: "update installed pentest/recon CLI tools"},
	{Label: "/pause", Detail: "stop the active investigation and save state"},
	{Label: "/version", Detail: "show version"},
	{Label: "/help", Detail: "list commands and examples"},
	{Label: "/exit", Detail: "quit OSM"},
}

var slashAliases = map[string]string{
	"/model":       "/models",
	"/providers":   "/models",
	"/reset":       "/clear",
	"/usage":       "/cost",
	"/stats":       "/cost",
	"/todos":       "/tasks",
	"/config":      "/status",
	"/permissions": "/mode",
	"/rewind":      "/undo",
	"/bashes":      "/jobs",
	"/sessions":    "/sessions",
	"/quit":        "/exit",
	"/q":           "/exit",
	"/target":      "/scope",
	"/effort":      "/think",
	"/flags":       "/findings",
	"/helpers":     "/agents",
	"/ws":          "/workspace",
	"/workspaces":  "/workspace",
	"/cancel":      "/pause",
	"/stop":        "/pause",
}

// StartInputReader reads lines from stdin: uses raw-mode interactive `/` menu when stdin is a TTY,
// or buffered line scanning when piped/non-interactive.
func (a *App) StartInputReader(r *os.File) {
	if r == nil {
		r = os.Stdin
	}
	if !term.IsTerminal(int(r.Fd())) {
		a.StartStdinReader(r)
		return
	}
	go a.runInteractiveReader(r)
}

func (a *App) runInteractiveReader(r *os.File) {
	defer close(a.lineCh)
	var history []string

	for {
		// Wait until RunInteractive is ready for the next line so raw mode never
		// interferes with cooked-mode command/chat output.
		if _, ok := <-a.readyCh; !ok {
			return
		}

		a.promptMu.Lock()
		target := a.currentTargetLabel()
		prompt := a.ui.PromptString(target)
		a.promptMu.Unlock()

		line, ok := readInteractiveLine(r, prompt, history, a.running.Load)
		if !ok {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && (len(history) == 0 || history[len(history)-1] != trimmed) {
			history = append(history, trimmed)
		}
		a.lineCh <- line
	}
}

func filterSlashItems(prefix string) []SlashItem {
	p := strings.ToLower(strings.TrimSpace(prefix))
	if p == "" || !strings.HasPrefix(p, "/") {
		return nil
	}
	// Once user typed a space, they are typing arguments for a specific command.
	if strings.Contains(p, " ") {
		cmd := strings.Fields(p)[0]
		for _, it := range slashMenuItems {
			if it.Label == cmd {
				return []SlashItem{it}
			}
		}
		return nil
	}
	var out []SlashItem
	for _, it := range slashMenuItems {
		if strings.HasPrefix(it.Label, p) {
			out = append(out, it)
		}
	}
	return out
}
