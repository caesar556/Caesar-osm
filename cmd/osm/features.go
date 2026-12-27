package main

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/caido"
	"caesar-osm/modules/config"
	"caesar-osm/modules/hooks"
	"caesar-osm/modules/mcp"
	"caesar-osm/modules/tools"
)

func (a *App) saveCfg() {
	if a.cfgPath != "" {
		if err := config.Save(a.cfgPath, a.cfg); err != nil {
			a.ui.Err("Failed to save config: " + err.Error())
		}
	}
}

func (a *App) effectiveRules() config.RulesConfig {
	if ws := a.cfg.ActiveWorkspace; ws != "" {
		if w, ok := a.cfg.Workspaces[ws]; ok {
			return w.Rules
		}
	}
	return a.cfg.Rules
}

func (a *App) setEffectiveRules(r config.RulesConfig) {
	if ws := a.cfg.ActiveWorkspace; ws != "" {
		if w, ok := a.cfg.Workspaces[ws]; ok {
			w.Rules = r
			w.UpdatedAt = time.Now().Format(time.RFC3339)
			a.cfg.Workspaces[ws] = w
			a.saveCfg()
			return
		}
	}
	a.cfg.Rules = r
	a.saveCfg()
}

func (a *App) effectiveAccounts() map[string]tools.Account {
	if ws := a.cfg.ActiveWorkspace; ws != "" {
		if w, ok := a.cfg.Workspaces[ws]; ok && len(w.Accounts) > 0 {
			return w.Accounts
		}
	}
	return a.cfg.Accounts
}

func (a *App) setEffectiveAccounts(accs map[string]tools.Account) {
	if ws := a.cfg.ActiveWorkspace; ws != "" {
		if w, ok := a.cfg.Workspaces[ws]; ok {
			w.Accounts = accs
			w.UpdatedAt = time.Now().Format(time.RFC3339)
			a.cfg.Workspaces[ws] = w
			a.saveCfg()
			return
		}
	}
	a.cfg.Accounts = accs
	a.saveCfg()
}

// /workspace [NAME | new NAME | show | delete NAME]
func (a *App) handleWorkspace(arg string) {
	arg = strings.TrimSpace(arg)
	if a.cfg.Workspaces == nil {
		a.cfg.Workspaces = map[string]config.WorkspaceConfig{}
	}
	fields := strings.Fields(arg)

	switch {
	case arg == "" || arg == "show":
		if len(a.cfg.Workspaces) == 0 {
			a.ui.Info("No workspaces configured yet. Active: (default). Use `/workspace new <name>` to create one.")
			return
		}
		var rows [][]string
		names := make([]string, 0, len(a.cfg.Workspaces))
		for k := range a.cfg.Workspaces {
			names = append(names, k)
		}
		slices.Sort(names)
		for _, name := range names {
			w := a.cfg.Workspaces[name]
			mark := ""
			if name == a.cfg.ActiveWorkspace {
				mark = "★ "
			}
			rows = append(rows, []string{
				mark + name,
				cmp.Or(w.Scope, "(none)"),
				fmt.Sprintf("%d", len(w.Accounts)),
				cmp.Or(w.Rules.Note, "-"),
			})
		}
		a.ui.RenderTable([]string{"Workspace", "Scope", "Accounts", "Note"}, rows)

	case len(fields) == 2 && fields[0] == "new":
		name := fields[1]
		if _, exists := a.cfg.Workspaces[name]; exists {
			a.ui.Warn(fmt.Sprintf("Workspace %q already exists. Use `/workspace %s` to switch to it.", name, name))
			return
		}
		a.cfg.Workspaces[name] = config.WorkspaceConfig{
			Name:      name,
			UpdatedAt: time.Now().Format(time.RFC3339),
		}
		a.cfg.ActiveWorkspace = name
		a.saveCfg()
		a.ui.Success(fmt.Sprintf("Created and switched to workspace %q", name))

	case len(fields) == 2 && fields[0] == "delete":
		name := fields[1]
		if _, exists := a.cfg.Workspaces[name]; !exists {
			a.ui.Err(fmt.Sprintf("Workspace %q not found.", name))
			return
		}
		delete(a.cfg.Workspaces, name)
		if a.cfg.ActiveWorkspace == name {
			a.cfg.ActiveWorkspace = ""
		}
		a.saveCfg()
		a.ui.Success(fmt.Sprintf("Deleted workspace %q", name))

	case len(fields) == 1:
		name := fields[0]
		if name == "default" {
			a.cfg.ActiveWorkspace = ""
			a.saveCfg()
			a.ui.Success("Switched to default workspace")
			return
		}
		w, ok := a.cfg.Workspaces[name]
		if !ok {
			a.ui.Err(fmt.Sprintf("Unknown workspace %q. Use `/workspace new %s` to create it.", name, name))
			return
		}
		a.cfg.ActiveWorkspace = name
		a.saveCfg()
		if w.Scope != "" {
			a.setScope(w.Scope)
		}
		a.ui.Success(fmt.Sprintf("Switched to workspace %q", name))

	default:
		a.ui.Warn("Usage: /workspace [NAME | new NAME | show | delete NAME]")
	}
}

// /accounts [add NAME [Header: Value] | from ID NAME | private NAME VAL | renew NAME CMD | forget NAME]
func (a *App) handleAccounts(ctx context.Context, arg string) {
	arg = strings.TrimSpace(arg)
	accs := maps.Clone(a.effectiveAccounts())
	if accs == nil {
		accs = map[string]tools.Account{}
	}
	fields := strings.Fields(arg)

	switch {
	case len(fields) == 0:
		if len(accs) == 0 {
			a.ui.Info("No test accounts configured. Use `/accounts add <name> Cookie: <val>` or `/accounts from <caido_id> <name>`.")
			return
		}
		names := make([]string, 0, len(accs))
		for k := range accs {
			names = append(names, k)
		}
		slices.Sort(names)
		var rows [][]string
		for _, n := range names {
			acc := accs[n]
			var hdrs []string
			for k := range acc.Headers {
				hdrs = append(hdrs, k)
			}
			slices.Sort(hdrs)
			rows = append(rows, []string{
				n,
				strings.Join(hdrs, ", "),
				fmt.Sprintf("%d", len(acc.Private)),
				cmp.Or(acc.Renew, "-"),
			})
		}
		a.ui.RenderTable([]string{"Account", "Headers", "Private Values", "Renew Command"}, rows)

	case fields[0] == "add" && len(fields) >= 2:
		name := fields[1]
		rest := strings.TrimSpace(strings.TrimPrefix(arg, "add "+name))
		hdrs := map[string]string{}
		if rest != "" {
			if k, v, ok := strings.Cut(rest, ":"); ok {
				hdrs[strings.TrimSpace(k)] = strings.TrimSpace(v)
			} else {
				a.ui.Warn("Header must be in `Name: Value` format (e.g. `Cookie: session=abc`).")
				return
			}
		} else {
			a.promptMu.Lock()
			fmt.Print("Header (e.g. Cookie: session=...): ")
			a.promptMu.Unlock()
			line, ok := <-a.lineCh
			if !ok {
				return
			}
			if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok {
				hdrs[strings.TrimSpace(k)] = strings.TrimSpace(v)
			} else {
				a.ui.Warn("Invalid header format; aborted.")
				return
			}
		}
		acc := accs[name]
		if acc.Headers == nil {
			acc.Headers = map[string]string{}
		}
		maps.Copy(acc.Headers, hdrs)
		accs[name] = acc
		a.setEffectiveAccounts(accs)
		a.ui.Success(fmt.Sprintf("Saved test account %q", name))

	case fields[0] == "from" && len(fields) >= 3:
		if a.caidoCli == nil {
			a.ui.Warn("Caido is not connected. Run `/caido connect` first.")
			return
		}
		req, err := a.caidoCli.Get(ctx, fields[1])
		if err != nil {
			a.ui.Err("Caido lookup failed: " + err.Error())
			return
		}
		name := fields[2]
		hdrs := map[string]string{}
		for _, line := range strings.Split(req.Raw, "\n") {
			line = strings.TrimRight(line, "\r")
			if line == "" {
				break
			}
			if k, v, ok := strings.Cut(line, ":"); ok {
				kl := strings.ToLower(strings.TrimSpace(k))
				if kl == "cookie" || kl == "authorization" || strings.HasPrefix(kl, "x-") {
					hdrs[strings.TrimSpace(k)] = strings.TrimSpace(v)
				}
			}
		}
		if len(hdrs) == 0 {
			a.ui.Warn("No Cookie, Authorization, or X-* headers found in that Caido request.")
			return
		}
		acc := accs[name]
		acc.Headers = hdrs
		accs[name] = acc
		a.setEffectiveAccounts(accs)
		a.ui.Success(fmt.Sprintf("Imported account %q from Caido request %s (%d auth header(s))", name, fields[1], len(hdrs)))

	case fields[0] == "private" && len(fields) >= 3:
		name := fields[1]
		val := strings.TrimSpace(strings.TrimPrefix(arg, "private "+name))
		acc, ok := accs[name]
		if !ok {
			a.ui.Err(fmt.Sprintf("Unknown account %q", name))
			return
		}
		acc.Private = append(acc.Private, val)
		accs[name] = acc
		a.setEffectiveAccounts(accs)
		a.ui.Success(fmt.Sprintf("Added private value to %q", name))

	case fields[0] == "renew" && len(fields) >= 3:
		name := fields[1]
		cmdStr := strings.TrimSpace(strings.TrimPrefix(arg, "renew "+name))
		acc, ok := accs[name]
		if !ok {
			a.ui.Err(fmt.Sprintf("Unknown account %q", name))
			return
		}
		acc.Renew = cmdStr
		accs[name] = acc
		a.setEffectiveAccounts(accs)
		a.ui.Success(fmt.Sprintf("Set renew command for %q", name))

	case fields[0] == "forget" && len(fields) == 2:
		delete(accs, fields[1])
		a.setEffectiveAccounts(accs)
		a.ui.Success(fmt.Sprintf("Removed account %q", fields[1]))

	default:
		a.ui.Warn("Usage: /accounts [add NAME [Header: Value] | from ID NAME | private NAME VAL | renew NAME CMD | forget NAME]")
	}
}

// /caido [connect [URL] | scope | off]
func (a *App) handleCaido(ctx context.Context, arg string) {
	fields := strings.Fields(strings.TrimSpace(arg))
	switch {
	case len(fields) == 0:
		if a.caidoCli == nil {
			a.ui.Info("Caido is not connected. Run `/caido connect [http://127.0.0.1:8080]`.")
			return
		}
		ver, proj, err := a.caidoCli.Status(ctx)
		if err != nil {
			a.ui.Warn("Caido configured (" + a.caidoCli.URL() + ") but status check failed: " + err.Error())
			return
		}
		a.ui.Success(fmt.Sprintf("Caido connected (%s, version %s, project: %s)", a.caidoCli.URL(), ver, cmp.Or(proj, "none")))

	case fields[0] == "connect":
		urlStr := "http://127.0.0.1:8080"
		if len(fields) >= 2 {
			urlStr = fields[1]
		} else if a.cfg.Caido.URL != "" {
			urlStr = a.cfg.Caido.URL
		}
		cli, err := caido.New(caido.Config{
			URL:     urlStr,
			Token:   a.cfg.Caido.Token,
			Refresh: a.cfg.Caido.Refresh,
		})
		if err != nil {
			a.ui.Err(err.Error())
			return
		}
		cli.Saved = func(nc caido.Config) {
			a.cfg.Caido.URL = nc.URL
			a.cfg.Caido.Token = nc.Token
			a.cfg.Caido.Refresh = nc.Refresh
			a.saveCfg()
		}
		if _, _, err := cli.Status(ctx); err != nil {
			a.ui.Info("Starting Caido device login...")
			if lerr := cli.Login(ctx, func(page, code string) {
				a.ui.Info(fmt.Sprintf("Open %s and enter code: %s", page, code))
			}); lerr != nil {
				a.ui.Err("Caido login failed: " + lerr.Error())
				return
			}
		}
		a.caidoCli = cli
		a.cfg.Caido.URL = urlStr
		a.saveCfg()
		ver, proj, _ := cli.Status(ctx)
		a.ui.Success(fmt.Sprintf("Connected to Caido %s (project: %s)", ver, cmp.Or(proj, "none")))

	case fields[0] == "scope":
		if a.caidoCli == nil {
			a.ui.Warn("Caido is not connected. Run `/caido connect` first.")
			return
		}
		scopes, err := a.caidoCli.Scopes(ctx)
		if err != nil {
			a.ui.Err("Failed to fetch Caido scopes: " + err.Error())
			return
		}
		if len(scopes) == 0 {
			a.ui.Info("No scopes defined in Caido.")
			return
		}
		var allow []string
		for _, s := range scopes {
			allow = append(allow, s.Allowlist...)
			for _, deny := range s.Denylist {
				allow = append(allow, "!"+deny)
			}
		}
		if len(allow) > 0 {
			a.setScope(strings.Join(allow, ","))
		}

	case fields[0] == "off":
		a.caidoCli = nil
		a.cfg.Caido = config.CaidoConfig{}
		a.saveCfg()
		a.ui.Success("Disconnected Caido.")

	default:
		a.ui.Warn("Usage: /caido [connect [URL] | scope | off]")
	}
}

// /rules [header K: V | rate N | note TEXT | onebug | done H B | callback ADDR | clear]
func (a *App) handleRules(arg string) {
	arg = strings.TrimSpace(arg)
	r := a.effectiveRules()
	fields := strings.Fields(arg)

	switch {
	case len(fields) == 0:
		a.showRules()
		var extra [][]string
		for k, v := range r.Headers {
			extra = append(extra, []string{"Header", k + ": " + v})
		}
		if r.Rate > 0 {
			extra = append(extra, []string{"Rate Limit", fmt.Sprintf("%d req/sec", r.Rate)})
		}
		if r.OneBug {
			extra = append(extra, []string{"OneBug", "enabled"})
		}
		if r.Callback != "" {
			extra = append(extra, []string{"Callback", r.Callback})
		}
		if r.Note != "" {
			extra = append(extra, []string{"Program Note", r.Note})
		}
		if len(extra) > 0 {
			a.ui.RenderTable([]string{"Program Rule", "Value"}, extra)
		}

	case fields[0] == "header" && len(fields) >= 2:
		rest := strings.TrimSpace(strings.TrimPrefix(arg, "header"))
		k, v, ok := strings.Cut(rest, ":")
		if !ok {
			a.ui.Warn("Usage: /rules header Name: Value")
			return
		}
		if r.Headers == nil {
			r.Headers = map[string]string{}
		}
		r.Headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		a.setEffectiveRules(r)
		a.ui.Success("Added program header: " + strings.TrimSpace(k))

	case fields[0] == "rate" && len(fields) == 2:
		n, err := strconv.Atoi(fields[1])
		if err != nil || n < 0 {
			a.ui.Warn("Usage: /rules rate <req_per_sec>")
			return
		}
		r.Rate = n
		a.setEffectiveRules(r)
		a.ui.Success(fmt.Sprintf("Set rate limit to %d req/sec", n))

	case fields[0] == "note" && len(fields) >= 2:
		r.Note = strings.TrimSpace(strings.TrimPrefix(arg, "note"))
		a.setEffectiveRules(r)
		a.ui.Success("Saved program note.")

	case fields[0] == "onebug":
		r.OneBug = !r.OneBug
		a.setEffectiveRules(r)
		a.ui.Success(fmt.Sprintf("OneBug mode: %v", r.OneBug))

	case fields[0] == "done" && len(fields) >= 3:
		if r.Done == nil {
			r.Done = map[string]string{}
		}
		r.Done[fields[1]] = strings.TrimSpace(strings.TrimPrefix(arg, "done "+fields[1]))
		a.setEffectiveRules(r)
		a.ui.Success(fmt.Sprintf("Marked %s as done", fields[1]))

	case fields[0] == "callback" && len(fields) == 2:
		r.Callback = fields[1]
		a.setEffectiveRules(r)
		a.ui.Success("Set callback address: " + fields[1])

	case fields[0] == "clear":
		a.setEffectiveRules(config.RulesConfig{})
		a.ui.Success("Cleared program rules.")

	default:
		a.ui.Warn("Usage: /rules [header K: V | rate N | note TEXT | onebug | done H B | callback ADDR | clear]")
	}
}

// /mcp [add <name> <url|cmd...> | remove <name>]
func (a *App) handleMCP(arg string) {
	fields := strings.Fields(strings.TrimSpace(arg))
	if a.cfg.MCP == nil {
		a.cfg.MCP = map[string]mcp.Server{}
	}
	switch {
	case len(fields) == 0:
		if len(a.cfg.MCP) == 0 {
			a.ui.Info("No MCP servers configured. Use `/mcp add <name> <url_or_command...>`.")
			return
		}
		names := make([]string, 0, len(a.cfg.MCP))
		for k := range a.cfg.MCP {
			names = append(names, k)
		}
		slices.Sort(names)
		var rows [][]string
		for _, n := range names {
			s := a.cfg.MCP[n]
			target := s.URL
			if target == "" {
				target = strings.Join(s.Command, " ")
			}
			rows = append(rows, []string{n, target})
		}
		a.ui.RenderTable([]string{"MCP Server", "Endpoint / Command"}, rows)

	case fields[0] == "add" && len(fields) >= 3:
		name := fields[1]
		target := fields[2:]
		var srv mcp.Server
		if len(target) == 1 && (strings.HasPrefix(target[0], "http://") || strings.HasPrefix(target[0], "https://")) {
			srv.URL = target[0]
		} else {
			srv.Command = target
		}
		a.cfg.MCP[name] = srv
		a.saveCfg()
		a.ui.Success(fmt.Sprintf("Added MCP server %q", name))

	case (fields[0] == "remove" || fields[0] == "delete") && len(fields) == 2:
		delete(a.cfg.MCP, fields[1])
		a.saveCfg()
		a.ui.Success(fmt.Sprintf("Removed MCP server %q", fields[1]))

	default:
		a.ui.Warn("Usage: /mcp [add <name> <url|cmd...> | remove <name>]")
	}
}

// /hooks [add <before|after> <tool_glob> <cmd> | clear]
func (a *App) handleHooks(arg string) {
	arg = strings.TrimSpace(arg)
	fields := strings.Fields(arg)
	if a.cfg.Hooks == nil {
		a.cfg.Hooks = hooks.Hooks{}
	}
	switch {
	case len(fields) == 0:
		var rows [][]string
		for _, phase := range []string{"before", "after"} {
			for _, h := range a.cfg.Hooks[phase] {
				rows = append(rows, []string{phase, h.Tool, h.Run})
			}
		}
		if len(rows) == 0 {
			a.ui.Info("No hooks configured. Use `/hooks add <before|after> <tool_glob> <command>`.")
			return
		}
		a.ui.RenderTable([]string{"Phase", "Tool Pattern", "Command"}, rows)

	case fields[0] == "add" && len(fields) >= 4:
		phase := strings.ToLower(fields[1])
		if phase != "before" && phase != "after" {
			a.ui.Warn("Hook phase must be `before` or `after`.")
			return
		}
		toolPat := fields[2]
		prefix := fields[0] + " " + fields[1] + " " + fields[2]
		cmdStr := strings.TrimSpace(strings.TrimPrefix(arg, prefix))
		a.cfg.Hooks[phase] = append(a.cfg.Hooks[phase], hooks.Hook{Tool: toolPat, Run: cmdStr})
		a.saveCfg()
		a.ui.Success(fmt.Sprintf("Added %s hook for %q", phase, toolPat))

	case fields[0] == "clear":
		a.cfg.Hooks = hooks.Hooks{}
		a.saveCfg()
		a.ui.Success("Cleared all hooks.")

	default:
		a.ui.Warn("Usage: /hooks [add <before|after> <tool_glob> <command> | clear]")
	}
}

// /lessons [forget NAME]
func (a *App) handleLessons(arg string) {
	home, _ := os.UserHomeDir()
	dir := filepath.Join(home, ".osm", "lessons")
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 2 && fields[0] == "forget" {
		target := filepath.Join(dir, fields[1])
		if err := os.RemoveAll(target); err != nil {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success("Removed lesson: " + fields[1])
		return
	}
	ls := tools.Skills(dir)
	if len(ls) == 0 {
		a.ui.Info("No learned lessons yet in " + dir)
		return
	}
	var rows [][]string
	for _, l := range ls {
		rows = append(rows, []string{l.Name, truncateRunes(l.Desc, 70)})
	}
	a.ui.RenderTable([]string{"Lesson", "Description"}, rows)
}

// /jobs [stop N]
func (a *App) handleJobs(arg string) {
	a.mu.Lock()
	t := a.tools
	a.mu.Unlock()
	if t == nil {
		a.ui.Info("No active session or background jobs.")
		return
	}
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 2 && fields[0] == "stop" {
		id, err := strconv.Atoi(fields[1])
		if err != nil {
			a.ui.Warn("Usage: /jobs stop <id>")
			return
		}
		if err := t.StopJob(id); err != nil {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success(fmt.Sprintf("Stopped job #%d", id))
		return
	}
	jobs := t.Jobs()
	if len(jobs) == 0 {
		a.ui.Info("No background jobs.")
		return
	}
	var rows [][]string
	for _, j := range jobs {
		status := fmt.Sprintf("exit %d", j.Exit)
		if j.Running {
			status = "running"
		}
		rows = append(rows, []string{
			fmt.Sprintf("%d", j.ID),
			status,
			j.Took.Round(time.Second).String(),
			truncateRunes(j.Command, 55),
		})
	}
	a.ui.RenderTable([]string{"ID", "Status", "Elapsed", "Command"}, rows)
}

// /agents [N | stop N]
func (a *App) handleAgents(arg string) {
	a.mu.Lock()
	eng := a.engine
	a.mu.Unlock()
	if eng == nil {
		a.ui.Info("No active agent engine.")
		return
	}
	fields := strings.Fields(strings.TrimSpace(arg))
	if len(fields) == 2 && fields[0] == "stop" {
		id, err := strconv.Atoi(fields[1])
		if err != nil {
			a.ui.Warn("Usage: /agents stop <id>")
			return
		}
		if err := eng.StopHelper(id); err != nil {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success(fmt.Sprintf("Stopped helper agent #%d", id))
		return
	}
	helpers := eng.Helpers()
	if len(helpers) == 0 {
		a.ui.Info("No helper agents started in this run.")
		return
	}
	if len(fields) == 1 {
		if id, err := strconv.Atoi(fields[0]); err == nil {
			for _, h := range helpers {
				if h.ID == id {
					a.ui.PrintMarkdown(fmt.Sprintf("### Agent #%d (%s)\n- **Status:** %s\n- **Task:** %s\n- **Steps:** %d · **Tokens:** %d\n\n%s",
						h.ID, cmp.Or(h.Title, h.Kind, "helper"), h.Status, h.Task, h.Steps, h.Tokens, h.Report))
					return
				}
			}
			a.ui.Warn(fmt.Sprintf("Helper agent #%d not found.", id))
			return
		}
	}
	var rows [][]string
	for _, h := range helpers {
		rows = append(rows, []string{
			fmt.Sprintf("%d", h.ID),
			cmp.Or(h.Title, h.Kind, "helper"),
			h.Status,
			fmt.Sprintf("%d", h.Steps),
			truncateRunes(h.Task, 45),
		})
	}
	a.ui.RenderTable([]string{"ID", "Role", "Status", "Steps", "Task"}, rows)
}

func (a *App) checkpointBase() string {
	a.mu.Lock()
	dir := a.sessionDir
	a.mu.Unlock()
	if dir != "" {
		return filepath.Join(dir, "checkpoints")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".osm", "checkpoints")
}

// /checkpoint
func (a *App) handleCheckpoint() {
	cwd, err := os.Getwd()
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	base := a.checkpointBase()
	_ = os.MkdirAll(base, 0o700)
	entries, _ := os.ReadDir(base)
	id := len(entries) + 1
	dest := filepath.Join(base, fmt.Sprintf("%03d-%s", id, time.Now().Format("150405")))
	if err := copyWorkDir(cwd, dest); err != nil {
		a.ui.Err("Checkpoint failed: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Saved checkpoint #%d (%s)", id, dest))
}

// /undo [list | N]
func (a *App) handleUndo(arg string) {
	base := a.checkpointBase()
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) == 0 {
		a.ui.Info("No checkpoints saved yet. Use `/checkpoint` first.")
		return
	}
	arg = strings.TrimSpace(arg)
	if arg == "list" {
		var rows [][]string
		for i, e := range entries {
			rows = append(rows, []string{fmt.Sprintf("%d", i+1), e.Name()})
		}
		a.ui.RenderTable([]string{"#", "Checkpoint"}, rows)
		return
	}
	idx := len(entries)
	if arg != "" {
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > len(entries) {
			a.ui.Warn(fmt.Sprintf("Usage: /undo [list | 1..%d]", len(entries)))
			return
		}
		idx = n
	}
	src := filepath.Join(base, entries[idx-1].Name())
	cwd, err := os.Getwd()
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	if err := copyWorkDir(src, cwd); err != nil {
		a.ui.Err("Restore failed: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Restored working directory from checkpoint #%d (%s)", idx, entries[idx-1].Name()))
}

func copyWorkDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return err
		}
		name := d.Name()
		if name == ".git" || name == "checkpoints" || name == "refrence-code" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// /ctf [URL] [description]
func (a *App) handleCTF(ctx context.Context, arg string) {
	a.mu.Lock()
	a.activeCTF = true
	a.mu.Unlock()
	prompt := strings.TrimSpace(arg)
	if prompt == "" {
		prompt = "Solve the CTF challenge in the current working directory and find the flag."
	}
	a.StartInvestigation(ctx, prompt, "")
}

// /clip
func (a *App) showClip() {
	home, _ := os.UserHomeDir()
	clipFile := filepath.Join(home, ".osm", "clipboard.txt")
	if b, err := os.ReadFile(clipFile); err == nil && strings.TrimSpace(string(b)) != "" {
		a.ui.PrintMarkdown(string(b))
		return
	}
	a.mu.Lock()
	lc := a.lastClip
	a.mu.Unlock()
	if lc == "" {
		a.ui.Info("Clipboard is empty.")
		return
	}
	a.ui.PrintMarkdown(lc)
}
