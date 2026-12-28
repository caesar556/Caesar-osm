package main

import (
	"caesar-osm/modules/caido"
	"caesar-osm/modules/config"
	"caesar-osm/modules/hooks"
	"caesar-osm/modules/mcp"
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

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
		a.ui.Success(fmt.Sprintf(
			"Caido connected (%s, version %s, project: %s)",
			a.caidoCli.URL(), ver, cmp.Or(proj, "none"),
		))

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
