package main

import (
	"caesar-osm/modules/config"
	"caesar-osm/modules/tools"
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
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
