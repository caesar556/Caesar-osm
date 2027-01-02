package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/caido"
	"caesar-osm/modules/config"
	"caesar-osm/modules/model"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/report"
	"caesar-osm/modules/tools"
)

// resolveSkillsDir finds the active playbook directory regardless of cwd
// (handles running from the repo root, via bin/osm, or from an arbitrary directory).
func resolveSkillsDir() string {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	var candidates []string
	if cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, "skills"))
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "..", "skills"),
			filepath.Join(exeDir, "skills"),
		)
	}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, ".osm", "skills"))
	}
	for _, d := range candidates {
		if len(tools.Skills(d)) > 0 {
			return filepath.Clean(d)
		}
	}
	if cwd != "" {
		return filepath.Join(cwd, "skills")
	}
	return ""
}

func (a *App) showSkills() {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	dirs := []string{resolveSkillsDir()}
	if cwd != "" {
		dirs = append(dirs, filepath.Join(cwd, "skills"))
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".osm", "skills"))
	}
	var all []tools.Skill
	seen := map[string]bool{}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		for _, s := range tools.Skills(d) {
			if !seen[s.Name] {
				seen[s.Name] = true
				all = append(all, s)
			}
		}
	}
	if len(all) == 0 {
		a.ui.Info("No skills found in ./skills, <binary>/../skills, or ~/.osm/skills.")
		return
	}
	rows := make([][]string, 0, len(all))
	for _, s := range all {
		rows = append(rows, []string{s.Name, truncateRunes(s.Desc, 70)})
	}
	a.ui.RenderTable([]string{"Skill", "Description"}, rows)
}

func (a *App) handleMemory(arg string) {
	home, err := os.UserHomeDir()
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	memPath := filepath.Join(home, ".osm", "memory.md")
	arg = strings.TrimSpace(arg)

	switch {
	case arg == "" || arg == "show":
		data, err := os.ReadFile(memPath)
		if err != nil {
			if os.IsNotExist(err) {
				a.ui.Info("No persistent memory yet (" + memPath + "). Use `/memory add <note>` to save one.")
				return
			}
			a.ui.Err(err.Error())
			return
		}
		if strings.TrimSpace(string(data)) == "" {
			a.ui.Info("Memory file is empty (" + memPath + ").")
			return
		}
		a.ui.PrintMarkdown(string(data))

	case arg == "clear":
		if err := os.Remove(memPath); err != nil && !os.IsNotExist(err) {
			a.ui.Err(err.Error())
			return
		}
		a.ui.Success("Cleared " + memPath)

	case strings.HasPrefix(arg, "add "):
		note := strings.TrimSpace(strings.TrimPrefix(arg, "add "))
		if note == "" {
			a.ui.Warn("Usage: /memory add <note>")
			return
		}
		if err := os.MkdirAll(filepath.Dir(memPath), 0o700); err != nil {
			a.ui.Err(err.Error())
			return
		}
		f, err := os.OpenFile(memPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			a.ui.Err(err.Error())
			return
		}
		_, werr := fmt.Fprintf(f, "- [%s] %s\n", time.Now().Format("2006-01-02 15:04"), note)
		_ = f.Close()
		if werr != nil {
			a.ui.Err(werr.Error())
			return
		}
		a.ui.Success("Saved note to " + memPath)

	default:
		a.ui.Warn("Usage: /memory [show | add <note> | clear]")
	}
}

func (a *App) showTools() {
	a.mu.Lock()
	t := a.tools
	a.mu.Unlock()

	if t == nil {
		cwd, _ := os.Getwd()
		t = &tools.Tools{
			Box:   tools.Box{Dir: cwd, Net: true},
			Extra: &tools.Extra{Look: true},
		}
	}

	raw := t.Schema()
	var defs []struct {
		Type     string `json:"type"`
		Function struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &defs); err != nil {
		a.ui.Err("Failed to inspect tool schema: " + err.Error())
		return
	}
	rows := make([][]string, 0, len(defs))
	for _, d := range defs {
		desc := strings.ReplaceAll(d.Function.Description, "\n", " ")
		rows = append(rows, []string{d.Function.Name, truncateRunes(desc, 75)})
	}
	a.ui.RenderTable([]string{"Tool", "Description"}, rows)
}

func (a *App) runDoctor(ctx context.Context) {
	var rows [][]string

	// 1. Sandbox check
	if tools.JailWorks() {
		rows = append(rows, []string{"Bubblewrap Jail", "OK", "bwrap sandbox active"})
	} else {
		rows = append(rows, []string{"Bubblewrap Jail", "FAIL", "unavailable; tool execution is blocked"})
	}
	if err := tools.NetJailWorks(); err != nil {
		rows = append(rows, []string{"Scoped Network Jail", "FAIL", err.Error()})
	} else {
		rows = append(rows, []string{"Scoped Network Jail", "OK", "network namespace and scope firewall active"})
	}

	// 2. Config check
	if err := a.cfg.Validate(); err != nil {
		rows = append(rows, []string{"Config", "FAIL", err.Error()})
	} else {
		rows = append(rows, []string{"Config", "OK", a.cfgPath})
	}

	// 3. Active Provider connectivity
	pName := a.cfg.ActiveProvider
	if status, lat, err := a.cfg.TestConnectivity(ctx, pName); err != nil {
		rows = append(rows, []string{"Provider (" + pName + ")", "FAIL", err.Error()})
	} else {
		rows = append(rows, []string{
			"Provider (" + pName + ")", "OK",
			fmt.Sprintf("%s (%s)", status, lat.Round(time.Millisecond)),
		})
	}

	// 4. Skills directory
	skillsDir := resolveSkillsDir()
	sk := tools.Skills(skillsDir)
	if len(sk) > 0 {
		rows = append(rows, []string{"Skills", "OK", fmt.Sprintf("%d loaded from %s", len(sk), skillsDir)})
	} else {
		rows = append(rows, []string{"Skills", "WARN", "no skills found (checked ./skills, <binary>/../skills, ~/.osm/skills)"})
	}

	// 5. External security binaries
	bins := []string{"curl", "python3", "git"}
	for _, spec := range extTools {
		bins = append(bins, spec.Name)
	}
	slices.Sort(bins)
	bins = slices.Compact(bins)
	var found, missing []string
	for _, b := range bins {
		if _, err := exec.LookPath(b); err == nil {
			found = append(found, b)
		} else {
			missing = append(missing, b)
		}
	}
	rows = append(rows, []string{"CLI Tools (found)", "INFO", cmp.Or(strings.Join(found, ", "), "none")})
	if len(missing) > 0 {
		rows = append(rows, []string{"CLI Tools (missing)", "INFO", strings.Join(missing, ", ")})
	}

	a.ui.RenderTable([]string{"Check", "Status", "Detail"}, rows)
}

func (a *App) showRecon(arg string) {
	a.mu.Lock()
	rm := a.reconMap
	dir := a.sessionDir
	a.mu.Unlock()

	if arg == "" && rm != nil {
		a.ui.Info(fmt.Sprintf("Active recon map in session: %s", dir))
	}
	searchDir := cmp.Or(dir, a.runsDir)
	infos, err := recon.List(searchDir)
	if err != nil {
		a.ui.Err("Recon lookup failed: " + err.Error())
		return
	}
	if len(infos) == 0 {
		a.ui.Info("No recon maps recorded yet.")
		return
	}
	rows := make([][]string, 0, len(infos))
	for _, info := range infos {
		if arg != "" && !strings.Contains(strings.ToLower(info.Target), strings.ToLower(arg)) {
			continue
		}
		rows = append(rows, []string{
			info.Target,
			fmt.Sprintf("%d", info.Assets),
			fmt.Sprintf("%d", info.Steps),
			fmt.Sprintf("%d", info.Leads),
			info.Opened.Format("2006-01-02 15:04"),
		})
	}
	if len(rows) == 0 {
		a.ui.Info("No recon maps matching " + arg)
		return
	}
	a.ui.RenderTable([]string{"Target", "Assets", "Steps", "Leads", "Opened"}, rows)
}

func (a *App) showGraph() {
	a.mu.Lock()
	g := a.graph
	st := a.state
	a.mu.Unlock()

	if g == nil && st == nil {
		a.ui.Info("No active session attack graph.")
		return
	}
	if g != nil {
		snap := g.Snapshot()
		highlights := g.Highlights(10)
		rows := [][]string{
			{"Asset Nodes", fmt.Sprintf("%d", len(snap.Assets))},
			{"Asset Edges", fmt.Sprintf("%d", len(snap.AssetEdges))},
			{"Exploration Nodes", fmt.Sprintf("%d", len(snap.Exploration))},
			{"Exploration Edges", fmt.Sprintf("%d", len(snap.ExplorationEdges))},
		}
		a.ui.RenderTable([]string{"Attack Graph", "Count"}, rows)
		if len(highlights) > 0 {
			a.ui.PrintMarkdown("**Graph Highlights**\n- " + strings.Join(highlights, "\n- "))
		}
		return
	}
	gs := st.Graph()
	a.ui.Info(fmt.Sprintf("Saved graph: %d assets, %d edges, %d exploration nodes",
		len(gs.Assets), len(gs.AssetEdges), len(gs.Exploration)))
}

func (a *App) showTasks() {
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session.")
		return
	}
	tl := st.TaskList()
	if strings.TrimSpace(tl) == "" {
		a.ui.Info("No tasks recorded yet.")
		return
	}
	a.ui.PrintMarkdown("## Session Tasks\n\n" + tl)
}

func (a *App) handleGoal(arg string) {
	arg = strings.TrimSpace(arg)
	a.mu.Lock()
	defer a.mu.Unlock()

	switch {
	case arg == "" || arg == "status":
		if a.activeGoal == "" {
			a.ui.Info("No active goal set. Use `/goal <objective>` to set one.")
		} else {
			a.ui.Info("Active goal: " + a.activeGoal)
		}
	case arg == "clear":
		a.activeGoal = ""
		a.ui.Success("Cleared active goal.")
	default:
		a.activeGoal = arg
		if a.state != nil {
			a.state.AddTask("GOAL: " + arg)
			_ = a.state.Save()
		}
		a.ui.Success("Goal set: " + arg)
	}
}

func (a *App) generateWriteup(file string) {
	a.mu.Lock()
	st := a.state
	id := a.sessionID
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session for writeup.")
		return
	}
	fs := report.From(st)
	if len(fs) == 0 {
		a.ui.Warn("No verified findings in Blackboard yet. Evidence Gate must accept at least one finding before generating a writeup.")
		return
	}
	file = cmp.Or(strings.TrimSpace(file), "writeup-"+time.Now().Format("20060102-150405")+".md")
	snap := st.Snapshot()
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Security Investigation Writeup — %s\n\n", cmp.Or(id, "session")))
	b.WriteString(fmt.Sprintf("- **Scope:** `%s`\n", snap.Scope))
	b.WriteString(fmt.Sprintf("- **Status:** `%s`\n", snap.Status))
	b.WriteString(fmt.Sprintf("- **Steps Executed:** %d\n", snap.Steps))
	b.WriteString(fmt.Sprintf("- **Verified Findings:** %d\n\n", len(fs)))

	mdBytes, err := report.Write("writeup.md", fs, appVersion)
	if err != nil {
		a.ui.Err("Writeup generation failed: " + err.Error())
		return
	}
	b.Write(mdBytes)
	if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
		a.ui.Err("Failed to write writeup: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Saved security writeup (%d verified findings) to %s", len(fs), file))
}

func (a *App) handleThink(arg string) {
	arg = strings.TrimSpace(strings.ToLower(arg))
	efforts := []string{"off", "low", "medium", "high", "xhigh"}

	a.mu.Lock()
	cur := cmp.Or(a.effortOverride, a.cfg.Providers[a.cfg.ActiveProvider].Effort, "high")
	a.mu.Unlock()

	if arg == "" {
		idx := slices.Index(efforts, cur)
		next := efforts[(idx+1)%len(efforts)]
		a.mu.Lock()
		a.effortOverride = next
		a.mu.Unlock()
		a.ui.Success("Reasoning effort set to: " + next)
		return
	}
	if arg == "on" {
		arg = "high"
	}
	if norm, ok := model.NormalizeEffort(arg); ok {
		a.mu.Lock()
		a.effortOverride = norm
		a.mu.Unlock()
		a.ui.Success("Reasoning effort set to: " + norm)
		return
	}
	a.ui.Warn("Usage: /think [off|low|medium|high|xhigh]")
}

func (a *App) handleSteps(arg string) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		n := a.cfg.MaxSteps
		if n <= 0 {
			n = 40
		}
		a.ui.Info(fmt.Sprintf("Max steps per investigation: %d", n))
		return
	}
	n, err := strconv.Atoi(arg)
	if err != nil || n <= 0 {
		a.ui.Warn("Usage: /steps <positive integer>")
		return
	}
	a.cfg.MaxSteps = n
	if a.cfgPath != "" {
		_ = config.Save(a.cfgPath, a.cfg)
	}
	a.ui.Success(fmt.Sprintf("Max steps per investigation set to: %d", n))
}

func (a *App) showRules() {
	a.mu.Lock()
	pol := a.policy
	pending := a.pendingScope
	a.mu.Unlock()

	scopeStr := cmp.Or(pending, "(none — conversational mode)")
	if pol != nil {
		scopeStr = pol.Scope().String()
	}
	rows := [][]string{
		{"Active Scope", scopeStr},
		{"Approval Mode", cmp.Or(a.cfg.ApprovalMode, "auto_safe")},
		{"Destructive Gate", "Always requires explicit [y/N] confirmation (even in yolo)"},
		{"Evidence Gate", "Verified findings require valid ExecID proof from tool output"},
		{"Sandbox", fmt.Sprintf("Bubblewrap jail active: %v", tools.JailWorks())},
	}
	a.ui.RenderTable([]string{"Rule", "Policy"}, rows)
}

func (a *App) showHooks() {
	a.ui.Info("Hooks can be configured in ~/.osm/config.json to run before/after tool executions.")
}

func (a *App) showCaido() {
	var c *caido.Client
	if a.tools != nil && a.tools.Extra != nil {
		c = a.tools.Extra.Caido
	}
	if c == nil {
		a.ui.Info("Caido proxy is not attached to the active session. Configure Caido in your environment or start an investigation with Caido running.")
		return
	}
	a.ui.Success("Caido client is attached to the active session.")
}

func (a *App) showAccounts() {
	a.ui.Info("Test accounts can be provided in your investigation prompt or ~/.osm/accounts.json for authenticated testing.")
}

func (a *App) showMCP() {
	a.ui.Info("MCP servers can be configured in ~/.osm/config.json and are loaded into the agent toolset during investigations.")
}
