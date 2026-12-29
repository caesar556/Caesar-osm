package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"caesar-osm/modules/tools"
)

type extToolSpec struct {
	Name    string
	GoPkg   string // e.g. github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
	PipPkg  string // e.g. bbot (via uv tool install)
	SysPkg  string // e.g. nmap
	Recon   bool   // needed by recon_lookup / recon_ports
	UsedBy  string
	VerFlag string
}

var extTools = []extToolSpec{
	{
		Name:    "subfinder",
		GoPkg:   "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
		Recon:   true,
		UsedBy:  "recon_lookup (subdomains)",
		VerFlag: "-version",
	},
	{
		Name:    "naabu",
		GoPkg:   "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
		Recon:   true,
		UsedBy:  "recon_ports (fast port discovery)",
		VerFlag: "-version",
	},
	{Name: "nmap", SysPkg: "nmap", Recon: true, UsedBy: "recon_ports (service/version) & run_shell", VerFlag: "--version"},
	{Name: "bbot", PipPkg: "bbot", Recon: true, UsedBy: "recon_lookup (subdomains)", VerFlag: "--version"},
	{
		Name:    "amass",
		GoPkg:   "github.com/owasp-amass/amass/v4/cmd/amass@latest",
		Recon:   true,
		UsedBy:  "recon_lookup (subdomains)",
		VerFlag: "-version",
	},
	{
		Name:    "katana",
		GoPkg:   "github.com/projectdiscovery/katana/cmd/katana@latest",
		UsedBy:  "crawl (bulk endpoint discovery over many in-scope hosts)",
		VerFlag: "-version",
	},
	{
		Name:    "nuclei",
		GoPkg:   "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
		UsedBy:  "nuclei tool (CVE/template scan)",
		VerFlag: "-version",
	},
	{
		Name:    "httpx",
		GoPkg:   "github.com/projectdiscovery/httpx/cmd/httpx@latest",
		UsedBy:  "run_shell / HTTP probing",
		VerFlag: "-version",
	},
	{Name: "msfconsole", SysPkg: "metasploit-framework", UsedBy: "msf_search, msf_info, msf_exec", VerFlag: "--version"},
	{Name: "chromium", SysPkg: "chromium", UsedBy: "crawl, prove_xss", VerFlag: "--version"},
}

var versionNumRE = regexp.MustCompile(`v?\d+\.\d+(?:\.\d+)?`)

func binaryVersion(name, flag string) (string, bool) {
	path, err := exec.LookPath(name)
	if err != nil {
		if name == "chromium" {
			for _, alt := range []string{"google-chrome", "chromium-browser"} {
				if p, e := exec.LookPath(alt); e == nil {
					path = p
					name = alt
					break
				}
			}
		}
		if path == "" {
			return "", false
		}
	}
	if flag == "" {
		return "installed (" + path + ")", true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, name, flag).CombinedOutput()
	if m := versionNumRE.FindString(string(out)); m != "" {
		return m, true
	}
	return "installed", true
}

func (a *App) showAllTools() {
	a.mu.Lock()
	t := a.tools
	a.mu.Unlock()

	osEngineErr := ""
	if t == nil {
		cwd, _ := os.Getwd()
		t = &tools.Tools{
			Box:   tools.Box{Dir: cwd, Net: true},
			Extra: &tools.Extra{Look: true, MCP: a.cfg.MCP},
		}
		if _, err := t.EnableOSEngine(); err != nil {
			osEngineErr = err.Error()
		}
		t.RegisterExploitation(tools.ExploitationToolConfig{})
	}

	// 1. Active tool schemas
	raw := t.Schema()
	var defs []struct {
		Function struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &defs); err != nil {
		a.ui.Err("Failed to inspect tool schema: " + err.Error())
		return
	}

	// Keep unavailable OS tools visible so /tools distinguishes a broken local
	// sandbox from a tool that does not exist in this build.
	registered := make(map[string]bool, len(defs))
	for _, d := range defs {
		registered[d.Function.Name] = true
	}
	var unavailableRows [][]string
	for _, name := range []string{"os_exec", "os_script", "os_proc", "os_env"} {
		if !registered[name] {
			detail := osEngineErr
			if detail == "" {
				detail = "engine unavailable; run /doctor for the sandbox failure"
			}
			unavailableRows = append(unavailableRows, []string{name, "unavailable", truncateRunes(detail, 68)})
		}
	}
	rows := make([][]string, 0, len(defs)+len(unavailableRows)+len(tools.Groups()))
	for _, d := range defs {
		rows = append(rows, []string{
			d.Function.Name, "active",
			truncateRunes(strings.ReplaceAll(d.Function.Description, "\n", " "), 68),
		})
	}
	rows = append(rows, unavailableRows...)
	for _, g := range tools.Groups() {
		rows = append(rows, []string{"load:" + g[0], "loadable", truncateRunes(g[1], 68)})
	}
	a.ui.RenderTable([]string{"Agent Tool / Group", "Status", "Capabilities"}, rows)

	// 2. External pentest binaries
	binRows := make([][]string, 0, len(extTools))
	var missingRecon []string
	for _, spec := range extTools {
		ver, ok := binaryVersion(spec.Name, spec.VerFlag)
		status := "✓ " + ver
		if !ok {
			status = "✗ missing"
			if spec.Recon {
				missingRecon = append(missingRecon, spec.Name)
			}
		}
		binRows = append(binRows, []string{spec.Name, status, spec.UsedBy})
	}
	a.ui.RenderTable([]string{"External Binary", "Status", "Used By"}, binRows)
	a.ui.Info("The agent loads groups on demand via `load` (e.g. `load recon` enables recon_lookup/subfinder and recon_ports/nmap).")
	if len(missingRecon) > 0 {
		a.ui.Warn("Missing recon binaries: " + strings.Join(missingRecon, ", ") + ". Run `/install-tools` to install them or `/install-tools all` for everything.")
	}
}

func (a *App) installToolsCmd(ctx context.Context, arg string, update bool) {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(arg)))
	all := len(fields) == 1 && fields[0] == "all"

	var targets []extToolSpec
	if len(fields) == 0 || all {
		for _, spec := range extTools {
			if all || spec.Recon {
				targets = append(targets, spec)
			}
		}
	} else {
		for _, name := range fields {
			found := false
			for _, spec := range extTools {
				if spec.Name == name {
					targets = append(targets, spec)
					found = true
					break
				}
			}
			if !found {
				a.ui.Warn(fmt.Sprintf("Unknown tool %q. Available: subfinder, naabu, nmap, bbot, amass, nuclei, katana, httpx, msfconsole, chromium", name))
			}
		}
	}
	if len(targets) == 0 {
		return
	}

	goPath, goErr := exec.LookPath("go")
	hasGo := goErr == nil
	uvPath, uvErr := exec.LookPath("uv")
	hasUV := uvErr == nil
	home, _ := os.UserHomeDir()
	goBin := filepath.Join(home, "go", "bin")
	if gobin := os.Getenv("GOBIN"); gobin != "" {
		goBin = gobin
	}

	for _, spec := range targets {
		_, installed := binaryVersion(spec.Name, spec.VerFlag)
		if installed && !update {
			a.ui.Info(fmt.Sprintf("✓ %s already installed", spec.Name))
			continue
		}
		if !installed && update {
			continue
		}

		switch {
		case spec.GoPkg != "":
			if !hasGo {
				a.ui.Err(fmt.Sprintf("Cannot install %s: `go` not found in PATH.", spec.Name))
				continue
			}
			a.ui.Info(fmt.Sprintf("Installing %s via `go install %s`...", spec.Name, spec.GoPkg))
			cmd := exec.CommandContext(ctx, goPath, "install", spec.GoPkg)
			out, err := cmd.CombinedOutput()
			if err != nil {
				a.ui.Err(fmt.Sprintf("Failed to install %s: %v\n%s", spec.Name, err, strings.TrimSpace(string(out))))
				continue
			}
			a.ui.Success(fmt.Sprintf("Installed %s (ensure %s is in PATH)", spec.Name, goBin))

		case spec.PipPkg != "":
			if !hasUV {
				a.ui.Warn(fmt.Sprintf("To install %s, run: `pipx install %s` or install `uv` first.", spec.Name, spec.PipPkg))
				continue
			}
			action := "install"
			if update {
				action = "upgrade"
			}
			a.ui.Info(fmt.Sprintf("Running `uv tool %s %s`...", action, spec.PipPkg))
			cmd := exec.CommandContext(ctx, uvPath, "tool", action, spec.PipPkg)
			out, err := cmd.CombinedOutput()
			if err != nil {
				a.ui.Err(fmt.Sprintf("Failed to %s %s: %v\n%s", action, spec.Name, err, strings.TrimSpace(string(out))))
				continue
			}
			a.ui.Success(fmt.Sprintf("%sd %s", strings.ToUpper(action[:1])+action[1:], spec.Name))

		case spec.SysPkg != "":
			a.ui.Warn(fmt.Sprintf("%s is a system package. Install it in your terminal with: `sudo apt-get install -y %s` (or your distro's package manager)", spec.Name, spec.SysPkg))
		}
	}
}
