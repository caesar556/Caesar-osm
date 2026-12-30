package osexec

import (
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

var commonInterpreters = []struct {
	name string
	flag string
}{
	{"bash", "--version"},
	{"sh", "--version"},
	{"python3", "--version"},
	{"python", "--version"},
	{"perl", "-v"},
	{"ruby", "--version"},
	{"node", "--version"},
	{"go", "version"},
	{"php", "--version"},
}

// Discover inspects the Linux environment, available interpreters, executables on $PATH,
// and any caller-requested tools/dependencies without hardcoding a fixed tool allowlist.
func (e *Engine) Discover(ctx context.Context, req DiscoverRequest) EnvInfo {
	hostname, _ := os.Hostname()
	username := ""
	if u, err := user.Current(); err == nil {
		username = u.Username
	}
	kernel := ""
	if out, err := exec.CommandContext(ctx, "uname", "-sr").Output(); err == nil {
		kernel = strings.TrimSpace(string(out))
	}

	info := EnvInfo{
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		Kernel:         kernel,
		Hostname:       hostname,
		User:           username,
		WorkDir:        e.cfg.WorkDir,
		ScriptsDir:     e.cfg.ScriptsDir,
		ExtraDirs:      slices.Clone(e.cfg.ExtraDirs),
		Isolation:      e.isolationMode(),
		BwrapAvailable: e.bwrapOK,
		PrlimitAvail:   e.prlimitOK,
	}

	for _, it := range commonInterpreters {
		ti := probeTool(ctx, it.name, it.flag)
		if ti.Available {
			info.Interpreters = append(info.Interpreters, ti)
		}
	}

	info.AvailableTools = scanPathExecutables(250)

	for _, name := range req.Tools {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		ti := probeTool(ctx, name, "--version")
		info.CheckedTools = append(info.CheckedTools, ti)
		if !ti.Available {
			info.MissingTools = append(info.MissingTools, name)
		}
	}
	return info
}

func probeTool(ctx context.Context, name, versionFlag string) ToolInfo {
	p, err := exec.LookPath(name)
	if err != nil {
		return ToolInfo{Name: name, Available: false}
	}
	ti := ToolInfo{Name: name, Available: true, Path: p}
	if versionFlag != "" {
		tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(tctx, p, versionFlag).CombinedOutput()
		if err == nil || len(out) > 0 {
			line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
			if len(line) > 120 {
				line = line[:120]
			}
			ti.Version = line
		}
	}
	return ti
}

func scanPathExecutables(limit int) []string {
	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, dir := range filepath.SplitList(pathEnv) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			name := ent.Name()
			if seen[name] {
				continue
			}
			info, err := ent.Info()
			if err != nil {
				continue
			}
			if info.Mode()&0o111 != 0 {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
