package main

import (
	"caesar-osm/modules/tools"
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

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
