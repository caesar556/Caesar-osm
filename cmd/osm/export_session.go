package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/term"
)

var outputParentRE = regexp.MustCompile(`(?i)\b(?:save|export)\s+(?:all\s+)?(?:results?|data|output|session|investigation)\s+(?:to|under|in)\s+("[^"]+"|'[^']+'|[^\s]+)`)
var safeFolderCharRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func outputParentFromPrompt(prompt string) string {
	m := outputParentRE.FindStringSubmatch(prompt)
	if len(m) != 2 {
		return ""
	}
	return strings.Trim(strings.TrimSpace(m[1]), `"'`)
}

// finishRunExport exports automatically when the user supplied a parent path or
// this is a non-interactive one-shot. Interactive runs defer the path question
// until RunInteractive has regained exclusive ownership of stdin.
// It also auto-generates a markdown vulnerability report into the session
// directory whenever the investigation ends with verified findings.
func (a *App) finishRunExport() {
	// Always try to auto-generate a report into the session directory first.
	// This runs regardless of whether a full session export follows.
	a.mu.Lock()
	sessionDir := a.sessionDir
	st := a.state
	a.mu.Unlock()
	if st != nil && sessionDir != "" {
		a.generateReport(sessionDir + "/report.md")
	}

	a.mu.Lock()
	parent := a.exportParent
	a.exportParent = ""
	if parent == "" && a.interactive.Load() && termIsTerminal() {
		a.exportPending = true
		a.mu.Unlock()
		return
	}
	a.mu.Unlock()
	if parent == "" {
		parent = filepath.Join(a.runsDir, "exports")
	}
	if path, err := a.exportSessionTo(parent); err != nil {
		a.ui.Warn("Session remains in its normal run folder; export failed: " + err.Error())
	} else {
		a.ui.Success("Saved complete investigation data to " + path)
	}
}

func termIsTerminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

func (a *App) promptPendingExport(ctx context.Context) {
	a.mu.Lock()
	pending := a.exportPending
	a.exportPending = false
	a.mu.Unlock()
	if !pending {
		return
	}
	if ctx.Err() != nil {
		return
	}
	value, ok := readPromptValue(os.Stdin,
		"Save complete recon and session data under [.] (path, Enter for current folder, or skip): ", "", false)
	if !ok {
		a.ui.Info("Investigation data remains in the normal run folder.")
		return
	}
	value = strings.TrimSpace(value)
	if strings.EqualFold(value, "skip") {
		a.ui.Info("Keeping investigation data in the normal run folder.")
		return
	}
	if value == "" {
		value = "."
	}
	if path, err := a.exportSessionTo(value); err != nil {
		a.ui.Warn("Session remains in its normal run folder; export failed: " + err.Error())
	} else {
		a.ui.Success("Saved complete investigation data to " + path)
	}
}

// exportSessionTo copies a complete run under parent/<target>/<session-id>.
func (a *App) exportSessionTo(parent string) (string, error) {
	a.mu.Lock()
	source, id, st := a.sessionDir, a.sessionID, a.state
	a.mu.Unlock()
	if source == "" || id == "" || st == nil {
		return "", fmt.Errorf("there is no investigation session to export")
	}
	assets := st.Assets()
	name := id
	if len(assets) > 0 && strings.TrimSpace(assets[0]) != "" {
		name = assets[0]
	}
	name = safeFolderCharRE.ReplaceAllString(strings.TrimSpace(name), "-")
	name = strings.Trim(name, ".-")
	if name == "" || name == "." || name == ".." {
		name = id
	}

	parent = strings.TrimSpace(os.ExpandEnv(parent))
	if parent == "~" || strings.HasPrefix(parent, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		parent = filepath.Join(home, strings.TrimPrefix(parent, "~/"))
	}
	if parent == "" {
		parent = "."
	}
	parent, err := filepath.Abs(parent)
	if err != nil {
		return "", err
	}
	destination := filepath.Join(parent, name, id)
	source, err = filepath.Abs(source)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(source, destination)
	if err != nil {
		return "", err
	}
	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return "", fmt.Errorf("export destination cannot be inside the source session folder")
	}
	if _, err := os.Lstat(destination); err == nil {
		return "", fmt.Errorf("export destination already exists: %s", destination)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := copySessionTree(source, destination); err != nil {
		_ = os.RemoveAll(destination)
		return "", err
	}
	return destination, nil
}

func copySessionTree(source, destination string) error {
	return filepath.WalkDir(source, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(destination, 0o700)
		}
		out := filepath.Join(destination, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil // never follow a link out of the session tree
		}
		if info.IsDir() {
			return os.MkdirAll(out, info.Mode().Perm()&0o700)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		dst, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm()&0o700)
		if err != nil {
			_ = in.Close()
			return err
		}
		_, copyErr := io.Copy(dst, in)
		inCloseErr := in.Close()
		closeErr := dst.Close()
		if copyErr != nil {
			return copyErr
		}
		if inCloseErr != nil {
			return inCloseErr
		}
		if closeErr != nil {
			return closeErr
		}
		return os.Chtimes(out, info.ModTime(), info.ModTime())
	})
}

func (a *App) saveSessionCommand(parent string) {
	if strings.TrimSpace(parent) == "" {
		parent = filepath.Join(a.runsDir, "exports")
	}
	if a.running.Load() {
		a.ui.Warn("Wait for the investigation to finish before exporting its complete session data.")
		return
	}
	if path, err := a.exportSessionTo(parent); err != nil {
		a.ui.Err("Session export failed: " + err.Error())
	} else {
		a.ui.Success("Saved complete investigation data to " + path)
	}
}
