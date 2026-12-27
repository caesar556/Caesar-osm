package osexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"caesar-osm/modules/scope"
)

type managedProc struct {
	id        string
	pid       int
	pgid      int
	command   string
	cwd       string
	stdoutLog string
	stderrLog string
	startedAt time.Time
	endedAt   time.Time
	exitCode  int
	killed    atomic.Bool
	timedOut  bool
	cancel    context.CancelFunc
	done      chan struct{}
}

func (p *managedProc) running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

func (p *managedProc) kill() {
	p.killed.Store(true)
	if p.pgid > 0 {
		_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
	} else if p.pid > 0 {
		_ = syscall.Kill(-p.pid, syscall.SIGKILL)
	}
	if p.cancel != nil {
		p.cancel()
	}
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
	}
}

func (p *managedProc) info() ProcInfo {
	status := "running"
	dur := time.Since(p.startedAt)
	endedAt := ""
	if !p.running() {
		dur = p.endedAt.Sub(p.startedAt)
		endedAt = p.endedAt.Format(time.RFC3339)
		switch {
		case p.killed.Load():
			status = "killed"
		case p.timedOut:
			status = "timed_out"
		default:
			status = "exited"
		}
	}
	return ProcInfo{
		ProcID:     p.id,
		PID:        p.pid,
		PGID:       p.pgid,
		Command:    p.command,
		Cwd:        p.cwd,
		Status:     status,
		ExitCode:   p.exitCode,
		StartedAt:  p.startedAt.Format(time.RFC3339),
		EndedAt:    endedAt,
		DurationMS: dur.Milliseconds(),
		StdoutLog:  p.stdoutLog,
		StderrLog:  p.stderrLog,
	}
}

func (e *Engine) startBackground(
	execID, fullCmd, cwd string,
	env, argv []string,
	timeoutSec int,
	scopeCheck func(scope.Scope) error,
) ExecResult {
	res := ExecResult{
		ExecID:     execID,
		Command:    fullCmd,
		Cwd:        cwd,
		Isolation:  e.isolationMode(),
		ExitCode:   0,
		Background: true,
	}

	e.mu.Lock()
	running := 0
	for _, p := range e.procs {
		if p.running() {
			running++
		}
	}
	if running >= e.cfg.MaxProcs {
		e.mu.Unlock()
		res.ExitCode = -1
		res.Error = fmt.Sprintf("max background processes (%d) reached", e.cfg.MaxProcs)
		return res
	}
	e.mu.Unlock()

	if err := os.MkdirAll(e.cfg.SpillDir, 0o755); err != nil {
		res.ExitCode = -1
		res.Error = fmt.Sprintf("create log dir: %v", err)
		return res
	}

	procID := e.nextID("proc")
	stdoutPath := filepath.Join(e.cfg.SpillDir, procID+"-stdout.log")
	stderrPath := filepath.Join(e.cfg.SpillDir, procID+"-stderr.log")
	outF, err := os.OpenFile(stdoutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		res.ExitCode = -1
		res.Error = fmt.Sprintf("open stdout log: %v", err)
		return res
	}
	errF, err := os.OpenFile(stderrPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		outF.Close()
		res.ExitCode = -1
		res.Error = fmt.Sprintf("open stderr log: %v", err)
		return res
	}

	timeout := e.resolveTimeout(timeoutSec, true)
	pctx, cancel := context.WithTimeout(context.Background(), timeout)

	var cmd *exec.Cmd
	startCmd := func(opCtx context.Context) error {
		var err error
		cmd, err = e.buildCmd(opCtx, cwd, env, argv)
		if err != nil {
			return err
		}
		cmd.Stdout = outF
		cmd.Stderr = errF
		return cmd.Start()
	}

	var gateDone func()
	if e.cfg.Policy != nil {
		var err error
		gateDone, err = e.cfg.Policy.Start(pctx, scopeCheck, startCmd)
		if err != nil {
			cancel()
			outF.Close()
			errF.Close()
			res.ExitCode = -1
			res.Blocked = err.Error()
			res.Error = err.Error()
			return res
		}
	} else {
		if err := startCmd(pctx); err != nil {
			cancel()
			outF.Close()
			errF.Close()
			res.ExitCode = -1
			res.Error = err.Error()
			return res
		}
	}

	pid := 0
	pgid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
		if g, err := syscall.Getpgid(pid); err == nil {
			pgid = g
		}
	}

	mp := &managedProc{
		id:        procID,
		pid:       pid,
		pgid:      pgid,
		command:   fullCmd,
		cwd:       cwd,
		stdoutLog: stdoutPath,
		stderrLog: stderrPath,
		startedAt: time.Now(),
		cancel:    cancel,
		done:      make(chan struct{}),
	}

	e.mu.Lock()
	e.procs[procID] = mp
	e.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		mp.endedAt = time.Now()
		if cmd.ProcessState != nil {
			mp.exitCode = cmd.ProcessState.ExitCode()
		} else {
			mp.exitCode = -1
		}
		mp.timedOut = errors.Is(pctx.Err(), context.DeadlineExceeded)
		outF.Close()
		errF.Close()
		close(mp.done)
		cancel()
		if gateDone != nil {
			gateDone()
		}
	}()

	res.ProcID = procID
	res.PID = pid
	res.StdoutSpill = stdoutPath
	res.StderrSpill = stderrPath
	return res
}

// ManageProc inspects, waits on, reads output from, or terminates managed processes.
func (e *Engine) ManageProc(ctx context.Context, req ProcRequest) ProcResult {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "list"
	}
	res := ProcResult{Action: action, ProcID: req.ProcID}

	if action == "list" {
		e.mu.Lock()
		list := make([]ProcInfo, 0, len(e.procs))
		for _, p := range e.procs {
			list = append(list, p.info())
		}
		e.mu.Unlock()
		slices.SortFunc(list, func(a, b ProcInfo) int {
			return strings.Compare(a.ProcID, b.ProcID)
		})
		res.Processes = list
		return res
	}

	e.mu.Lock()
	mp := e.procs[req.ProcID]
	e.mu.Unlock()
	if mp == nil {
		res.Error = fmt.Sprintf("unknown process %q", req.ProcID)
		return res
	}

	tailN := req.TailLines
	if tailN <= 0 {
		tailN = 50
	}

	switch action {
	case "status":
		info := mp.info()
		res.Process = &info
		return res
	case "output":
		info := mp.info()
		res.Process = &info
		res.Stdout = tailFile(mp.stdoutLog, tailN)
		res.Stderr = tailFile(mp.stderrLog, tailN)
		return res
	case "wait":
		wait := time.Duration(min(max(req.WaitSeconds, 1), 120)) * time.Second
		select {
		case <-mp.done:
		case <-ctx.Done():
		case <-time.After(wait):
		}
		info := mp.info()
		res.Process = &info
		res.Stdout = tailFile(mp.stdoutLog, tailN)
		res.Stderr = tailFile(mp.stderrLog, tailN)
		return res
	case "kill":
		if !mp.running() {
			info := mp.info()
			res.Process = &info
			res.Message = fmt.Sprintf("process %s already ended (%s)", mp.id, info.Status)
			return res
		}
		mp.kill()
		info := mp.info()
		res.Process = &info
		res.Message = fmt.Sprintf("process %s (pid %d) terminated", mp.id, mp.pid)
		return res
	default:
		res.Error = fmt.Sprintf("unknown action %q (use list, status, output, wait, kill)", req.Action)
		return res
	}
}

func tailFile(path string, n int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 64<<10 {
		_, _ = f.Seek(-64<<10, io.SeekEnd)
	}
	b, _ := io.ReadAll(f)
	s := strings.TrimRight(strings.ToValidUTF8(string(b), "\uFFFD"), "\n")
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
