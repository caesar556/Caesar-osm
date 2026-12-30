package osexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"caesar-osm/modules/scope"
)

// Engine executes OS commands and scripts with isolation, resource limits,
// separate stdout/stderr capture, and tracked process lifecycles.
type Engine struct {
	cfg       Config
	bwrapOK   bool
	prlimitOK bool

	seq   atomic.Uint64
	mu    sync.Mutex
	procs map[string]*managedProc
}

// New creates and initializes an OS Execution Engine.
func New(cfg Config) (*Engine, error) {
	if strings.TrimSpace(cfg.WorkDir) == "" {
		return nil, errors.New("osexec: WorkDir is required")
	}
	absWork, err := filepath.Abs(cfg.WorkDir)
	if err != nil {
		return nil, fmt.Errorf("osexec: resolve WorkDir: %w", err)
	}
	cfg.WorkDir = absWork
	if cfg.HomeDir == "" {
		cfg.HomeDir = cfg.WorkDir
	} else if absHome, err := filepath.Abs(cfg.HomeDir); err == nil {
		cfg.HomeDir = absHome
	}
	if cfg.ScriptsDir == "" {
		cfg.ScriptsDir = filepath.Join(cfg.HomeDir, ".caesar-scripts")
	}
	extra := cfg.ExtraDirs[:0]
	for _, d := range cfg.ExtraDirs {
		if abs, err := filepath.Abs(d); err == nil && abs != "" {
			extra = append(extra, abs)
		}
	}
	cfg.ExtraDirs = extra
	if cfg.SpillDir == "" {
		cfg.SpillDir = filepath.Join(cfg.HomeDir, ".caesar-spill")
	}
	if cfg.DefaultTimeout <= 0 {
		cfg.DefaultTimeout = DefaultTimeout
	}
	if cfg.MaxTimeout <= 0 {
		cfg.MaxTimeout = DefaultMaxTimeout
	}
	if cfg.BackgroundCap <= 0 {
		cfg.BackgroundCap = DefaultBackgroundCap
	}
	if cfg.MaxStreamBytes <= 0 {
		cfg.MaxStreamBytes = DefaultMaxStreamBytes
	}
	if cfg.MaxProcs <= 0 {
		cfg.MaxProcs = DefaultMaxProcs
	}
	if !cfg.AllowDirectFallback && cfg.DisableBwrap {
		return nil, errors.New("osexec: cannot disable both bwrap and direct fallback")
	}
	if cfg.Net && cfg.NetworkWrap == nil {
		return nil, errors.New("osexec: network execution requires the scoped network jail")
	}

	bwrapOK := false
	if !cfg.DisableBwrap {
		if cfg.BwrapPath == "" {
			cfg.BwrapPath = findBwrap()
		}
		bwrapOK = bwrapWorks(cfg.BwrapPath)
	}
	if cfg.Net && !bwrapOK {
		return nil, errors.New("osexec: network execution requires Bubblewrap isolation")
	}
	if !bwrapOK && !cfg.AllowDirectFallback {
		return nil, errors.New("osexec: bubblewrap isolation unavailable and direct fallback disabled")
	}

	prlimitOK := false
	if !cfg.DisableRLimits {
		_, err := exec.LookPath("prlimit")
		prlimitOK = err == nil
	}

	_ = os.MkdirAll(cfg.WorkDir, 0o755)
	_ = os.MkdirAll(cfg.ScriptsDir, 0o755)
	_ = os.MkdirAll(cfg.SpillDir, 0o755)

	return &Engine{
		cfg:       cfg,
		bwrapOK:   bwrapOK,
		prlimitOK: prlimitOK,
		procs:     make(map[string]*managedProc),
	}, nil
}

func findBwrap() string {
	if path := strings.TrimSpace(os.Getenv("OSM_BWRAP")); path != "" {
		return path
	}
	const osmPath = "/usr/local/libexec/osm-bwrap/bwrap"
	if info, err := os.Stat(osmPath); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
		return osmPath
	}
	path, _ := exec.LookPath("bwrap")
	return path
}

func bwrapWorks(path string) bool {
	return path != "" && exec.Command(path, "--ro-bind", "/", "/", "--unshare-net", "true").Run() == nil
}

func (e *Engine) isolationMode() string {
	if e.bwrapOK {
		if e.cfg.Net {
			return "bwrap+slirp4netns+nftables"
		}
		return "bwrap"
	}
	return "direct-pgid"
}

func (e *Engine) nextID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, e.seq.Add(1))
}

func (e *Engine) allowedRoots() []string {
	return append([]string{e.cfg.WorkDir, e.cfg.HomeDir, e.cfg.ScriptsDir}, e.cfg.ExtraDirs...)
}

func (e *Engine) resolveTimeout(reqSec int, background bool) time.Duration {
	if background {
		if reqSec > 0 {
			d := time.Duration(reqSec) * time.Second
			if d > e.cfg.BackgroundCap {
				return e.cfg.BackgroundCap
			}
			return d
		}
		return e.cfg.BackgroundCap
	}
	if reqSec <= 0 {
		return e.cfg.DefaultTimeout
	}
	d := time.Duration(reqSec) * time.Second
	if d > e.cfg.MaxTimeout {
		return e.cfg.MaxTimeout
	}
	return d
}

// Exec executes a Linux command or shell pipeline.
func (e *Engine) Exec(ctx context.Context, req ExecRequest) ExecResult {
	execID := e.nextID("os")
	res := ExecResult{
		ExecID:    execID,
		Command:   req.Command,
		Isolation: e.isolationMode(),
		ExitCode:  -1,
	}
	if strings.TrimSpace(req.Command) == "" {
		res.Error = "command is required"
		return res
	}
	if err := checkDangerousCommand(req.Command); err != nil {
		res.Blocked = err.Error()
		res.Error = err.Error()
		return res
	}

	cwd := e.cfg.WorkDir
	if strings.TrimSpace(req.Cwd) != "" {
		resolved, err := resolveAllowedPath(req.Cwd, e.allowedRoots()...)
		if err != nil {
			res.Blocked = err.Error()
			res.Error = err.Error()
			return res
		}
		cwd = resolved
	}
	res.Cwd = cwd

	env, err := sanitizeEnv(e.cfg.Env, req.Env, e.cfg.HomeDir)
	if err != nil {
		res.Blocked = err.Error()
		res.Error = err.Error()
		return res
	}

	var argv []string
	fullCmd := req.Command
	if len(req.Args) > 0 {
		argv = append([]string{req.Command}, req.Args...)
		fullCmd = req.Command + " " + strings.Join(req.Args, " ")
	} else {
		argv = []string{"bash", "-c", req.Command}
	}
	res.Command = fullCmd

	scopeCheck := func(sc scope.Scope) error {
		return sc.CheckCommand(fullCmd)
	}
	return e.run(ctx, execID, "", fullCmd, cwd, env, argv, req.TimeoutSeconds, req.Background, scopeCheck)
}

var scriptNameCleanRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// RunScript creates and executes a Bash or Python script in the organized scripts workspace.
func (e *Engine) RunScript(ctx context.Context, req ScriptRequest) ExecResult {
	execID := e.nextID("script")
	lang := strings.ToLower(strings.TrimSpace(req.Language))
	res := ExecResult{
		ExecID:    execID,
		Isolation: e.isolationMode(),
		ExitCode:  -1,
	}
	if strings.TrimSpace(req.Content) == "" {
		res.Error = "script content is required"
		return res
	}
	var interp, ext string
	switch lang {
	case "bash", "sh":
		interp, ext = "bash", ".sh"
	case "python", "python3", "py":
		if _, err := exec.LookPath("python3"); err == nil {
			interp = "python3"
		} else {
			interp = "python"
		}
		ext = ".py"
		lang = "python"
	default:
		res.Error = fmt.Sprintf("unsupported script language %q (use bash or python)", req.Language)
		return res
	}

	if !req.Force && isTrivialScript(req.Content) {
		res.Blocked = "trivial single-line command: use os_exec directly instead of creating a script file (or set force=true)"
		res.Error = res.Blocked
		return res
	}
	if err := checkDangerousCommand(req.Content); err != nil {
		res.Blocked = err.Error()
		res.Error = err.Error()
		return res
	}

	cwd := e.cfg.WorkDir
	if strings.TrimSpace(req.Cwd) != "" {
		resolved, err := resolveAllowedPath(req.Cwd, e.allowedRoots()...)
		if err != nil {
			res.Blocked = err.Error()
			res.Error = err.Error()
			return res
		}
		cwd = resolved
	}
	res.Cwd = cwd

	env, err := sanitizeEnv(e.cfg.Env, req.Env, e.cfg.HomeDir)
	if err != nil {
		res.Blocked = err.Error()
		res.Error = err.Error()
		return res
	}

	if err := os.MkdirAll(e.cfg.ScriptsDir, 0o755); err != nil {
		res.Error = fmt.Sprintf("create scripts dir: %v", err)
		return res
	}

	base := scriptNameCleanRE.ReplaceAllString(strings.TrimSpace(req.Name), "_")
	base = strings.Trim(base, "._-")
	if base == "" {
		base = execID
	}
	if !strings.HasSuffix(base, ext) {
		base += ext
	}
	scriptPath := filepath.Join(e.cfg.ScriptsDir, execID+"_"+base)
	if err := os.WriteFile(scriptPath, []byte(req.Content), 0o700); err != nil {
		res.Error = fmt.Sprintf("write script: %v", err)
		return res
	}
	res.ScriptPath = scriptPath

	argv := append([]string{interp, scriptPath}, req.Args...)
	fullCmd := strings.Join(argv, " ")
	res.Command = fullCmd

	scopeCheck := func(sc scope.Scope) error {
		return checkScriptScope(sc, lang, req.Content)
	}
	return e.run(ctx, execID, scriptPath, fullCmd, cwd, env, argv, req.TimeoutSeconds, req.Background, scopeCheck)
}

func (e *Engine) run(
	ctx context.Context,
	execID, scriptPath, fullCmd, cwd string,
	env, argv []string,
	timeoutSec int,
	background bool,
	scopeCheck func(scope.Scope) error,
) ExecResult {
	res := ExecResult{
		ExecID:     execID,
		Command:    fullCmd,
		ScriptPath: scriptPath,
		Cwd:        cwd,
		Isolation:  e.isolationMode(),
		ExitCode:   -1,
		Background: background,
	}

	if background {
		return e.startBackground(execID, fullCmd, cwd, env, argv, timeoutSec, scopeCheck)
	}

	timeout := e.resolveTimeout(timeoutSec, false)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	var stdoutBuf, stderrBuf cappedStream
	var cmd *exec.Cmd
	var pid int

	startCmd := func(opCtx context.Context) error {
		var err error
		cmd, err = e.buildCmd(opCtx, cwd, env, argv)
		if err != nil {
			return err
		}
		cmd.Stdout = &stdoutBuf
		cmd.Stderr = &stderrBuf
		if err := cmd.Start(); err != nil {
			return err
		}
		if cmd.Process != nil {
			pid = cmd.Process.Pid
		}
		return nil
	}

	var gateDone func()
	if e.cfg.Policy != nil {
		var err error
		gateDone, err = e.cfg.Policy.Start(runCtx, scopeCheck, startCmd)
		if err != nil {
			res.Blocked = err.Error()
			res.Error = err.Error()
			res.DurationMS = time.Since(start).Milliseconds()
			return res
		}
	} else {
		if err := startCmd(runCtx); err != nil {
			res.Error = err.Error()
			res.DurationMS = time.Since(start).Milliseconds()
			return res
		}
	}

	waitErr := cmd.Wait()
	if gateDone != nil {
		gateDone()
	}

	res.PID = pid
	res.DurationMS = time.Since(start).Milliseconds()
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	res.TimedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
	if waitErr != nil && !res.TimedOut {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			res.Error = waitErr.Error()
		}
	}
	if res.TimedOut {
		res.Error = fmt.Sprintf("command timed out after %s and process group was killed", timeout)
	}

	res.Stdout, res.StdoutTruncated, res.StdoutSpill = e.finalizeStream(stdoutBuf.String(), stdoutBuf.lost, execID+"-stdout")
	res.Stderr, res.StderrTruncated, res.StderrSpill = e.finalizeStream(stderrBuf.String(), stderrBuf.lost, execID+"-stderr")
	return res
}

func (e *Engine) buildCmd(ctx context.Context, cwd string, env, argv []string) (*exec.Cmd, error) {
	var prog string
	var args []string

	if e.bwrapOK {
		jail := []string{}
		if e.cfg.Net {
			jail = append(jail, "--unshare-user", "--uid", fmt.Sprint(os.Getuid()), "--gid", fmt.Sprint(os.Getgid()))
		}
		// Runtime sockets (Docker, user bus, desktop services) are not part of
		// the command sandbox and may not exist on every host.
		jail = append(jail, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run")
		for _, p := range e.cfg.Hide {
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				jail = append(jail, "--tmpfs", p)
			} else if err == nil {
				jail = append(jail, "--ro-bind", "/dev/null", p)
			}
		}
		for _, p := range e.cfg.Show {
			jail = append(jail, "--ro-bind-try", p, p)
		}
		jail = append(jail, "--bind", e.cfg.WorkDir, e.cfg.WorkDir)
		if e.cfg.HomeDir != "" && e.cfg.HomeDir != e.cfg.WorkDir {
			jail = append(jail, "--bind", e.cfg.HomeDir, e.cfg.HomeDir)
		}
		if e.cfg.ScriptsDir != "" {
			jail = append(jail, "--bind", e.cfg.ScriptsDir, e.cfg.ScriptsDir)
		}
		for _, extra := range e.cfg.ExtraDirs {
			if extra != "" {
				jail = append(jail, "--bind", extra, extra)
			}
		}
		jail = append(jail, "--clearenv")
		for _, kv := range env {
			k, v, ok := strings.Cut(kv, "=")
			if ok {
				jail = append(jail, "--setenv", k, v)
			}
		}
		jail = append(jail, "--chdir", cwd, "--unshare-pid", "--die-with-parent", "--new-session")
		if !e.cfg.Net {
			jail = append(jail, "--unshare-net")
		}
		if e.prlimitOK {
			jail = append(jail, "prlimit", "--data=4294967296", "--fsize=2147483648", "--")
		}
		prog = e.cfg.BwrapPath
		if e.cfg.Net {
			// Keep the OSM-specific AppArmor profile for the nested process jail.
			// The host root is mounted into the scoped jail, so this path remains visible.
		}
		args = append(jail, argv...)
	} else {
		if e.prlimitOK {
			prog = "prlimit"
			args = append([]string{"--data=4294967296", "--fsize=2147483648", "--"}, argv...)
		} else {
			prog = argv[0]
			args = argv[1:]
		}
	}

	if e.cfg.Net {
		wrappedProg, wrappedArgs, err := e.cfg.NetworkWrap(ctx, append([]string{prog}, args...))
		if err != nil {
			return nil, fmt.Errorf("network sandbox: %w", err)
		}
		prog, args = wrappedProg, wrappedArgs
	}
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Dir = cwd
	if !e.bwrapOK {
		cmd.Env = env
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

type cappedStream struct {
	b    []byte
	lost int
}

func (c *cappedStream) Write(p []byte) (int, error) {
	room := DefaultHardCapBytes - len(c.b)
	if room >= len(p) {
		c.b = append(c.b, p...)
	} else {
		if room > 0 {
			c.b = append(c.b, p[:room]...)
		}
		c.lost += len(p) - max(room, 0)
	}
	return len(p), nil
}

func (c *cappedStream) String() string {
	return strings.ToValidUTF8(string(c.b), "\uFFFD")
}

func (e *Engine) finalizeStream(raw string, lost int, prefix string) (out string, truncated bool, spillPath string) {
	maxBytes := e.cfg.MaxStreamBytes
	if len(raw) <= maxBytes && lost == 0 {
		return raw, false, ""
	}
	truncated = true
	if e.cfg.SpillDir != "" {
		if f, err := os.CreateTemp(e.cfg.SpillDir, prefix+"-*.log"); err == nil {
			_, werr := f.WriteString(raw)
			if cerr := f.Close(); cerr == nil && werr == nil {
				spillPath = f.Name()
			}
		}
	}
	if len(raw) > maxBytes {
		// Trim cleanly on UTF-8 boundary.
		cut := raw[:maxBytes]
		out = strings.ToValidUTF8(cut, "")
	} else {
		out = raw
	}
	return out, truncated, spillPath
}

// Close terminates all running managed background processes and their process groups.
func (e *Engine) Close() {
	e.mu.Lock()
	procs := make([]*managedProc, 0, len(e.procs))
	for _, p := range e.procs {
		procs = append(procs, p)
	}
	e.mu.Unlock()
	for _, p := range procs {
		p.kill()
	}
}

var _ io.Writer = (*cappedStream)(nil)
