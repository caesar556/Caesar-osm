package tools

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"caesar-osm/modules/scope"
)

const MaxOut = 3000 // chars of tool output the model sees (ctf/env.py)

// Box is the jail: every folder read-only except Dir (the challenge, also the cwd), Home and a private /tmp.
// Net=false also cuts the network (file challenges); Net=true gives it one that reaches only Scope (netjail.go).
// Hide masks paths inside the jail: your home (keys, configs, stored solves a known flag could be read back from),
// other disks, the session's agent sockets. Show re-exposes folders inside them read-only (tools on $PATH). The
// environment starts empty: exported API keys and SSH_AUTH_SOCK don't reach a command.
// shortcut: the rest of the host filesystem stays readable (ro-bind /, as in qwen_agent.py; the trained helpers
// bf/xorbrute live in ~/.local/bin), so other flag copies on disk or a web challenge's server files served from
// this host are visible. The eval path runs in ctf/env.py's docker box instead; upgrade to a minimal rootfs.
type Box struct {
	Dir, Home string
	ExtraDirs []string // additional directories the model may read and write (e.g. a challenge file outside cwd)
	// AllowToolRegistries permits the tool manager's parameterized installers to
	// reach allowlisted package-registry hosts only. Never set on target-facing calls.
	AllowToolRegistries bool
	Hide      []string
	Show      []string
	Env       []string // "K=V" set in the jail besides the basics
	Spill     string   // where an output longer than MaxOut is saved whole (inside Home, so later calls read it); "" = dropped
	Net       bool
	NetReason    string            // why network is unavailable/limited in this execution context; empty when Net is available
	Policy       *scope.Policy     // the authorization authority; the netjail reaches only its scope (nil = deny all)
	Timeout      time.Duration     // default foreground execution timeout
	ToolTimeouts map[string]time.Duration // per-tool timeout overrides; key = tool name (e.g. "nmap", "run_shell")
	Names     []string          // names under the scope's *.domains to make reachable
	Headers   map[string]string // the program's: every request carries them
	Rate      int               // new connections a second at most; 0 = no limit
	Deny      int               // a port on this machine the jail never reaches: a proxy there would lead out of the scope
	Whole     func(string)      // gets a command's output before it is cut

	snap    scope.Scope // scope as checked by the gate for this one execution; unset = read Policy live
	snapSet bool
}

// scope is the scope this Box's netjail reaches: the snapshot the gate checked
// for this execution when one was taken, else the policy's current scope.
func (b Box) scope() scope.Scope {
	if b.snapSet {
		return b.snap
	}
	if b.Policy != nil {
		return b.Policy.Scope()
	}
	return scope.Scope{}
}

// TimeoutFor returns the effective timeout for the given tool or command name.
// It checks ToolTimeouts first, then falls back to Box.Timeout.
// toolName may be a tool name ("nmap", "run_shell") or a first token of a command.
func (b Box) TimeoutFor(toolName string) time.Duration {
	if b.ToolTimeouts != nil {
		if d, ok := b.ToolTimeouts[toolName]; ok && d > 0 {
			return d
		}
	}
	return b.Timeout
}

// JailWorks: bubblewrap with user and network namespaces (Ubuntu 24.04 needs the AppArmor rule agent/setup.sh
// adds) and prlimit are usable.
func JailWorks() bool {
	if _, err := exec.LookPath("prlimit"); err != nil {
		return false
	}
	bwrap, err := bwrapBinary()
	return err == nil && exec.Command(bwrap, "--ro-bind", "/", "/", "--unshare-net", "true").Run() == nil
}

// Capped keeps the first 8 MiB of output and counts the rest, so a runaway command can't fill memory.
type Capped struct {
	b    []byte
	lost int
}

func (c *Capped) Write(p []byte) (int, error) {
	room := 8<<20 - len(c.b)
	if room >= len(p) {
		c.b = append(c.b, p...)
	} else {
		c.b, c.lost = append(c.b, p[:max(room, 0)]...), c.lost+len(p)-max(room, 0)
	}
	return len(p), nil
}

// String is what was kept, as valid UTF-8.
func (c *Capped) String() string { return strings.ToValidUTF8(string(c.b), "\uFFFD") }

type liveKey struct{}

// WithLive makes Box.Run stream a command's output while it runs (the chat's live view): start opens a writer
// when the process starts (after any approval), gets the output as it comes, and is closed when it ends. The
// call's context carries it, so parallel calls each get their own. The writer must not fail.
func WithLive(ctx context.Context, start func() io.WriteCloser) context.Context {
	return context.WithValue(ctx, liveKey{}, start)
}

// Run executes argv in the jail and returns its combined output the way ctf/env.py formats it, and its exit
// code (-1: killed, or it didn't start).
func (b Box) Run(ctx context.Context, argv ...string) (string, int) {
	limited, full, code := b.RunDetailed(ctx, argv...)
	if b.Whole != nil {
		b.Whole(full)
	}
	return limited, code
}

// RunDetailed returns both the model-facing bounded output and the complete
// captured output for evidence/audit consumers.
func (b Box) RunDetailed(ctx context.Context, argv ...string) (string, string, int) {
	// Determine the effective timeout: check if the command's leading binary has
	// a per-tool timeout override configured.
	timeout := b.Timeout
	if b.ToolTimeouts != nil && len(argv) > 0 {
		// argv[0] may be "bash", "-c", so argv[2] is the actual command.
		candidate := argv[0]
		if candidate == "bash" && len(argv) >= 3 {
			// Extract first token of the shell command.
			fields := strings.Fields(argv[len(argv)-1])
			if len(fields) > 0 {
				candidate = fields[0]
			}
		}
		if d, ok := b.ToolTimeouts[candidate]; ok && d > 0 {
			timeout = d
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := b.command(ctx, argv...)
	var out Capped
	cmd.Stdout, cmd.Stderr = &out, &out
	if start, _ := ctx.Value(liveKey{}).(func() io.WriteCloser); start != nil {
		if w := start(); w != nil {
			defer w.Close()
			both := io.MultiWriter(&out, w) // one writer for both: exec then copies them through one pipe, in order
			cmd.Stdout, cmd.Stderr = both, both
		}
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) && ctx.Err() == nil {
		return "tool error: " + err.Error(), "tool error: " + err.Error(), -1
	}
	code := cmd.ProcessState.ExitCode()
	full := strings.TrimSpace(out.String())
	s := b.Limit(strings.TrimSpace(strings.ToValidUTF8(string(out.b), "\uFFFD")), out.lost)
	if ctx.Err() == context.DeadlineExceeded {
		limited := strings.TrimSpace(s + fmt.Sprintf("\n(command timed out after %ds and was killed)", int(timeout.Seconds())))
		return limited, full, code
	}
	if s == "" {
		return fmt.Sprintf("(exit code %d, no output)", code), full, code
	}
	return s, full, code
}

//go:embed words.txt
var words string // written for osm: paths apps have and don't link

// systemNmap goes before another nmap on $PATH: a self-built one without OpenSSL names no service with -sV.
const systemNmap = "/usr/bin/nmap"

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// place puts a file into the jail's home from outside. A command may have left a link under that name, to have osm write
// somewhere else: a rename replaces a link and never follows it.
func (b Box) place(name, text string) error {
	f, err := os.CreateTemp(b.Home, ".osm-*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), filepath.Join(b.Home, name))
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// command: argv in the jail, in its own process group, which ctx's end kills whole.
func (b Box) command(ctx context.Context, argv ...string) *exec.Cmd {
	// Runtime sockets (Docker, user bus, desktop services) stay out of the
	// sandbox without requiring each optional socket path to exist on the host.
	jail := []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run"}
	for _, p := range b.Hide { // before the binds: Dir may sit inside a hidden folder
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			jail = append(jail, "--tmpfs", p)
		} else if err == nil {
			jail = append(jail, "--ro-bind", "/dev/null", p)
		}
	}
	for _, p := range b.Show {
		jail = append(jail, "--ro-bind-try", p, p)
	}
	jail = append(jail, "--bind", b.Dir, b.Dir, "--bind", b.Home, b.Home)
	for _, extra := range b.ExtraDirs {
		if extra != "" {
			jail = append(jail, "--bind", extra, extra)
		}
	}
	jail = append(jail, "--clearenv", "--setenv", "HOME", b.Home)
	jail = append(jail, nucleiBinds(b.Home)...)
	if b.Home != "" { // scans need a word list, and few machines have one
		if !exists(filepath.Join(b.Home, "words.txt")) {
			b.place("words.txt", words)
		}
	}
	if p, _ := exec.LookPath("nmap"); p != "" && exists(systemNmap) {
		if p, _ = filepath.EvalSymlinks(p); p != systemNmap { // over the file: "timeout 50 nmap" must get it too
			jail = append(jail, "--ro-bind-try", systemNmap, p, "--setenv", "NMAPDIR", "/usr/share/nmap")
		}
	}
	if b.Net {
		jail = append(jail, "--ro-bind-data", "7", "/etc/hosts") // the scope's names, resolved outside: there is no DNS inside
	}
	for _, k := range []string{"PATH", "LANG", "TERM", "USER", "LOGNAME"} { // no DISPLAY: GUI tools fail fast
		if v := os.Getenv(k); v != "" {
			jail = append(jail, "--setenv", k, v)
		}
	}
	// in UTF-8, grep takes 20 s for '.{0,200}word.{0,200}' in a minified script; byte by byte it takes 1
	jail = append(jail, "--setenv", "BASH_FUNC_grep%%", `() { LC_ALL=C command grep "$@"; }`)
	if len(b.Headers) > 0 { // curl in a script sends the program's headers too
		var h strings.Builder
		for _, k := range sortedNames(b.Headers) {
			h.WriteString(" -H '" + strings.ReplaceAll(k+": "+b.Headers[k], "'", `'\''`) + "'")
		}
		jail = append(jail, "--setenv", "BASH_FUNC_curl%%", "() { command curl"+h.String()+` "$@"; }`)
	}
	for _, kv := range b.Env {
		k, v, _ := strings.Cut(kv, "=")
		jail = append(jail, "--setenv", k, v)
	}
	// --new-session: no controlling terminal, so a command can't open /dev/tty to read your keys or write escapes
	jail = append(jail, "--chdir", b.Dir, "--unshare-pid", "--die-with-parent", "--new-session")
	if !b.Net {
		jail = append(jail, "--unshare-net")
	}
	// a model command must not take the machine down (sft12 grew one past 16 GB): 4 GB heap, 2 GB files
	jail = append(jail, "prlimit", "--data=4294967296", "--fsize=2147483648", "--")
	bwrap, err := bwrapBinary()
	if err != nil {
		return failedCommand(ctx, "(sandbox: "+err.Error()+")")
	}
	prog, args := bwrap, append(jail, argv...)
	if b.Net {
		if prog, args, err = b.netCommand(ctx, args); err != nil { // never fall back to the host's network
			prog, args = "sh", []string{"-c", `echo "(network sandbox: $1)"; exit 125`, "sh", err.Error()}
		}
	}
	cmd := exec.CommandContext(ctx, prog, args...)
	// own process group: on timeout kill the whole pipeline, not just the shell (rev on binary input loops forever)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	return cmd
}

func failedCommand(ctx context.Context, message string) *exec.Cmd {
	return exec.CommandContext(ctx, "sh", "-c", `echo "$1"; exit 125`, "sh", message)
}

// Limit cuts s to MaxOut chars for the model, saving all of it to a spill file the note names. lost: bytes
// already dropped before s (Capped's overflow).
func (b Box) Limit(s string, lost int) string {
	n := utf8.RuneCountInString(s)
	if n <= MaxOut {
		return s
	}
	note := fmt.Sprintf("%d more chars truncated", n-MaxOut+lost) // ctf/env.py's wording, which the model knows
	if f, err := spillFile(b.Spill); err == nil {
		_, err = f.WriteString(s)
		if f.Close() == nil && err == nil {
			note += "; all of it: " + f.Name()
		}
	}
	return string([]rune(s)[:MaxOut]) + "\n... [" + note + "]"
}

func spillFile(dir string) (*os.File, error) {
	if dir == "" {
		return nil, errors.New("no spill folder")
	}
	return os.CreateTemp(dir, "out-*.txt")
}
