// Package osexec implements CAESAR's Linux OS Execution Engine: structured command
// execution, Bash/Python script execution in an organized workspace, foreground and
// background process management, environment discovery, and layered isolation.
package osexec

import (
	"context"
	"encoding/json"
	"time"

	"caesar-osm/modules/scope"
)

const (
	DefaultTimeout        = 30 * time.Second
	DefaultMaxTimeout     = 2 * time.Hour
	DefaultBackgroundCap  = 2 * time.Hour
	DefaultMaxStreamBytes = 32 * 1024
	DefaultHardCapBytes   = 8 << 20
	DefaultMaxProcs       = 32
)

// Config configures an OS Execution Engine instance.
type Config struct {
	WorkDir             string
	BwrapPath           string
	HomeDir             string
	ScriptsDir          string
	SpillDir            string
	DefaultTimeout      time.Duration
	MaxTimeout          time.Duration
	BackgroundCap       time.Duration
	MaxStreamBytes      int
	MaxProcs            int
	AllowDirectFallback bool
	DisableBwrap        bool
	DisableRLimits      bool
	Net                 bool
	// NetworkWrap must run argv inside the active scoped network jail. Net=true
	// without this wrapper is rejected so os_exec cannot inherit host networking.
	NetworkWrap func(context.Context, []string) (string, []string, error)
	Policy      *scope.Policy
	ExtraDirs   []string // additional readable/writable directories (e.g. local CTF challenge)
	Hide        []string
	Show        []string
	Env         []string
}

// ExecRequest describes a command or pipeline execution request.
type ExecRequest struct {
	Command        string            `json:"command"`
	Args           []string          `json:"args,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Background     bool              `json:"background,omitempty"`
}

// ExecResult is the structured result of an OS command or script execution.
type ExecResult struct {
	ExecID          string `json:"exec_id"`
	ProcID          string `json:"proc_id,omitempty"`
	PID             int    `json:"pid,omitempty"`
	Command         string `json:"command"`
	ScriptPath      string `json:"script_path,omitempty"`
	Cwd             string `json:"cwd"`
	Isolation       string `json:"isolation"`
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	ExitCode        int    `json:"exit_code"`
	DurationMS      int64  `json:"duration_ms"`
	TimedOut        bool   `json:"timed_out,omitempty"`
	StdoutTruncated bool   `json:"stdout_truncated,omitempty"`
	StderrTruncated bool   `json:"stderr_truncated,omitempty"`
	StdoutSpill     string `json:"stdout_spill,omitempty"`
	StderrSpill     string `json:"stderr_spill,omitempty"`
	Background      bool   `json:"background,omitempty"`
	Blocked         string `json:"blocked,omitempty"`
	Error           string `json:"error,omitempty"`
}

// Format returns a compact, deterministic JSON representation of ExecResult.
func (r ExecResult) Format() string {
	b, err := json.Marshal(r)
	if err != nil {
		return r.Error
	}
	return string(b)
}

// ScriptRequest describes a Bash or Python script execution request.
type ScriptRequest struct {
	Language       string            `json:"language"`
	Content        string            `json:"content"`
	Name           string            `json:"name,omitempty"`
	Args           []string          `json:"args,omitempty"`
	Env            map[string]string `json:"env,omitempty"`
	Cwd            string            `json:"cwd,omitempty"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Background     bool              `json:"background,omitempty"`
	Force          bool              `json:"force,omitempty"`
}

// ProcRequest describes a process management operation.
type ProcRequest struct {
	Action      string `json:"action"` // list, status, output, wait, kill
	ProcID      string `json:"proc_id,omitempty"`
	WaitSeconds int    `json:"wait_seconds,omitempty"`
	TailLines   int    `json:"tail_lines,omitempty"`
}

// ProcInfo describes a tracked foreground or background process.
type ProcInfo struct {
	ProcID     string `json:"proc_id"`
	PID        int    `json:"pid"`
	PGID       int    `json:"pgid,omitempty"`
	Command    string `json:"command"`
	Cwd        string `json:"cwd"`
	Status     string `json:"status"` // running, exited, killed, timed_out
	ExitCode   int    `json:"exit_code"`
	StartedAt  string `json:"started_at"`
	EndedAt    string `json:"ended_at,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	StdoutLog  string `json:"stdout_log,omitempty"`
	StderrLog  string `json:"stderr_log,omitempty"`
}

// ProcResult is the structured result of a process management call.
type ProcResult struct {
	Action    string     `json:"action"`
	ProcID    string     `json:"proc_id,omitempty"`
	Process   *ProcInfo  `json:"process,omitempty"`
	Processes []ProcInfo `json:"processes,omitempty"`
	Stdout    string     `json:"stdout,omitempty"`
	Stderr    string     `json:"stderr,omitempty"`
	Message   string     `json:"message,omitempty"`
	Error     string     `json:"error,omitempty"`
}

// Format returns a compact JSON representation of ProcResult.
func (r ProcResult) Format() string {
	b, err := json.Marshal(r)
	if err != nil {
		return r.Error
	}
	return string(b)
}

// DiscoverRequest requests environment and tool discovery.
type DiscoverRequest struct {
	Tools []string `json:"tools,omitempty"`
}

// ToolInfo describes a discovered binary or interpreter.
type ToolInfo struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
}

// EnvInfo describes the discovered Linux execution environment.
type EnvInfo struct {
	OS             string     `json:"os"`
	Arch           string     `json:"arch"`
	Kernel         string     `json:"kernel,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	User           string     `json:"user,omitempty"`
	WorkDir        string     `json:"work_dir"`
	ScriptsDir     string     `json:"scripts_dir"`
	ExtraDirs      []string   `json:"extra_dirs,omitempty"`
	Isolation      string     `json:"isolation"`
	BwrapAvailable bool       `json:"bwrap_available"`
	PrlimitAvail   bool       `json:"prlimit_available"`
	Interpreters   []ToolInfo `json:"interpreters"`
	AvailableTools []string   `json:"available_tools"`
	CheckedTools   []ToolInfo `json:"checked_tools,omitempty"`
	MissingTools   []string   `json:"missing_tools,omitempty"`
}

// Format returns a compact JSON representation of EnvInfo.
func (e EnvInfo) Format() string {
	b, err := json.Marshal(e)
	if err != nil {
		return ""
	}
	return string(b)
}
