// Package toolmanager provides dynamic, evidence-driven discovery, installation
// and verification of tools used by OSM. It is provider-independent and reuses
// the OSM execution and approval boundaries rather than creating a second agent.
package toolmanager

import (
	"context"
	"time"
)

// ToolState is the structured lifecycle state of a managed tool.
type ToolState string

const (
	StateAvailable ToolState = "AVAILABLE"
	StateMissing   ToolState = "MISSING"
	StateInstalling ToolState = "INSTALLING"
	StateInstalled ToolState = "INSTALLED"
	StateFailed    ToolState = "FAILED"
	StateBlocked   ToolState = "BLOCKED"
)

// Method is an allowlisted installation mechanism. No arbitrary command text
// copied from a web page is ever executed.
type Method string

const (
	MethodApt           Method = "apt"
	MethodPip           Method = "pip"
	MethodPipx          Method = "pipx"
	MethodGoInstall     Method = "go_install"
	MethodGitHubRelease  Method = "github_release"
	MethodOfficialBinary Method = "official_binary"
	MethodDotnetTool     Method = "dotnet_tool"
	MethodGit            Method = "git"
)

// Entry describes how to detect, install, and verify one tool.
type Entry struct {
	Name            string   `json:"name"`
	Description     string   `json:"description"`
	Capabilities    []string `json:"capabilities,omitempty"`
	Platforms       []string `json:"platforms,omitempty"`     // GOOS values; empty = any
	Architectures   []string `json:"architectures,omitempty"` // GOARCH values; empty = any
	DetectCommand   string   `json:"detect_command"`
	VersionCommand  string   `json:"version_command"`
	MinVersion      string   `json:"min_version,omitempty"`
	Methods         []Method `json:"methods"`
	OfficialSource  string   `json:"official_source"`
	VerifyCommand   string   `json:"verify_command"`
	HealthCommand   string   `json:"health_command,omitempty"`
	IntegritySHA256 string   `json:"integrity_sha256,omitempty"`
	RuntimeReqs     []string `json:"runtime_reqs,omitempty"`
	Limitations     string   `json:"limitations,omitempty"`
	// Package fields are used by the parameterized installers.
	AptPackage string `json:"apt_package,omitempty"`
	PipPackage string `json:"pip_package,omitempty"`
	GoPackage  string `json:"go_package,omitempty"`
	GitHubRepo string `json:"github_repo,omitempty"` // owner/repo
	BinaryURL  string `json:"binary_url,omitempty"`  // official release URL
	BinaryName string `json:"binary_name,omitempty"`
	DotnetTool string `json:"dotnet_tool,omitempty"` // dotnet tool install --tool-path
	Privileged bool   `json:"privileged,omitempty"`  // system-wide install requires approval
	Category   string `json:"category,omitempty"`    // reverse|network|forensics|crypto|pwn|general
}

// Runner executes an argv command without a shell and returns captured output.
// OSM wires this to its bubblewrap-jailed os_exec path; tests use mocks.
type Runner interface {
	Run(ctx context.Context, argv []string) (stdout, stderr string, exitCode int, err error)
}

// MetadataSource looks up official installation metadata when a registry entry
// is absent or incomplete. Implementations must only return allowlisted Entry
// fields, never raw shell commands.
type MetadataSource interface {
	Lookup(ctx context.Context, name string) (Entry, bool, error)
}

// Approver gates privileged or system-level installation steps. A false result
// must make Ensure return StateBlocked; approval is never bypassed by yolo mode.
type Approver interface {
	Approve(ctx context.Context, req ApprovalRequest) bool
}

// ApprovalRequest describes an installation step requiring explicit consent.
type ApprovalRequest struct {
	Tool       string
	Method     Method
	Command    []string
	Reason     string
	Privileged bool
}

// Status is the structured result of Ensure or Inspect.
type Status struct {
	Tool       string    `json:"tool"`
	State      ToolState `json:"state"`
	Version    string    `json:"version,omitempty"`
	Compatible bool      `json:"compatible"`
	Method     Method    `json:"method,omitempty"`
	Command    []string  `json:"command,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	Verified   bool      `json:"verified"`
	Cached       bool      `json:"cached,omitempty"`
	Category     string    `json:"category,omitempty"`
	Capabilities []string  `json:"capabilities,omitempty"`
	// InstallHint carries the exact sudo/root command when a tool cannot be
	// installed without privileges. It is displayed to the user, never executed.
	InstallHint string    `json:"install_hint,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Plan is a proposed installation action before approval/execution.
type Plan struct {
	Tool       string   `json:"tool"`
	Method     Method   `json:"method"`
	Command    []string `json:"command"`
	Privileged bool     `json:"privileged"`
	Reason     string   `json:"reason"`
	Isolated   bool     `json:"isolated"`
}
