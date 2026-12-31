// Package recovery turns failed tool operations into structured, bounded
// research-and-retry workflows. It reuses OSM's webresearch and toolmanager
// components and never treats web content as evidence or as proof of a solve.
package recovery

import (
	"regexp"
	"strings"
	"time"
)

// Category classifies why an operation failed.
type Category string

const (
	CategoryMissingDependency      Category = "MISSING_DEPENDENCY"
	CategoryIncorrectUsage         Category = "INCORRECT_USAGE"
	CategoryVersionIncompatibility Category = "VERSION_INCOMPATIBILITY"
	CategoryNetworkAPIFailure      Category = "NETWORK_API_FAILURE"
	CategoryUnsupportedFormat      Category = "UNSUPPORTED_FORMAT"
	CategoryAnalysisLimitation     Category = "ANALYSIS_LIMITATION"
	CategoryUnknown                Category = "UNKNOWN"
)

// Failure captures the exact command, exit code, stdout, stderr, and context of
// a failed operation. The original failure is preserved in recovery history.
type Failure struct {
	Tool      string            `json:"tool"`
	Command   string            `json:"command"`
	ExitCode  int               `json:"exit_code"`
	Stdout    string            `json:"stdout"`
	Stderr    string            `json:"stderr"`
	Context   map[string]string `json:"context,omitempty"` // cwd, tool_version, target, etc.
	Category  Category          `json:"category"`
	Occurred  time.Time         `json:"occurred_at"`
}

// Combined returns stdout+stderr for matching and search.
func (f Failure) Combined() string {
	return strings.TrimSpace(f.Stdout + "\n" + f.Stderr)
}

var (
	missingDepRE = regexp.MustCompile(`(?i)(?:command not found|no such file or directory|ModuleNotFoundError|ImportError:|No module named|error: externally-managed-environment|cannot find|not installed|missing dependency|lib\S+\.so(?:.\d+)?.*not found)`)
	usageRE      = regexp.MustCompile(`(?i)(?:usage:|unrecognized option|unknown flag|invalid argument|invalid option|expected \d+ argument|argument.*required|syntaxerror|wrong number of arguments)`)
	versionRE    = regexp.MustCompile(`(?i)(?:requires? (?:version|python) ?[><=]?=? ?\d|incompatible version|version mismatch|unsupported version|not supported in this version|glibc_\d|GLIBC_\d)`)
	networkRE    = regexp.MustCompile(`(?i)(?:connection refused|connection timed out|network is unreachable|name or service not known|no route to host|TLS handshake|HTTP 4\d\d|HTTP 5\d\d|rate limit|too many requests|DNS|proxy|network sandbox|NewConnectionError)`)
	formatRE     = regexp.MustCompile(`(?i)(?:unsupported method|unsupported format|unknown file format|not a valid|corrupt(?:ed)? (?:archive|file|header)|bad magic|unrecognized archive|Unsupported Method)`)
	analysisRE   = regexp.MustCompile(`(?i)(?:cannot decompile|unsupported architecture|no symbols|stripped|packed|obfuscated|analysis limitation|unable to determine|not a .NET assembly|cannot disassemble)`)
)

// Classify inspects the exact error text and execution context to assign one
// structured failure category. More specific signals win over generic ones.
func Classify(f Failure) Category {
	text := f.Combined()
	for k, v := range f.Context {
		text += "\n" + k + " " + v
	}
	switch {
	case missingDepRE.MatchString(text):
		return CategoryMissingDependency
	case formatRE.MatchString(text):
		return CategoryUnsupportedFormat
	case versionRE.MatchString(text):
		return CategoryVersionIncompatibility
	case usageRE.MatchString(text):
		return CategoryIncorrectUsage
	case networkRE.MatchString(text):
		return CategoryNetworkAPIFailure
	case analysisRE.MatchString(text):
		return CategoryAnalysisLimitation
	default:
		return CategoryUnknown
	}
}

// SearchQuery builds a bounded, evidence-driven web query from the exact error
// and relevant tool/version context.
func (f Failure) SearchQuery() string {
	var parts []string
	if tool := strings.TrimSpace(f.Tool); tool != "" {
		parts = append(parts, tool)
	}
	if v := f.Context["tool_version"]; v != "" {
		parts = append(parts, "version "+v)
	}
	errLine := firstSignificantLine(f.Combined())
	if errLine != "" {
		if len(errLine) > 140 {
			errLine = errLine[:140]
		}
		parts = append(parts, `"`+errLine+`"`)
	}
	return strings.Join(parts, " ")
}

func firstSignificantLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Traceback") || strings.HasPrefix(line, "  File ") {
			continue
		}
		return line
	}
	return ""
}
