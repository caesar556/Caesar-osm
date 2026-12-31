package toolmanager

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	// Safe token validation for parameterized installer arguments.
	safeArgRE = regexp.MustCompile(`^[A-Za-z0-9._/@:+-]+$`)
	// Shell metacharacters / command-substitution / pipe-to-shell patterns that
	// must never appear in an installation command.
	unsafeInstallRE = regexp.MustCompile(`(?i)(?:\|\s*(?:sudo\s+)?(?:ba)?sh\b|;\s*(?:sudo\s+|curl\b|wget\b)|&&|\|\||\$\(|` + "`" + `|>|<|\b(?:sudo|su|doas)\b|\bcurl\b|\bwget\b|\beval\b|\bchmod\s+[0-7]+\s+/|\brm\s+-rf\b|/dev/(?:tcp|udp)/)`)
)

// UnsafeCommand reports whether a proposed argv is unsafe to execute as an
// installation step. It rejects shell metacharacters, privilege escalation,
// web-download-and-execute patterns, and arbitrary URLs.
func UnsafeCommand(argv []string) bool {
	if len(argv) == 0 {
		return true
	}
	head := strings.ToLower(filepathBase(argv[0]))
	allowedHeads := map[string]bool{
		"apt": true, "apt-get": true, "pip": true, "pip3": true, "pipx": true,
		"go": true, "gh": true, "curl": false, "wget": false, "sh": false, "bash": false,
	}
	ok, known := allowedHeads[head]
	if known && !ok {
		return true
	}
	if !known {
		return true // only allowlisted installer binaries may run
	}
	for _, arg := range argv {
		if unsafeInstallRE.MatchString(arg) {
			return true
		}
		// Allow flags (-y, --user), and safely-tokenized package specs.
		if strings.HasPrefix(arg, "-") {
			if unsafeInstallRE.MatchString(arg) {
				return true
			}
			continue
		}
		if !safeArgRE.MatchString(arg) {
			return true
		}
	}
	return false
}

// SafeExecArgv checks argv for shell control/metacharacters before running a
// structured detection or verification command. Unlike UnsafeCommand it allows
// ordinary quoted arguments such as "python3 -c ..." when passed as argv (no
// shell is involved), while still refusing pipes, chaining, and substitutions.
func SafeExecArgv(argv []string) bool {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return false
	}
	head := strings.ToLower(filepathBase(argv[0]))
	if head == "sh" || head == "bash" || head == "sudo" || head == "su" || head == "doas" || head == "eval" {
		return false
	}
	for _, arg := range argv {
		// argv is passed directly without a shell, so characters inside one
		// argument cannot chain commands. Still refuse chaining/substitution
		// tokens that indicate an attempt to smuggle a shell command.
		if strings.ContainsAny(arg, "|`><\n\r$") || strings.Contains(arg, "$(") || arg == ";" || arg == "&&" || arg == "||" {
			return false
		}
	}
	return true
}

func filepathBase(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		return s[i+1:]
	}
	return s
}

// selectMethod prefers isolated, non-privileged methods before system-wide ones.
var methodPriority = map[Method]int{
	MethodPipx:          1,
	MethodGoInstall:     2,
	MethodOfficialBinary: 3,
	MethodGitHubRelease: 4,
	MethodPip:           5,
	MethodApt:           6,
}

// PlanInstallation builds an allowlisted, parameterized installation plan for
// e. It returns false when no safe method is available for the entry.
func PlanInstallation(e Entry, preferred ...Method) (Plan, bool) {
	candidates := append([]Method{}, e.Methods...)
	if len(preferred) > 0 {
		reordered := make([]Method, 0, len(candidates)+len(preferred))
		for _, p := range preferred {
			for _, c := range candidates {
				if c == p {
					reordered = append(reordered, p)
				}
			}
		}
		for _, c := range candidates {
			found := false
			for _, p := range preferred {
				if c == p {
					found = true
				}
			}
			if !found {
				reordered = append(reordered, c)
			}
		}
		candidates = reordered
	} else {
		sortMethods(candidates)
	}

	for _, m := range candidates {
		argv, isolated, privileged, err := buildCommand(e, m)
		if err != nil || len(argv) == 0 || UnsafeCommand(argv) {
			continue
		}
		return Plan{
			Tool: e.Name, Method: m, Command: argv, Privileged: privileged,
			Isolated: isolated,
			Reason: fmt.Sprintf("install %s via allowlisted %s method from %s", e.Name, m, e.OfficialSource),
		}, true
	}
	return Plan{}, false
}

// installationPlans returns all safe, allowlisted install plans in isolation
// priority order. The manager tries each in turn if an installer is unavailable
// or a method fails, rather than stopping at the first choice.
func installationPlans(e Entry) []Plan {
	methods := append([]Method{}, e.Methods...)
	sortMethods(methods)
	var out []Plan
	for _, m := range methods {
		argv, isolated, privileged, err := buildCommand(e, m)
		if err != nil || len(argv) == 0 || UnsafeCommand(argv) {
			continue
		}
		out = append(out, Plan{
			Tool: e.Name, Method: m, Command: argv, Privileged: privileged,
			Isolated: isolated,
			Reason: fmt.Sprintf("install %s via allowlisted %s method from %s", e.Name, m, e.OfficialSource),
		})
	}
	return out
}

func sortMethods(in []Method) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && methodPriority[in[j]] < methodPriority[in[j-1]]; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func buildCommand(e Entry, m Method) (argv []string, isolated, privileged bool, err error) {
	switch m {
	case MethodApt:
		if !validToken(e.AptPackage) {
			return nil, false, false, fmt.Errorf("missing apt package for %s", e.Name)
		}
		return []string{"apt-get", "install", "-y", "--no-install-recommends", e.AptPackage}, false, true, nil
	case MethodPip:
		if !validToken(e.PipPackage) {
			return nil, false, false, fmt.Errorf("missing pip package for %s", e.Name)
		}
		// Isolated user install, never system-wide pip.
		return []string{"pip", "install", "--user", e.PipPackage}, true, false, nil
	case MethodPipx:
		if !validToken(e.PipPackage) {
			return nil, false, false, fmt.Errorf("missing pipx package for %s", e.Name)
		}
		return []string{"pipx", "install", e.PipPackage}, true, false, nil
	case MethodGoInstall:
		if !validToken(e.GoPackage) {
			return nil, false, false, fmt.Errorf("missing go package for %s", e.Name)
		}
		return []string{"go", "install", e.GoPackage}, true, false, nil
	case MethodGitHubRelease:
		// Only a structured gh release download into the session-local tool dir;
		// no shell pipelines, no arbitrary release scripts.
		if !validRepo(e.GitHubRepo) || !validToken(e.BinaryName) {
			return nil, false, false, fmt.Errorf("missing github repo/binary for %s", e.Name)
		}
		return []string{"gh", "release", "download", "--repo", e.GitHubRepo, "--pattern", e.BinaryName, "--output", ".osm-tools/" + e.BinaryName}, true, false, nil
	case MethodOfficialBinary:
		// Official binary releases are only represented as vetted registry
		// metadata resolved through an allowlisted downloader; never by piping
		// a fetched script into a shell.
		if !validToken(e.BinaryName) || !validRepo(e.GitHubRepo) || !strings.HasPrefix(e.BinaryURL, "https://") {
			return nil, false, false, fmt.Errorf("missing official binary metadata for %s", e.Name)
		}
		return []string{"gh", "release", "download", "--repo", e.GitHubRepo, "--pattern", e.BinaryName, "--output", ".osm-tools/" + e.BinaryName}, true, false, nil
	default:
		return nil, false, false, fmt.Errorf("unsupported method: %s", m)
	}
}

func validToken(s string) bool {
	return s != "" && safeArgRE.MatchString(s) && !unsafeInstallRE.MatchString(s)
}

func validRepo(s string) bool {
	parts := strings.Split(s, "/")
	return len(parts) == 2 && validToken(parts[0]) && validToken(parts[1])
}
