package osexec

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"caesar-osm/modules/scope"
)

// blockedEnvKeys are environment variables that can hijack dynamic linking or
// interpreter startup and must never be set from model-supplied arguments.
var blockedEnvKeys = map[string]bool{
	"LD_PRELOAD":            true,
	"LD_LIBRARY_PATH":       true,
	"LD_AUDIT":              true,
	"DYLD_INSERT_LIBRARIES": true,
	"DYLD_LIBRARY_PATH":     true,
	"BASH_ENV":              true,
	"ENV":                   true,
	"PROMPT_COMMAND":        true,
	"IFS":                   true,
	"PYTHONSTARTUP":         true,
	"PERL5OPT":              true,
	"RUBYOPT":               true,
	"NODE_OPTIONS":          true,
}

var validEnvKeyRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// dangerousPatterns catches blatantly host-destructive commands as one defense-in-depth
// layer alongside workspace containment, env sanitization, rlimits, and scope checks.
var dangerousPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(/(\s|$)|/\*)`),
	regexp.MustCompile(`(?i)\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+(/(\s|$)|/\*)`),
	regexp.MustCompile(`(?i)\bmkfs(\.[a-z0-9]+)?\b`),
	regexp.MustCompile(`(?i)\bdd\b[^;\n]*\bof=/dev/(sd|hd|nvme|vd|xvd|mmcblk)`),
	regexp.MustCompile(`:\(\)\s*\{\s*:\|\:&\s*\}\s*;\s*:`),
	regexp.MustCompile(`(?i)\b(shutdown|reboot|poweroff|halt)\b`),
	regexp.MustCompile(`(?i)\bchmod\s+(-R\s+)?777\s+/(\s|$)`),
}

var urlExtractRE = regexp.MustCompile(`(?i)https?://[^\s'"<>()]+`)

// resolveAllowedPath resolves target (or its nearest existing ancestor) through symlinks
// and verifies it lies within at least one of allowedRoots.
func resolveAllowedPath(target string, allowedRoots ...string) (string, error) {
	if strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("empty path")
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	resolvedTarget, err := evalSymlinksOrAncestor(absTarget)
	if err != nil {
		return "", fmt.Errorf("resolve symlinks: %w", err)
	}
	for _, root := range allowedRoots {
		if strings.TrimSpace(root) == "" {
			continue
		}
		absRoot, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		resolvedRoot, err := evalSymlinksOrAncestor(absRoot)
		if err != nil {
			continue
		}
		if isWithinDir(resolvedTarget, resolvedRoot) {
			return resolvedTarget, nil
		}
	}
	return "", fmt.Errorf("working directory %q is outside permitted workspace", target)
}

func evalSymlinksOrAncestor(absPath string) (string, error) {
	if real, err := filepath.EvalSymlinks(absPath); err == nil {
		return real, nil
	}
	cur := absPath
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		if real, err := filepath.EvalSymlinks(parent); err == nil {
			slices.Reverse(tail)
			parts := append([]string{real}, tail...)
			return filepath.Join(parts...), nil
		}
		cur = parent
	}
}

func isWithinDir(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// sanitizeEnv builds a clean environment slice from base system vars, configured env,
// and validated user-supplied overrides.
func sanitizeEnv(cfgEnv []string, userEnv map[string]string, homeDir string) ([]string, error) {
	envMap := map[string]string{}
	for _, k := range []string{"PATH", "LANG", "TERM", "USER", "LOGNAME"} {
		if v := os.Getenv(k); v != "" {
			envMap[k] = v
		}
	}
	if envMap["PATH"] == "" {
		envMap["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	if homeDir != "" {
		envMap["HOME"] = homeDir
	}
	for _, kv := range cfgEnv {
		k, v, ok := strings.Cut(kv, "=")
		if ok && validEnvKeyRE.MatchString(k) {
			envMap[k] = v
		}
	}
	for k, v := range userEnv {
		upper := strings.ToUpper(strings.TrimSpace(k))
		if !validEnvKeyRE.MatchString(k) {
			return nil, fmt.Errorf("invalid environment variable name %q", k)
		}
		if blockedEnvKeys[upper] {
			return nil, fmt.Errorf("environment variable %q is not permitted", k)
		}
		if strings.ContainsRune(v, '\x00') {
			return nil, fmt.Errorf("environment variable %q contains NUL byte", k)
		}
		envMap[k] = v
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+envMap[k])
	}
	return out, nil
}

func checkDangerousCommand(cmd string) error {
	for _, re := range dangerousPatterns {
		if re.MatchString(cmd) {
			return fmt.Errorf("command blocked by safety policy: matches destructive pattern")
		}
	}
	return nil
}

func checkScriptScope(sc scope.Scope, lang, content string) error {
	if lang == "bash" || lang == "sh" {
		return sc.CheckCommand(content)
	}
	// For Python or other scripts, check any literal URLs against scope.
	for _, u := range urlExtractRE.FindAllString(content, -1) {
		if err := sc.CheckURL(u); err != nil {
			return err
		}
	}
	return nil
}

// isTrivialScript returns true if a script looks like a single simple command
// that should use os_exec instead of creating a script file.
func isTrivialScript(content string) bool {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" || strings.Contains(trimmed, "\n") {
		return false
	}
	if len(trimmed) > 160 {
		return false
	}
	for _, tok := range []string{";", "&&", "||", "for ", "while ", "if ", "def ", "class ", "import "} {
		if strings.Contains(trimmed, tok) {
			return false
		}
	}
	return true
}
