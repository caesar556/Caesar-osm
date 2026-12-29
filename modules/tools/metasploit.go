package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/scope"
)

// MetasploitStatus reports the result of detecting msfconsole on the host.
type MetasploitStatus int

const (
	MetasploitNotInstalled MetasploitStatus = iota
	MetasploitNotExecutable
	MetasploitExecutable
	MetasploitDatabaseUnavailable
	MetasploitModuleUnavailable
)

// String returns a human-readable description of the status.
func (s MetasploitStatus) String() string {
	switch s {
	case MetasploitNotInstalled:
		return "metasploit not installed"
	case MetasploitNotExecutable:
		return "metasploit installed but not executable"
	case MetasploitExecutable:
		return "metasploit executable"
	case MetasploitDatabaseUnavailable:
		return "metasploit database unavailable"
	case MetasploitModuleUnavailable:
		return "metasploit module unavailable"
	default:
		return fmt.Sprintf("unknown status %d", int(s))
	}
}

// MetasploitModule represents a discovered Metasploit module.
type MetasploitModule struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Type        string             `json:"type"` // "exploit", "auxiliary", "scanner", "post"
	CVE         string             `json:"cve,omitempty"`
	Platform    string             `json:"platform,omitempty"`
	Arch        []string           `json:"arch,omitempty"`
	Version     string             `json:"version,omitempty"`
	Description string             `json:"description,omitempty"`
	References  []string           `json:"references,omitempty"`
	Options     []MetasploitOption `json:"options,omitempty"`
}

// MetasploitOption describes a configurable Metasploit module option.
type MetasploitOption struct {
	Name        string `json:"name"`
	Required    bool   `json:"required"`
	Default     string `json:"default,omitempty"`
	Description string `json:"description,omitempty"`
}

var (
	msfModuleIDRE = regexp.MustCompile(`^[a-zA-Z0-9_]+(?:/[a-zA-Z0-9_.-]+)+$`)
	msfOptNameRE  = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	msfSearchLine = regexp.MustCompile(`^\s*\d+\s+(\S+)\s+\S*\s*(\S*)\s*(.*)$`)
	msfCVE        = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
	// msfconsole embeds ANSI escape sequences even when stdout is not a TTY
	// (highlight matching terms). Strip them before parsing.
	msfANSI = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
)

// DetectMetasploit checks whether msfconsole is available on the runtime host.
func DetectMetasploit() MetasploitStatus {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return DetectMetasploitContext(ctx)
}

// DetectMetasploitContext checks whether msfconsole is available on the runtime host.
func DetectMetasploitContext(ctx context.Context) MetasploitStatus {
	path, err := exec.LookPath("msfconsole")
	if err != nil {
		return MetasploitNotInstalled
	}
	info, err := os.Stat(path)
	if err != nil {
		return MetasploitNotInstalled
	}
	if info.IsDir() || info.Mode()&0o111 == 0 {
		return MetasploitNotExecutable
	}
	cmd := exec.CommandContext(ctx, "msfconsole", "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return MetasploitDatabaseUnavailable
	}
	low := strings.ToLower(string(out))
	if !strings.Contains(low, "metasploit") && !strings.Contains(low, "msfconsole") && !strings.Contains(low, "framework version") {
		return MetasploitDatabaseUnavailable
	}
	return MetasploitExecutable
}

// CheckCompatibility checks whether a module is compatible with targetOS and targetArch.
// Empty targetOS or targetArch imposes no constraint on that dimension.
func CheckCompatibility(m *MetasploitModule, targetOS, targetArch string) bool {
	if m == nil {
		return false
	}
	if targetOS != "" && m.Platform != "" && !strings.EqualFold(m.Platform, targetOS) {
		return false
	}
	if targetArch != "" && len(m.Arch) > 0 {
		for _, a := range m.Arch {
			if strings.EqualFold(a, "all") || strings.EqualFold(a, targetArch) {
				return true
			}
		}
		return false
	}
	return true
}

// ConfigureModule validates that all required module options have either a provided value or a default.
func ConfigureModule(m *MetasploitModule, options map[string]string) error {
	if m == nil {
		return fmt.Errorf("module is nil")
	}
	for _, opt := range m.Options {
		if !opt.Required {
			continue
		}
		if strings.TrimSpace(options[opt.Name]) == "" && strings.TrimSpace(opt.Default) == "" {
			return fmt.Errorf("module %s requires option %s", m.ID, opt.Name)
		}
	}
	return nil
}

// validateMetasploitModuleID rejects malformed module paths or traversal/injection characters.
func validateMetasploitModuleID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, "..") || !msfModuleIDRE.MatchString(id) {
		return fmt.Errorf("invalid metasploit module id %q", id)
	}
	return nil
}

// validateMetasploitOptions validates option keys/values for safe .rc generation and checks scope
// for all network endpoint options (RHOSTS, RHOST, LHOST, SRVHOST, VHOST, TARGETURI) and ports.
func validateMetasploitOptions(sc scope.Scope, options map[string]string) error {
	if sc.Empty() {
		return fmt.Errorf("scope is empty: refusing metasploit execution")
	}
	hostOpts := []string{"RHOSTS", "RHOST", "LHOST", "SRVHOST"}
	portOpts := []string{"RPORT", "LPORT", "SRVPORT"}

	hasTarget := false
	for k, v := range options {
		if !msfOptNameRE.MatchString(k) {
			return fmt.Errorf("invalid metasploit option name %q", k)
		}
		if strings.ContainsAny(v, "\r\n;") {
			return fmt.Errorf("invalid characters in option %s", k)
		}
		upper := strings.ToUpper(k)
		if slices.Contains(hostOpts, upper) && strings.TrimSpace(v) != "" {
			if upper == "RHOSTS" || upper == "RHOST" || upper == "SRVHOST" {
				hasTarget = true
			}
			for _, tok := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if err := sc.CheckURL(tok); err != nil {
					return fmt.Errorf("option %s target %q is outside authorized scope: %w", k, tok, err)
				}
			}
		}
		if upper == "TARGETURI" && strings.Contains(v, "://") {
			if err := sc.CheckURL(v); err != nil {
				return fmt.Errorf("option %s target %q is outside authorized scope: %w", k, v, err)
			}
		}
		if slices.Contains(portOpts, upper) && strings.TrimSpace(v) != "" {
			p, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || p < 1 || p > 65535 {
				return fmt.Errorf("invalid port for %s: %q", k, v)
			}
		}
	}
	if !hasTarget {
		return fmt.Errorf("metasploit execution requires RHOSTS, RHOST, or SRVHOST")
	}
	return nil
}

// moduleOptionsToRC converts validated module options into deterministic msfconsole resource commands.
func moduleOptionsToRC(options map[string]string) string {
	keys := make([]string, 0, len(options))
	for k := range options {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "set %s %s\n", k, options[k])
	}
	return b.String()
}

// SearchModules searches local Metasploit modules via msfconsole (no target network access).
func SearchModules(ctx context.Context, query, cve, targetOS, targetArch string) ([]MetasploitModule, error) {
	status := DetectMetasploitContext(ctx)
	if status != MetasploitExecutable {
		return nil, fmt.Errorf("%s", status.String())
	}
	var terms []string
	if q := sanitizeSearchTerm(query); q != "" {
		terms = append(terms, q)
	}
	if c := sanitizeSearchTerm(cve); c != "" {
		terms = append(terms, "cve:"+c)
	}
	if p := sanitizeSearchTerm(targetOS); p != "" {
		terms = append(terms, "platform:"+p)
	}
	if len(terms) == 0 {
		return nil, fmt.Errorf("query, cve, or os is required")
	}
	cmd := exec.CommandContext(ctx, "msfconsole", "-q", "-x", "search "+strings.Join(terms, " ")+"; exit")
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("msfconsole search failed: %w", err)
	}
	mods := parseSearchOutput(msfANSI.ReplaceAllString(string(out), ""))
	var compatible []MetasploitModule
	for _, m := range mods {
		if CheckCompatibility(&m, targetOS, targetArch) {
			compatible = append(compatible, m)
		}
	}
	return compatible, nil
}

// GetModuleMetadata retrieves metadata and options for a Metasploit module via msfconsole.
func GetModuleMetadata(ctx context.Context, id string) (*MetasploitModule, error) {
	if err := validateMetasploitModuleID(id); err != nil {
		return nil, err
	}
	status := DetectMetasploitContext(ctx)
	if status != MetasploitExecutable {
		return nil, fmt.Errorf("%s", status.String())
	}
	cmd := exec.CommandContext(ctx, "msfconsole", "-q", "-x", "info "+id+"; exit")
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("msfconsole info failed: %w", err)
	}
	m := parseInfoOutput(id, msfANSI.ReplaceAllString(string(out), ""))
	return &m, nil
}

// ExecuteModule executes a Metasploit module inside the sandboxed Box with scope enforcement.
func ExecuteModule(ctx context.Context, m *MetasploitModule, options map[string]string, payload string, tl *Tools) (Result, error) {
	if tl == nil {
		return Result{Out: "(not run: no sandbox available for Metasploit execution)"}, fmt.Errorf("no sandbox available for Metasploit execution")
	}
	if m == nil {
		return Result{Out: "module is required"}, fmt.Errorf("module is nil")
	}
	if err := validateMetasploitModuleID(m.ID); err != nil {
		return Result{Out: err.Error(), Input: m.ID}, err
	}
	if payload != "" && (strings.ContainsAny(payload, "\r\n;") || !msfModuleIDRE.MatchString(payload)) {
		err := fmt.Errorf("invalid metasploit payload %q", payload)
		return Result{Out: err.Error(), Input: m.ID}, err
	}
	if err := ConfigureModule(m, options); err != nil {
		return Result{Out: err.Error(), Input: m.ID}, err
	}

	sc := tl.Policy().Scope()
	if err := validateMetasploitOptions(sc, options); err != nil {
		return tl.scopeBlocked(m.ID, err), err
	}

	in := fmt.Sprintf("msfconsole %s (%s)", m.ID, strings.TrimSpace(options["RHOSTS"]+options["RHOST"]))
	if r, ok := tl.allowed(ctx, "msf_exec", in); !ok {
		return r, fmt.Errorf("%s", r.Blocked)
	}

	status := DetectMetasploitContext(ctx)
	if status != MetasploitExecutable {
		err := fmt.Errorf("%s: cannot execute module %s", status.String(), m.ID)
		return Result{Out: "(not run: " + err.Error() + ")", Input: in}, err
	}

	var rc strings.Builder
	fmt.Fprintf(&rc, "use %s\n", m.ID)
	rc.WriteString(moduleOptionsToRC(options))
	if payload != "" {
		fmt.Fprintf(&rc, "set PAYLOAD %s\n", payload)
	}
	rc.WriteString("run\nexit\n")

	tmp, err := os.CreateTemp(tl.Box.Dir, "osm-msf-*.rc")
	if err != nil {
		return Result{Out: "cannot create msf resource script: " + err.Error(), Input: in}, err
	}
	rcPath := tmp.Name()
	defer os.Remove(rcPath)
	if _, err := tmp.WriteString(rc.String()); err != nil {
		tmp.Close()
		return Result{Out: "cannot write msf resource script: " + err.Error(), Input: in}, err
	}
	if err := tmp.Close(); err != nil {
		return Result{Out: "cannot close msf resource script: " + err.Error(), Input: in}, err
	}

	b := tl.box()
	b.Net = b.Net && len(tl.Stopped()) == 0
	res := tl.runIn(ctx, b, "msf_exec", in, func(s scope.Scope) error {
		return validateMetasploitOptions(s, options)
	}, "msfconsole", "-q", "-r", rcPath)
	if res.Exit != 0 && res.Ran {
		return res, fmt.Errorf("msfconsole execution failed: exit code %d", res.Exit)
	}
	return res, nil
}

func (t *Tools) msfSearch(ctx context.Context, query, cve, targetOS, targetArch string) Result {
	in := strings.TrimSpace(strings.Join([]string{query, cve, targetOS, targetArch}, " "))
	mods, err := SearchModules(ctx, query, cve, targetOS, targetArch)
	if err != nil {
		return Result{Out: "(metasploit unavailable: " + err.Error() + ")", Input: in}
	}
	if len(mods) == 0 {
		return Result{Out: "no matching Metasploit modules found", Input: in}
	}
	b, _ := json.MarshalIndent(mods, "", "  ")
	return Result{Out: string(b), Input: in}
}

func (t *Tools) msfInfo(ctx context.Context, moduleID string) Result {
	m, err := GetModuleMetadata(ctx, moduleID)
	if err != nil {
		return Result{Out: "(metasploit info unavailable: " + err.Error() + ")", Input: moduleID}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return Result{Out: string(b), Input: moduleID}
}

func (t *Tools) msfExec(ctx context.Context, moduleID string, rawOpts any, payload string) Result {
	opts := map[string]string{}
	if m, ok := rawOpts.(map[string]any); ok {
		for k, v := range m {
			if v != nil {
				opts[k] = fmt.Sprint(v)
			}
		}
	}
	res, _ := ExecuteModule(ctx, &MetasploitModule{ID: moduleID}, opts, payload, t)
	return res
}

func sanitizeSearchTerm(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' || r == '/' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func parseSearchOutput(out string) []MetasploitModule {
	var mods []MetasploitModule
	for _, line := range strings.Split(out, "\n") {
		m := msfSearchLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		id := m[1]
		if !msfModuleIDRE.MatchString(id) {
			continue
		}
		typ, _, _ := strings.Cut(id, "/")
		mod := MetasploitModule{
			ID:          id,
			Name:        strings.TrimSpace(m[3]),
			Type:        typ,
			Description: strings.TrimSpace(m[3]),
		}
		if c := msfCVE.FindString(line); c != "" {
			mod.CVE = strings.ToUpper(c)
		}
		mods = append(mods, mod)
	}
	return mods
}

func parseInfoOutput(id, out string) MetasploitModule {
	typ, _, _ := strings.Cut(id, "/")
	m := MetasploitModule{ID: id, Type: typ}
	for _, line := range strings.Split(out, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trim, "Name:"):
			m.Name = strings.TrimSpace(strings.TrimPrefix(trim, "Name:"))
		case strings.HasPrefix(trim, "Platform:"):
			m.Platform = strings.TrimSpace(strings.TrimPrefix(trim, "Platform:"))
		case strings.HasPrefix(trim, "Arch:"):
			for _, a := range strings.Split(strings.TrimPrefix(trim, "Arch:"), ",") {
				if a = strings.TrimSpace(a); a != "" {
					m.Arch = append(m.Arch, a)
				}
			}
		}
		if m.CVE == "" {
			if c := msfCVE.FindString(line); c != "" {
				m.CVE = strings.ToUpper(c)
			}
		}
	}
	return m
}
