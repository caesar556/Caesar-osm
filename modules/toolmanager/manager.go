package toolmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultCacheTTL = 10 * time.Minute

type cacheItem struct {
	status    Status
	expiresAt time.Time
}

// Manager coordinates detection, version checks, installation, and verification
// using OSM's Runner and Approver boundaries. All results are cached with a TTL.
type Manager struct {
	Registry  *Registry
	Runner    Runner
	Approver  Approver
	Metadata  MetadataSource
	CacheTTL  time.Duration
	MaxVerify int // retry limit for post-install verification (default 2)

	mu       sync.Mutex
	cache    map[string]cacheItem
	inflight map[string]*call
}

type call struct {
	done chan struct{}
	res  Status
}

// NewManager creates a Manager with the given runner and optional approver.
func NewManager(reg *Registry, runner Runner, approver Approver) *Manager {
	if reg == nil {
		reg = NewRegistry()
	}
	return &Manager{
		Registry: reg, Runner: runner, Approver: approver,
		CacheTTL: defaultCacheTTL, MaxVerify: 2,
		cache: make(map[string]cacheItem),
	}
}

// CacheKey returns the cache key for a tool name.
func (m *Manager) CacheKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// Invalidate clears cached state for a tool (all tools if empty).
func (m *Manager) Invalidate(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if name == "" {
		m.cache = make(map[string]cacheItem)
		return
	}
	delete(m.cache, m.CacheKey(name))
}

// Inspect checks detection and version compatibility without installing.
func (m *Manager) Inspect(ctx context.Context, name string) Status {
	e, ok := m.lookup(ctx, name)
	if !ok {
		return Status{Tool: strings.ToLower(name), State: StateMissing,
			Reason: "no registry entry or official installation metadata found", UpdatedAt: time.Now().UTC()}
	}
	if m.Runner == nil {
		return Status{Tool: e.Name, State: StateBlocked, Reason: "no execution runner configured", Category: e.Category, UpdatedAt: time.Now().UTC()}
	}
	out, _, code, err := m.runnerCmd(ctx, e.DetectCommand)
	if err != nil || code != 0 || strings.TrimSpace(out) == "" {
		return Status{Tool: e.Name, State: StateMissing,
			Reason: "detection command failed", Category: e.Category, UpdatedAt: time.Now().UTC()}
	}
	version := firstVersion(out)
	compat := e.MinVersion == "" || versionAtLeast(version, e.MinVersion)
	state := StateAvailable
	reason := "detected and compatible"
	if !compat {
		state = StateFailed
		reason = fmt.Sprintf("installed version %q is older than required %s", version, e.MinVersion)
	}
	return Status{Tool: e.Name, State: state, Version: version, Compatible: compat,
		Reason: reason, Category: e.Category, UpdatedAt: time.Now().UTC()}
}

// Ensure returns the tool to a usable, verified state: detect → check version →
// choose an installation method → approve (if privileged) → install → verify.
func (m *Manager) Ensure(ctx context.Context, name string) Status {
	name = m.CacheKey(name)
	if name == "" {
		return Status{State: StateBlocked, Reason: "tool name is required", UpdatedAt: time.Now().UTC()}
	}
	if st, ok := m.cached(name); ok {
		st.Cached = true
		return st
	}

	// Singleflight per tool so concurrent calls do not install twice.
	m.mu.Lock()
	if existing := m.inflight[name]; existing != nil {
		m.mu.Unlock()
		select {
		case <-existing.done:
			st := existing.res
			st.Cached = true
			return st
		case <-ctx.Done():
			return Status{Tool: name, State: StateBlocked, Reason: ctx.Err().Error(), UpdatedAt: time.Now().UTC()}
		}
	}
	inFlight := &call{done: make(chan struct{})}
	if m.inflight == nil {
		m.inflight = make(map[string]*call)
	}
	m.inflight[name] = inFlight
	m.mu.Unlock()

	st := m.ensure(ctx, name)
	inFlight.res = st
	close(inFlight.done)
	m.mu.Lock()
	delete(m.inflight, name)
	if st.State == StateAvailable || st.State == StateInstalled || st.State == StateBlocked {
		ttl := m.CacheTTL
		if ttl <= 0 {
			ttl = defaultCacheTTL
		}
		m.cache[name] = cacheItem{status: st, expiresAt: time.Now().Add(ttl)}
	}
	m.mu.Unlock()
	return st
}

func (m *Manager) ensure(ctx context.Context, name string) Status {
	st := m.Inspect(ctx, name)
	if st.State == StateAvailable || st.State == StateBlocked {
		return st
	}
	e, ok := m.lookup(ctx, name)
	if !ok {
		return st
	}
	candidates := installationPlans(e)
	if len(candidates) == 0 {
		return Status{Tool: e.Name, State: StateBlocked,
			Reason:      "no safe, allowlisted installation method available for " + e.Name + " (installer prerequisites absent or unvetted)",
			InstallHint: PrivilegedInstallCommand(e),
			Category:    e.Category, UpdatedAt: time.Now().UTC()}
	}
	var failures []string
	var lastPlan Plan
	for _, plan := range candidates {
		if ctx.Err() != nil {
			return Status{Tool: e.Name, State: StateBlocked, Reason: ctx.Err().Error(), Category: e.Category, UpdatedAt: time.Now().UTC()}
		}
		lastPlan = plan
		// Privileged/system-level installs always require explicit user approval,
		// regardless of the agent's yolo mode.
		if plan.Privileged || e.Privileged {
			if m.Approver == nil {
				failures = append(failures, string(plan.Method)+": approval required for system-level install but no approver is configured")
				continue
			}
			if !m.Approver.Approve(ctx, ApprovalRequest{
				Tool: e.Name, Method: plan.Method, Command: plan.Command,
				Reason: plan.Reason, Privileged: true,
			}) {
				return Status{Tool: e.Name, State: StateBlocked, Method: plan.Method,
					Reason:      "user approval denied for system-level installation",
					InstallHint: PrivilegedInstallCommand(e),
					Category:    e.Category, UpdatedAt: time.Now().UTC()}
			}
		}
		if UnsafeCommand(plan.Command) {
			failures = append(failures, string(plan.Method)+": refused unsafe command")
			continue
		}
		// Prefer an isolated method whose installer binary is actually present.
		if vOut, stderr, code, err := m.Runner.Run(ctx, []string{plan.Command[0], "--version"}); err != nil || code != 0 {
			failures = append(failures, fmt.Sprintf("%s: installer %s unavailable (%s)", plan.Method, plan.Command[0], installerDetail(vOut, stderr)))
			continue
		}
		stdout, stderr, code, err := m.Runner.Run(ctx, plan.Command)
		if err != nil || code != 0 {
			detail := installerDetail(stdout, stderr)
			if detail == "" {
				detail = fmt.Sprintf("exit %d", code)
			}
			failures = append(failures, fmt.Sprintf("%s: %s", plan.Method, detail))
			continue
		}
		// Verify integrity checksum for downloaded binaries before verification/registration.
		if (plan.Method == MethodGitHubRelease || plan.Method == MethodOfficialBinary) && e.IntegritySHA256 != "" && e.BinaryName != "" {
			if intErr := VerifyIntegritySHA256(filepath.Join(".osm-tools", e.BinaryName), e.IntegritySHA256); intErr != nil {
				failures = append(failures, string(plan.Method)+": "+intErr.Error())
				continue
			}
		}
		// Verify that the tool actually works after installation.
		limit := m.MaxVerify
		if limit <= 0 {
			limit = 2
		}
		var lastErr string
		for attempt := 0; attempt < limit; attempt++ {
			if ctx.Err() != nil {
				return Status{Tool: e.Name, State: StateFailed, Method: plan.Method, Command: plan.Command,
					Reason: ctx.Err().Error(), Category: e.Category, UpdatedAt: time.Now().UTC()}
			}
			vOut, vErr, vCode, vRunErr := m.runnerCmd(ctx, e.VerifyCommand)
			if vRunErr == nil && vCode == 0 && strings.TrimSpace(vOut+vErr) != "" {
				if strings.TrimSpace(e.HealthCommand) != "" {
					hc := m.HealthCheck(ctx, e.Name)
					if hc.State != StateAvailable {
						failures = append(failures, string(plan.Method)+": health check failed: "+hc.Reason)
						break
					}
				}
				return Status{Tool: e.Name, State: StateInstalled, Version: firstVersion(vOut),
					Compatible: true, Method: plan.Method, Command: plan.Command, Verified: true,
					Reason:   "installed and verified via " + e.VerifyCommand,
					Category: e.Category, UpdatedAt: time.Now().UTC()}
			}
			lastErr = installerDetail(vOut, vErr)
			if lastErr == "" {
				lastErr = fmt.Sprintf("exit %d", vCode)
			}
			failures = append(failures, string(plan.Method)+": installed but verification failed: "+lastErr)
		}
	}
	return Status{Tool: e.Name, State: StateFailed, Method: lastPlan.Method, Command: lastPlan.Command,
		Reason:      strings.Join(failures, "; "),
		InstallHint: PrivilegedInstallCommand(e),
		Category:    e.Category, UpdatedAt: time.Now().UTC()}
}

func (m *Manager) lookup(ctx context.Context, name string) (Entry, bool) {
	if e, ok := m.Registry.Get(name); ok {
		return e, true
	}
	if m.Metadata != nil && ctx.Err() == nil {
		if e, ok, err := m.Metadata.Lookup(ctx, name); err == nil && ok {
			// Never accept an unvetted entry with unsafe commands.
			if SafeExecArgv(splitCommand(e.DetectCommand)) &&
				SafeExecArgv(splitCommand(e.VersionCommand)) &&
				SafeExecArgv(splitCommand(e.VerifyCommand)) {
				m.Registry.Add(e)
				return e, true
			}
		}
	}
	return Entry{}, false
}

func (m *Manager) runnerCmd(ctx context.Context, cmd string) (string, string, int, error) {
	argv := splitCommand(cmd)
	if !SafeExecArgv(argv) {
		return "", "unsafe command", 126, fmt.Errorf("unsafe command rejected")
	}
	return m.Runner.Run(ctx, argv)
}

// splitCommand splits a structured command into argv, respecting single/double
// quotes so arguments like `python3 -c 'print(1)'` stay intact without a shell.
func splitCommand(s string) []string {
	var out []string
	var cur strings.Builder
	var quote rune
	started := false
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			started = true
		case r == '\'' || r == '"':
			quote = r
			started = true
		case r == ' ' || r == '\t' || r == '\n':
			if started {
				out = append(out, cur.String())
				cur.Reset()
				started = false
			}
		default:
			cur.WriteRune(r)
			started = true
		}
	}
	if started {
		out = append(out, cur.String())
	}
	return out
}

func (m *Manager) cached(name string) (Status, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.cache[name]
	if !ok || time.Now().After(item.expiresAt) {
		if ok {
			delete(m.cache, name)
		}
		return Status{}, false
	}
	return item.status, true
}

var versionRE = regexp.MustCompile(`\d+(?:\.\d+)+`)

func firstVersion(s string) string {
	return versionRE.FindString(s)
}

// versionAtLeast performs a numeric dotted-version comparison. Non-numeric
// suffixes are ignored; unknown versions are treated as incompatible.
func versionAtLeast(have, want string) bool {
	if have == "" {
		return false
	}
	h, w := parseVersion(have), parseVersion(want)
	n := max(len(h), len(w))
	for i := 0; i < n; i++ {
		var a, b int
		if i < len(h) {
			a = h[i]
		}
		if i < len(w) {
			b = w[i]
		}
		if a != b {
			return a > b
		}
	}
	return true
}

func parseVersion(s string) []int {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	out := make([]int, 0, len(fields))
	for _, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160]
	}
	return s
}

// installerDetail extracts an actionable error line from an os_exec JSON result
// (which embeds stdout/stderr inside one JSON line) or from plain runner output.
func installerDetail(stdout, stderr string) string {
	combined := strings.TrimSpace(strings.TrimSpace(stderr) + "\n" + strings.TrimSpace(stdout))
	if strings.HasPrefix(combined, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(combined), &obj) == nil {
			for _, key := range []string{"stderr", "stdout", "error", "blocked"} {
				if v, ok := obj[key].(string); ok && strings.TrimSpace(v) != "" {
					// Take the last few non-empty lines: installers often print a
					// progress line before the actual failure reason.
					lines := strings.Split(strings.TrimSpace(v), "\n")
					var tail []string
					for i := len(lines) - 1; i >= 0 && len(tail) < 3; i-- {
						if s := strings.TrimSpace(lines[i]); s != "" {
							tail = append([]string{firstLine(s)}, tail...)
						}
					}
					joined := strings.Join(tail, " | ")
					if len(joined) > 500 {
						joined = joined[:500] + "…"
					}
					if joined != "" {
						return joined
					}
				}
			}
		}
	}
	return firstLine(combined)
}
