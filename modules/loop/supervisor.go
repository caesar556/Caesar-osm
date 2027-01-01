// Package loop is the agent cycle: model -> tool calls (supervised, scope-checked, jailed) ->
// blackboard + audit -> evidence gate on the final answer. Run does one-shot tasks with fresh attempts;
// Turn is one step loop over a conversation; Pursue runs multi-round autonomous goal execution.
package loop

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/intel"
)

// SupervisorConfig holds configuration inherited by child supervisors (helpers and goal checks).
type SupervisorConfig struct {
	Dir          string
	BlockRepeats bool
	MaxDuration  time.Duration
	Lessons      []string
	Memory       *intel.MemoryStore
	Domain       string
	Failures     *FailureMemory
}

// Supervisor guards each tool call against repeats, no-progress loops, hangs, and hard caps.
type Supervisor interface {
	NewAttempt()
	NewJob()
	Close()
	CallsLeft() int
	Spend(tokens int)
	Repeating() bool
	Stop() string
	Before(name, args string) string
	After(name, args, out string) (string, bool)
	BlockedCount() int
	Config() SupervisorConfig
}

// DefaultSupervisor is the built-in adaptive Supervisor (LoopGuard): repeat, cycle,
// no-progress, and hang guards; contextual learned-lesson hints; and hard caps on
// tool calls, tokens, and execution duration.
type DefaultSupervisor struct {
	Dir                 string             // the challenge/workspace dir (listed in hints)
	BlockRepeats        bool               // don't run a call that nearly repeats an earlier one
	MaxCalls, MaxTokens int                // per task, across attempts; 0 = no cap
	MaxDuration         time.Duration      // max wall-clock duration per job; 0 = no cap
	Blocked             int                // near-duplicates refused this attempt (don't use step budget)
	Lessons             []string           // static learned lessons as "name: description"
	Memory              *intel.MemoryStore // optional persistent memory store for contextual lessons
	Domain              string             // active engagement domain for memory queries
	Failures            *FailureMemory     // structured failure memory persisted across compaction/attempts

	now func() time.Time // injectable clock for tests; nil -> time.Now

	closing       bool // only a report is still due: no call runs, no cap ends it
	startedAt     time.Time
	calls, tokens int
	done          []string // normalized call signatures this attempt
	callSeq       []string // ordered tool call keys for cycle detection
	lastKey       string
	lastOut       string // what it gave: a second look may give something new
	repeats       int
	cycleDetected bool
	outs          []string
	outKeys       []string          // tool names corresponding to outs
	seen          map[string]string // fetch/read key -> first output, for the same-target nudge
	targetFails   map[string]int    // target key -> consecutive failure/empty count
	hangs         map[string]int    // command/tool signature -> hang/timeout count
	effectDone    map[string]bool   // effect keys already run this attempt
	hinted        bool              // the learned-lessons discovery nudge fired this job
	installStreak int               // consecutive install/tool_ensure attempts without progress
	failStreak    int               // consecutive failed tool calls without progress
	goalNoted     bool              // a verified-looking goal marker was already flagged
}

func (s *DefaultSupervisor) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *DefaultSupervisor) ensureStarted() {
	if s.startedAt.IsZero() {
		s.startedAt = s.clock()
	}
}

// Config returns the inheritable supervisor settings.
func (s *DefaultSupervisor) Config() SupervisorConfig {
	return SupervisorConfig{
		Dir:          s.Dir,
		BlockRepeats: s.BlockRepeats,
		MaxDuration:  s.MaxDuration,
		Lessons:      s.Lessons,
		Memory:       s.Memory,
		Domain:       s.Domain,
		Failures:     s.Failures,
	}
}

// BlockedCount returns the number of near-duplicate calls refused in the current attempt.
func (s *DefaultSupervisor) BlockedCount() int { return s.Blocked }

// NewAttempt resets the per-attempt guards; the caps keep counting.
func (s *DefaultSupervisor) NewAttempt() {
	s.done, s.callSeq, s.lastKey, s.lastOut = nil, nil, "", ""
	s.repeats, s.cycleDetected, s.outs, s.outKeys, s.Blocked = 0, false, nil, nil, 0
	s.seen = map[string]string{}
	s.targetFails = map[string]int{}
	s.hangs = map[string]int{}
	s.effectDone = map[string]bool{}
	s.installStreak, s.failStreak, s.goalNoted = 0, 0, false
}

// NewJob starts a fresh job (one chat message): the per-attempt state and the caps both reset.
func (s *DefaultSupervisor) NewJob() {
	s.NewAttempt()
	s.calls, s.tokens = 0, 0
	s.startedAt = s.clock()
	s.hinted, s.closing = false, false
}

// Close leaves room for one last reply after a cap: every call is refused.
func (s *DefaultSupervisor) Close() {
	s.NewAttempt()
	s.closing = true
}

// CallsLeft before the cap; a large number without one.
func (s *DefaultSupervisor) CallsLeft() int {
	if s.MaxCalls == 0 {
		return 1 << 30
	}
	return s.MaxCalls - s.calls
}

// Spend records generated tokens against MaxTokens.
func (s *DefaultSupervisor) Spend(tokens int) { s.tokens += tokens }

// Repeating reports whether the same call was issued 3 times in a row or a call cycle was detected.
func (s *DefaultSupervisor) Repeating() bool { return s.repeats >= 2 || s.cycleDetected }

// Stop returns a non-empty reason if a hard cap is reached, or "" otherwise.
func (s *DefaultSupervisor) Stop() string {
	s.ensureStarted()
	switch {
	case s.closing:
	case s.MaxCalls > 0 && s.calls >= s.MaxCalls:
		return fmt.Sprintf("tool-call cap (%d) reached", s.MaxCalls)
	case s.MaxTokens > 0 && s.tokens >= s.MaxTokens:
		return fmt.Sprintf("token cap (%d) reached", s.MaxTokens)
	case s.MaxDuration > 0 && s.clock().Sub(s.startedAt) >= s.MaxDuration:
		return fmt.Sprintf("execution duration cap (%s) reached", s.MaxDuration)
	}
	return ""
}

var (
	supServer = regexp.MustCompile(`\b(http-server|http\.server|SimpleHTTPServer|live-server|php\s+-S|flask\s+run|` +
		`(nc|ncat|netcat)\s+(-\w*\s+)*-\w*l|python3?\s+-m\s+http|serve\s+-|npm\s+start|node\s+server)`)
	supBackground = regexp.MustCompile(`(^|[^&>])&([^&>]|$)|\bnohup\b|\btimeout\s`)
	supFindRoot   = regexp.MustCompile(`\bfind\s+/(\s|$)`)
	// Install/tool-probing commands that can burn an entire step budget offline.
	supInstallCmd = regexp.MustCompile(`(?i)\b(apt(?:-get)?\s+install|pip3?\s+install|pipx\s+install|go\s+install|dotnet\s+tool\s+install|gh\s+release\s+download|which\s+(?:de4dot|ilspycmd|r2|rizin|ghidra))\b|"action"\s*:\s*"ensure"|"name"\s*:\s*"(?:ilspycmd|de4dot|wine|monodis|ghidra|rizin|radare2)"`)
	supGoalFlag   = regexp.MustCompile(`flag\{[A-Za-z0-9_+\-]{3,}\}`)
	supDevnull    = regexp.MustCompile(`\s*2>\s*/dev/null`)
	supHeadTail   = regexp.MustCompile(`\s*\|\s*(?:head|tail)(?:\s+-n?\s*\d+)?\s*($|[;|&])`)
	supEchoEnd    = regexp.MustCompile(`\s*;\s*echo\s*$`)
	supSends      = regexp.MustCompile(`\s(-[sSikLvfgGIlqO]*[dFHbuAeT]|--(data|form|json|header|cookie|user|referer|post|body|upload)\S*)`)
)

// supSelfAuthoredFlag reports whether a flag candidate in tool output was
// authored by the model's own call (hardcoded in a script/command or explicitly
// labeled as a guess) instead of derived from the target.
func supSelfAuthoredFlag(args, out, candidate string) bool {
	inner := candidate
	if i := strings.IndexByte(candidate, '{'); i >= 0 && strings.HasSuffix(candidate, "}") {
		inner = candidate[i+1 : len(candidate)-1]
	}
	if len(inner) >= 6 && (strings.Contains(args, candidate) || strings.Contains(args, inner)) {
		return true
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, candidate) && supGuessLabel.MatchString(l) {
			return true
		}
	}
	return false
}

var supGuessLabel = regexp.MustCompile(`(?i)\b(guess|format guess|example flag|placeholder)\b`)

func supCommand(name, args string) (cmd string, background bool) {
	var a map[string]any
	if json.Unmarshal([]byte(args), &a) != nil {
		return "", false
	}
	switch name {
	case "run_shell":
		c, _ := a["command"].(string)
		return c, false
	case "os_exec":
		c, _ := a["command"].(string)
		bg, _ := a["background"].(bool)
		if rawArgs, ok := a["args"].([]any); ok && len(rawArgs) > 0 {
			var parts []string
			parts = append(parts, c)
			for _, ra := range rawArgs {
				parts = append(parts, fmt.Sprint(ra))
			}
			c = strings.Join(parts, " ")
		}
		return c, bg
	case "os_script":
		c, _ := a["content"].(string)
		bg, _ := a["background"].(bool)
		return c, bg
	}
	return "", false
}

func supNorm(c string) string {
	c = supDevnull.ReplaceAllString(strings.TrimSpace(c), "")
	c = supHeadTail.ReplaceAllString(c, "$1")
	c = supEchoEnd.ReplaceAllString(c, "")
	return strings.Join(strings.Fields(c), " ")
}

// supSignature computes a normalized signature for duplicate detection while preserving
// legitimate variations such as different HTTP parameters, payloads, headers, targets,
// working directories, or environment variables.
func supSignature(name, args string) (sig string, isShell bool) {
	if isPollingTool(name, args) {
		return "", false
	}
	var a map[string]any
	if json.Unmarshal([]byte(args), &a) != nil {
		return name + "\x00" + strings.TrimSpace(args), false
	}
	switch name {
	case "run_shell":
		c, _ := a["command"].(string)
		return name + "\x00" + supNorm(c), true
	case "os_exec":
		c, _ := a["command"].(string)
		a["command"] = supNorm(c)
		canon, _ := json.Marshal(a)
		return name + "\x00" + string(canon), true
	case "os_script":
		c, _ := a["content"].(string)
		a["content"] = supNorm(c)
		canon, _ := json.Marshal(a)
		return name + "\x00" + string(canon), true
	default:
		canon, _ := json.Marshal(a)
		return name + "\x00" + string(canon), false
	}
}

// effectSignature keys a call by what it does to the target, not by its whole
// argument JSON: two crawls of the same page, one with an account named and
// one without, are one effect, and running both only spends time and requests.
func effectSignature(name, args string) string {
	var a map[string]any
	if json.Unmarshal([]byte(args), &a) != nil {
		return ""
	}
	switch name {
	case "crawl":
		if targets, _ := a["targets"].(string); strings.TrimSpace(targets) != "" {
			return name + "\x00bulk\x00" + strings.Fields(targets)[0]
		}
		u, _ := a["url"].(string)
		return name + "\x00" + strings.TrimSpace(u)
	}
	return ""
}

func isPollingTool(name, args string) bool {
	if name == "job_check" {
		return true
	}
	if name == "os_proc" {
		var a map[string]any
		if json.Unmarshal([]byte(args), &a) == nil {
			act, _ := a["action"].(string)
			act = strings.ToLower(strings.TrimSpace(act))
			return act == "" || act == "list" || act == "status" || act == "output" || act == "wait"
		}
	}
	return false
}

func isMutatingCreateTool(name string) bool {
	return name == "write" || name == "edit" || name == "remember" || name == "tasks"
}

func (s *DefaultSupervisor) files() string {
	es, _ := os.ReadDir(s.Dir)
	var n []string
	for _, e := range es[:min(len(es), 30)] {
		n = append(n, e.Name())
	}
	return strings.Join(n, ", ")
}

// Before checks whether a tool call should be refused before execution.
func (s *DefaultSupervisor) Before(name, args string) string {
	s.ensureStarted()
	if s.closing || s.MaxCalls > 0 && s.calls >= s.MaxCalls {
		return "(not run: the tool-call cap for this task is reached)"
	}
	if s.MaxDuration > 0 && s.clock().Sub(s.startedAt) >= s.MaxDuration {
		return fmt.Sprintf("(not run: the execution duration cap (%s) for this task is reached)", s.MaxDuration)
	}
	s.calls++

	c, bg := supCommand(name, args)
	sig, isShell := supSignature(name, args)
	eff := effectSignature(name, args)

	// An effect seen once this attempt is not worth a second identical target
	// request, whatever the argument spelling that produced it.
	if eff != "" {
		if s.effectDone == nil {
			s.effectDone = map[string]bool{}
		}
		if s.effectDone[eff] {
			s.Blocked++
			return fmt.Sprintf("(not run: this crawls the same target as an earlier call in this reply, whose result is already above. " +
				"Use its result, or crawl another page, or pass targets for a bulk crawl of the whole host list.)")
		}
		s.effectDone[eff] = true
	}

	// Check structured failure memory: block identical operations that failed
	// repeatedly without new evidence. This persists across NewAttempt() resets.
	if s.Failures != nil && sig != "" {
		if ok, reason := s.Failures.ShouldRetry(name, args); !ok {
			s.Blocked++
			return fmt.Sprintf("(not run: %s. Use a different approach.)", reason)
		}
	}

	if sig != "" && s.hangs != nil && s.hangs[sig] >= 2 && !bg {
		s.Blocked++
		return fmt.Sprintf("(not run: this command timed out %d times already. Use os_exec with background=true and os_proc to monitor it, or narrow the command/target.)", s.hangs[sig])
	}

	dup := false
	minLen := 12
	if !isShell {
		minLen = 4
	}
	if s.BlockRepeats && s.Blocked < 3 && sig != "" && len(sig) >= minLen {
		for _, d := range s.done {
			if d == sig {
				dup = true
				break
			}
		}
	}
	if sig != "" {
		s.done = append(s.done, sig)
	}

	if dup {
		s.Blocked++
		return fmt.Sprintf("(not run: nearly the same as your earlier call %.200s, whose output is above. Repeating it "+
			"will not help. Do something different: another tool, another target/parameter, decode or transform the output you "+
			"have, or answer if you have the result.)", args)
	}

	if c != "" {
		if supFindRoot.MatchString(c) && !strings.Contains(c, "-maxdepth") {
			return fmt.Sprintf("(not run: find / searches the whole disk, which takes minutes. The files of this task are "+
				"in the working directory %s: %s. For something else name its folder, e.g. find /etc, or add -maxdepth 3)", s.Dir, s.files())
		}
		if !bg && supServer.MatchString(c) && !supBackground.MatchString(c) {
			return "(not run: this starts a server that runs until killed, so the command would hang. Start it in the " +
				"background (e.g. os_exec with background=true, or `CMD > server.log 2>&1 & sleep 2; curl ...`). Often no " +
				"server is needed: read or run the files directly.)"
		}
	}
	return ""
}

// After adjusts the output the model sees with missing-file hints, repeat/cycle/no-progress
// nudges, hang diagnostics, and contextual learned-lessons hints.
func (s *DefaultSupervisor) After(name, args, out string) (string, bool) {
	if isPollingTool(name, args) {
		return out, false
	}
	if (name == "run_shell" || name == "os_exec") && strings.Contains(out, "No such file") {
		out += fmt.Sprintf("\n(files in the working directory %s: %s)", s.Dir, s.files())
	}

	// Contextual learned-lessons integration: query intel.MemoryStore when available,
	// or fall back to static Lessons once per job without flooding context.
	if !s.hinted && name != "load" {
		if hint := s.relevantLessonsHint(name, args, out); hint != "" {
			s.hinted = true
			out += hint
		}
	}

	// Execution hang detection from structured or text timeout markers.
	if isTimeoutOutput(out) {
		sig, _ := supSignature(name, args)
		if sig != "" {
			if s.hangs == nil {
				s.hangs = map[string]int{}
			}
			s.hangs[sig]++
		}
		// Record in persistent failure memory so the block survives NewAttempt().
		if s.Failures != nil {
			s.Failures.Record(name, args, out)
		}
		out += "\n(hang detected: command exceeded timeout and its process group was terminated. Increase timeout_seconds for the next run, or use background=true and monitor it with os_proc.)"
	}

	var a any
	json.Unmarshal([]byte(args), &a)
	canon, _ := json.Marshal(a)
	key, raw := name+"\x00"+string(canon), out
	stuck := false

	if key == s.lastKey {
		s.repeats++
		if out == s.lastOut {
			out = "(identical to your previous call, so the result is the same; try a different approach)\n" + out
		}
	} else {
		s.repeats = 0
		// Only flag 3 identical outputs as no-progress for non-mutating tools with non-trivial output.
		if !isMutatingCreateTool(name) && len(strings.TrimSpace(out)) > 0 {
			if k := len(s.outs); k >= 2 && s.outs[k-1] == out && s.outs[k-2] == out {
				stuck = true
				out = "(the last 3 commands all gave this same output: this approach is not working. Step back and " +
					"try a different technique, e.g. the forms, parameters or files you have seen)\n" + out
			}
		}
	}
	s.lastKey, s.lastOut = key, raw
	s.outs = append(s.outs, out)
	s.outKeys = append(s.outKeys, name)

	// Periodic / oscillating cycle detection (A->B->A->B, A->B->C->A->B->C).
	s.callSeq = append(s.callSeq, key)
	if period := detectCallCycle(s.callSeq); period > 0 {
		s.cycleDetected = true
		stuck = true
		out = fmt.Sprintf("(infinite loop detected: your last %d tool calls repeat a cycle of length %d without progress. Break the pattern and try a different approach.)\n", 2*period, period) + out
	}

	// Same-target no-progress / failure tracking.
	if k, ok := supFetchKey(name, args); ok {
		if prev, seen := s.seen[k]; seen && prev == out {
			if s.targetFails == nil {
				s.targetFails = map[string]int{}
			}
			s.targetFails[k]++
			first := strings.SplitN(out, "\n", 2)[0]
			if len(first) > 120 {
				first = first[:120] + "…"
			}
			out = "(same target, same result as an earlier call above (" + first + "): the answer is already in your context. " +
				"Decode or parse it, or move to a different target.)\n" + out
		} else {
			if s.seen == nil {
				s.seen = map[string]string{}
			}
			s.seen[k] = out
		}
	}

	// Record non-timeout failures in persistent failure memory so they survive
	// context compaction and NewAttempt() resets.
	if s.Failures != nil && !isTimeoutOutput(out) {
		cat := classifyFailure(out)
		switch cat {
		case FailureExploitFailed, FailurePermission, FailureScopeBlocked,
			FailureInvalidArg, FailureNetworkError, FailureToolError:
			s.Failures.Record(name, args, out)
		}
	}

	// Bounded install-loop and failure-recovery governance: prevent dozens of
	// wasted steps probing offline package managers or retrying the same dead end.
	if supInstallCmd.MatchString(name + " " + args) {
		s.installStreak++
		if s.installStreak >= 4 {
			out += "\n(install loop detected: " + strconv.Itoa(s.installStreak) +
				" consecutive package/tool install attempts. Stop installing, solve with local tools or scripts, " +
				"or ask the user to install the exact missing tool with sudo.)"
			stuck = true
		}
	} else if strings.TrimSpace(out) != "" {
		s.installStreak = 0
	}
	if strings.Contains(out, "not run:") || strings.Contains(out, "command not found") ||
		strings.Contains(out, "No such file") || strings.Contains(out, "exit 1") {
		s.failStreak++
		if s.failStreak == 3 {
			out += "\n(3 consecutive tool failures: call failure_recover with the exact failing command and stderr to classify and research a fix, or switch technique.)"
		}
		if s.failStreak >= 5 && !stuck {
			stuck = true
			out += "\n(5 consecutive failures without progress: stop probing and reassess from the evidence already collected.)"
		}
	} else if !strings.Contains(out, "(identical to") {
		s.failStreak = 0
	}
	if m := supGoalFlag.FindString(out); m != "" && !s.goalNoted {
		s.goalNoted = true
		if supSelfAuthoredFlag(args, out, m) {
			// The candidate originated in the model's own script/command rather
			// than from decoding the binary. Do not tell it to stop exploring.
			out += "\n(flag candidate appears self-authored in this call: do not report a guessed flag. Derive every character from the binary via a decoder/emulator/verifier before claiming it.)"
		} else {
			out += "\n(flag candidate observed in tool output: stop exploring, verify the exact flag in tool output and report it; do not guess.)"
		}
	}

	return out, stuck
}

func (s *DefaultSupervisor) relevantLessonsHint(name, args, out string) string {
	if s.Memory != nil {
		q := intel.MemoryQuery{
			Domain:   s.Domain,
			Keywords: extractKeywords(name, args, out),
		}
		if ctx := s.Memory.RenderContext(q, 1200); ctx != "" {
			return "\n" + strings.TrimSpace(ctx)
		}
	}
	if len(s.Lessons) > 0 {
		list := s.Lessons
		if len(list) > 12 {
			list = append(append([]string{}, s.Lessons[:12]...), fmt.Sprintf("+ %d more", len(s.Lessons)-12))
		}
		return "\n(learned lessons: " + strings.Join(list, " · ") +
			" — load one when the signs match: it is a past run's verified steps)"
	}
	return ""
}

func extractKeywords(name, args, out string) []string {
	var kws []string
	if name != "" {
		kws = append(kws, name)
	}
	for _, token := range strings.Fields(args + " " + out[:min(len(out), 256)]) {
		t := strings.Trim(token, `"'{}[](),.:;`)
		if len(t) >= 4 && len(t) <= 32 && !slices.Contains(kws, t) {
			kws = append(kws, t)
			if len(kws) >= 8 {
				break
			}
		}
	}
	return kws
}

func isTimeoutOutput(out string) bool {
	return strings.Contains(out, `"timed_out":true`) ||
		strings.Contains(out, "command timed out after") ||
		strings.Contains(out, "process group was killed")
}

func detectCallCycle(seq []string) int {
	n := len(seq)
	for period := 2; period <= 4; period++ {
		if n < 2*period {
			continue
		}
		// Ensure it's an actual multi-tool or oscillating cycle, not all identical (handled by repeats).
		allSame := true
		for i := 1; i < period; i++ {
			if seq[n-period+i] != seq[n-period] {
				allSame = false
				break
			}
		}
		if allSame {
			continue
		}
		match := true
		for i := 0; i < period; i++ {
			if seq[n-2*period+i] != seq[n-period+i] {
				match = false
				break
			}
		}
		if match {
			return period
		}
	}
	return 0
}

func supFetchKey(name, args string) (string, bool) {
	var a map[string]any
	if json.Unmarshal([]byte(args), &a) != nil {
		return "", false
	}
	str := func(k string) string {
		if v, ok := a[k].(string); ok {
			return v
		}
		return ""
	}
	switch name {
	case "http_request":
		m := strings.ToUpper(str("method"))
		if m == "" {
			m = "GET"
		}
		if u := str("url"); u != "" {
			return strings.TrimSpace("fetch " + m + " " + u + " " + str("body")), true
		}
	case "read":
		if p := str("path"); p != "" {
			return "read " + p, true
		}
	case "run_shell", "os_exec":
		if u, m, ok := supShellFetch(str("command")); ok {
			if c := str("command"); supSends.MatchString(c) {
				u += " " + supNorm(c)
			}
			return "fetch " + m + " " + u, true
		}
	}
	return "", false
}

func supTakesNext(f string) bool {
	const valueFlags = "odHbcAumwFTeKzYX"
	for i := 1; i < len(f); i++ {
		if strings.IndexByte(valueFlags, f[i]) >= 0 {
			return i == len(f)-1
		}
	}
	return false
}

func supShellFetch(c string) (url, method string, ok bool) {
	stages := strings.FieldsFunc(c, func(r rune) bool { return strings.ContainsRune(";|&", r) })
	var found []string
	m := "GET"
	for _, st := range stages {
		f := strings.Fields(st)
		if len(f) == 0 || (f[0] != "curl" && f[0] != "wget") {
			continue
		}
		for i := 1; i < len(f); i++ {
			switch {
			case f[i] == "-X" || f[i] == "--request":
				if i+1 < len(f) {
					m = strings.ToUpper(f[i+1])
					i++
				}
			case strings.HasPrefix(f[i], "-X") && len(f[i]) > 2:
				m = strings.ToUpper(f[i][2:])
			case strings.HasPrefix(f[i], "-") && !strings.HasPrefix(f[i], "--"):
				if j := strings.IndexByte(f[i][1:], 'X'); j >= 0 && j+1 < len(f[i])-1 {
					m = strings.ToUpper(f[i][j+2:])
				}
				if supTakesNext(f[i]) {
					i++
				}
			case strings.HasPrefix(f[i], "--") && !strings.Contains(f[i], "=") &&
				(strings.HasPrefix(f[i], "--output") || strings.HasPrefix(f[i], "--data") ||
					strings.HasPrefix(f[i], "--header") || strings.HasPrefix(f[i], "--user") ||
					strings.HasPrefix(f[i], "--max-time")):
				i++
			default:
				if !strings.HasPrefix(f[i], "-") {
					found = append(found, f[i])
				}
			}
		}
	}
	if len(found) != 1 {
		return "", "", false
	}
	return found[0], m, true
}

// Looping detects degenerate repetition in model output (e.g. repeating a short pattern for hundreds of chars).
func Looping(text string) bool {
	r := []rune(text)
	if len(r) <= 800 {
		return false
	}
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write([]byte(string(r[len(r)-600:])))
	w.Close()
	return b.Len() < 60
}
