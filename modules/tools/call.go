package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"caesar-osm/modules/execution"
	"caesar-osm/modules/scope"
)

// call runs one tool call. Failures are output, not errors.
func (t *Tools) call(ctx context.Context, name, args string) Result {
	var a map[string]any
	if err := json.Unmarshal([]byte(args), &a); err != nil || a == nil {
		return Result{Out: "arguments must be a JSON object", Input: args}
	}
	if why := t.networkFailure(); why != "" && requiresNetworkJail(name) {
		return Result{
			Out:     "[BLOCKED] OSM network sandbox unavailable; refusing further target-capable tool calls after startup failure: " + why,
			Input:   args,
			Blocked: "OSM network sandbox unavailable",
			Exit:    125,
		}
	}
	str := func(k string) string {
		if v, ok := a[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				return s
			}
			return fmt.Sprint(v)
		}
		return ""
	}
	num := func(k string) int { f, _ := a[k].(float64); return int(f) }
	t.regMu.RLock()
	reg := t.reg
	t.regMu.RUnlock()
	if reg != nil {
		if res, ok := reg.Execute(ctx, name, args); ok {
			return res
		}
	}
	if t.Extra != nil && strings.HasPrefix(name, "mcp__") {
		return t.callMCP(ctx, name, a, args)
	}
	if t.Extra != nil && groupOf(name) != "" {
		if msg := t.NotLoaded(name); msg != "" {
			return Result{Out: msg, Input: args}
		}
		switch name {
		case "read":
			return t.readFile(str("path"), num("offset"), num("limit"))
		case "edit":
			return t.editFile(ctx, str("path"), str("old"), str("new"))
		case "write":
			return t.writeFile(ctx, str("path"), str("content"))
		case "grep":
			return t.grepFiles(str("pattern"), str("path"))
		case "glob":
			return t.globFiles(str("pattern"))
		case "prove_xss":
			return t.proveXSS(ctx, str("victim"), str("url"), str("attacker"), str("method"), str("inject_url"), str("body"))
		case "prove_callback":
			return t.proveCallback(ctx, str("account"), str("method"), str("url"), str("body"))
		case "nuclei":
			return t.nuclei(ctx, str("url"), str("check"), str("account"))
		case "remember":
			if err := Remember(t.Extra.Memory, str("note")); err != nil {
				return Result{Out: "(not saved: " + err.Error() + ")", Input: str("note")}
			}
			return Result{Out: "noted", Input: str("note")}
		case "web_search":
			return t.webSearch(ctx, str("query"), num("limit"))
		case "web_open":
			return t.webOpen(ctx, str("url"), str("question"))
		case "web_research":
			return t.webResearch(ctx, str("question"), str("technology"), str("version"), str("feature"), str("gap"), num("max_queries"), num("max_pages"))
		case "web_intel":
			return t.webIntel(num("limit"))
		case "recon_lookup", "recon_probe", "recon_ports", "recon_map", "recon_note":
			return t.recon(ctx, name, str, num("id"))
		case "job_start":
			return t.jobStart(ctx, str("command"))
		case "job_check":
			return t.jobCheck(ctx, num("id"), num("wait"))
		case "job_stop":
			return t.jobStop(num("id"))
		case "msf_search":
			return t.msfSearch(ctx, str("query"), str("cve"), str("os"), str("arch"))
		case "msf_info":
			return t.msfInfo(ctx, str("module"))
		case "msf_exec":
			return t.msfExec(ctx, str("module"), a["options"], str("payload"))
		}
	}
	if len(t.accountNames()) > 0 || t.Extra != nil && t.Extra.Look && (name == "request_as" || name == "crawl") {
		switch name {
		case "crawl":
			return t.crawl(ctx, str("account"), str("url"), str("targets"))
		case "request_as":
			return t.requestAs(ctx, str("account"), str("method"), str("url"), str("body"))
		case "prove_access":
			return t.proveAccess(ctx, str("owner"), str("attacker"), str("url"))
		case "prove_change":
			return t.proveChange(ctx, str("owner"), str("attacker"), str("read_url"), str("field"), str("method"), str("url"), str("body"))
		}
	}
	if t.Extra != nil && t.Extra.Caido != nil {
		switch name {
		case "caido_search":
			return t.caidoSearch(ctx, str("filter"))
		case "caido_read":
			return t.caidoRead(ctx, str("id"))
		case "caido_show":
			return t.caidoShow(ctx, str("what"))
		case "caido_docs":
			return t.caidoDocs(ctx, str("query"))
		case "caido_do":
			return t.caidoDo(ctx, str("action"), str("name"), str("id"), str("in"), str("out"))
		}
	}
	sc := t.Policy().Scope() // transient snapshot for the pre-check message; the gate rechecks at start
	switch name {
	case "load":
		if t.Extra != nil {
			return t.load(ctx, str("name"))
		}
	case "run_shell":
		c := str("command")
		if err := sc.CheckCommand(c); err != nil {
			return t.scopeBlocked(c, err)
		}
		b := t.box()
		b.Net = b.Net && len(t.Stopped()) == 0 // a script can reach a stopped host without naming it
		return t.runIn(ctx, b, name, c, func(s scope.Scope) error { return s.CheckCommand(c) }, "bash", "-c", c)
	case "http_request":
		m := strings.ToUpper(str("method"))
		if m == "" {
			m = "GET"
		}
		argv := []string{"curl", "-s", "-i", "-m", "20", "-X", m, str("url")} // ctf/env.py's curl_cmd
		if body := str("body"); body != "" {
			argv = append(argv, "--data-raw", body)
		}
		in := strings.Join(argv, " ")
		if err := sc.CheckURL(str("url")); err != nil {
			return t.scopeBlocked(in, err)
		}
		b, start := t.box(), time.Now()
		b.Whole = func(out string) {
			t.record(ctx, Account{}, m, str("url"), str("body"), out, time.Since(start))
			t.observe(ctx, Account{}, m, str("url"), str("body"), out)
		}
		argv = append(argv, "-g") // one approved address is one request: no [1-20] or {a,b} ranges of curl's own
		rawURL := str("url")
		return t.runIn(ctx, b, name, in, func(s scope.Scope) error { return s.CheckURL(rawURL) }, append(argv, t.programHeaders()...)...)
	}
	avail := "run_shell, http_request"
	if t.Extra != nil {
		avail = strings.Join(append([]string{avail, "load"}, t.loaded...), ", ")
	}
	return Result{Out: fmt.Sprintf("unknown tool '%s'; available: %s", name, avail), Input: args}
}

func requiresNetworkJail(name string) bool {
	switch name {
	case "run_shell", "http_request", "crawl", "request_as", "prove_access", "prove_change",
		"prove_xss", "prove_callback", "nuclei", "msf_exec", "job_start", "exploit_attempt", "os_exec",
		"recon_probe", "recon_ports", "recon_map":
		return true
	default:
		return strings.HasPrefix(name, "mcp__")
	}
}

func (t *Tools) networkFailure() string {
	s := t.shared()
	s.netFailureMu.Lock()
	defer s.netFailureMu.Unlock()
	return s.netFailure
}

func (t *Tools) rememberNetworkFailure(out string) {
	s := t.shared()
	s.netFailureMu.Lock()
	if s.netFailure == "" {
		s.netFailure = strings.TrimSpace(out)
	}
	s.netFailureMu.Unlock()
}

// scopeBlocked: what the model sees when a call names a target outside the scope.
func (t *Tools) scopeBlocked(in string, err error) Result {
	sc := t.CurrentScope()
	return Result{Input: in, Blocked: err.Error(),
		Out: fmt.Sprintf("(not run: blocked by scope: %v. Allowed targets: %s)", err, sc)}
}

// allowed asks the user (t.Ask) about a call that passed its checks; false comes with the result the model sees.
func (t *Tools) allowed(ctx context.Context, name, in string) (Result, bool) {
	if t.Plan && !t.ReadOnly(name, in) {
		return Result{Input: in, Blocked: "plan mode", Out: "(not run: plan mode: only looking. Put this step in the plan or report. What works: read, grep, glob, GET requests, and shell commands made of ls, cat, head, tail, grep, find, file, stat, strings, jq and the like, without > or $().)"}, false
	}
	if t.Ask != nil && !t.Ask(ctx, name, in) {
		return Result{Input: in, Blocked: "the user declined", Out: "(not run: the user declined)"}, false
	}
	return Result{}, true
}

// box is the jail wired to the policy (/scope can change it between calls); the
// netjail reads the scope it reaches from the policy at command build time.
func (t *Tools) box() Box {
	b := t.Box
	b.Policy = t.Policy()
	b.snap, b.snapSet = scope.Scope{}, false
	t.shared().sentMu.Lock()
	b.Names = slices.Clone(t.shared().hosts)
	slow := t.shared().slow
	t.shared().sentMu.Unlock()
	if t.Extra != nil {
		b.Headers, b.Rate = t.Extra.Headers, t.Extra.Rate
	}
	if n := int(time.Second / max(slow, 1)); slow > 0 && (b.Rate == 0 || n < b.Rate) {
		b.Rate = max(n, 1)
	}
	if t.Extra != nil && t.Extra.Caido != nil {
		b.Deny = t.Extra.Caido.LocalPort()
	}
	return b
}

const maxHosts = 300 // names the jail is told about

// see remembers names under the scope's *.domains, so that later commands can reach them.
func (t *Tools) see(out string) {
	names := t.CurrentScope().NamesIn(out)
	if len(names) == 0 {
		return
	}
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	for _, n := range names {
		if !slices.Contains(s.hosts, n) {
			s.hosts = append(s.hosts, n)
		}
	}
	s.hosts = s.hosts[max(0, len(s.hosts)-maxHosts):]
}

var retryRE = regexp.MustCompile(`(?im)^retry-after:[ \t]*(\d{1,6})[ \t]*\r?$`)

// tooFast: the target answered 429, so nothing goes out until the time it names, or 5 s. Half a minute at most: a hunt
// shouldn't stand still for an hour, and the answer tells the model.
func (t *Tools) tooFast(out string) bool {
	if status(out) != "429" {
		return false
	}
	wait := 5 * time.Second
	head, _, _ := strings.Cut(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n")
	if m := retryRE.FindStringSubmatch(head); m != nil {
		n, _ := strconv.Atoi(m[1])
		wait = min(time.Duration(n)*time.Second, 30*time.Second)
	}
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	if until := time.Now().Add(wait); s.next.Before(until) {
		s.next = until
		s.slow = min(max(2*s.slow, 250*time.Millisecond), slowest) // and slower from here on
	}
	return true
}

// pace waits until the next request may go: at the program's rate, and not before a target that said 429 allows it.
func (t *Tools) pace(ctx context.Context) {
	step := time.Duration(0)
	if t.Extra != nil && t.Extra.Rate > 0 {
		step = time.Second / time.Duration(t.Extra.Rate)
	}
	s := t.shared()
	s.sentMu.Lock()
	step = max(step, s.slow)
	at := s.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	s.next = at.Add(step)
	s.sentMu.Unlock()
	select {
	case <-time.After(time.Until(at)):
	case <-ctx.Done():
	}
}

// run asks first (after the scope check passed), then runs argv in the jail.
func (t *Tools) run(ctx context.Context, name, in string, argv ...string) Result {
	return t.runIn(ctx, t.box(), name, in, nil, argv...)
}

// runIn runs argv in the jail behind the gate: check (nil = no target check) is
// evaluated against the scope current at start, inside Policy.Start, so a scope
// narrowed after planning still denies the run; a scope change while it runs
// cancels its context and kills the command.
func (t *Tools) runIn(ctx context.Context, b Box, name, in string, check func(scope.Scope) error, argv ...string) Result {
	if r, ok := t.allowed(ctx, name, in); !ok {
		return r
	}
	if name == "http_request" {
		t.pace(ctx)
	}
	start := time.Now()
	whole := b.Whole
	b.Whole = func(out string) {
		t.see(out)
		if name == "http_request" {
			t.tooFast(out)
		}
		if whole != nil {
			whole(out)
		}
	}
	rctx := ctx
	end := func() string { return "" }
	if name == "run_shell" && b.Net {
		rctx, end = t.watch(ctx, in)
	}
	job := t.executeBox(rctx, b, name, in, check, argv...)
	why := end()
	out, code := job.Output, job.ExitCode
	if why != "" {
		out += "\n\n[osm] Ended early: " + why
	}
	if b.Whole != nil {
		b.Whole(job.FullOutput)
	}
	if job.State == execution.Blocked {
		if job.Blocked != "OSM sandbox unavailable" && job.Blocked != "OSM network sandbox unavailable" {
			if job.Blocked == "network job has no active scope" || job.Blocked == "network job has no scope policy" {
				return Result{Out: "[BLOCKED] " + job.Blocked, Input: in, Blocked: job.Blocked, Exit: code, Took: time.Since(start), ExecutionID: job.JobID}
			}
			return t.scopeBlocked(in, errors.New(job.Blocked))
		}
		if strings.Contains(out, "network sandbox:") || job.Blocked == "OSM network sandbox unavailable" {
			t.rememberNetworkFailure(out)
			return Result{Out: "[BLOCKED] OSM sandbox unavailable: " + strings.TrimSpace(out), Input: in, Blocked: "OSM network sandbox unavailable", Exit: code, Took: time.Since(start), ExecutionID: job.JobID}
		}
		return Result{Out: "[BLOCKED] OSM sandbox unavailable: " + strings.TrimSpace(out), Input: in, Blocked: "OSM sandbox unavailable", Exit: code, Took: time.Since(start), ExecutionID: job.JobID}
	}
	if job.State == execution.Cancelled {
		out := "(not run: " + job.Error + ")"
		if why != "" {
			out += "\n[osm] Ended early: " + why
		}
		return Result{Out: out, Input: in, Blocked: job.Error, Exit: code, Took: time.Since(start), ExecutionID: job.JobID}
	}
	if job.TimedOut || strings.Contains(out, "(command timed out after") {
		return Result{Out: out, Input: in, Ran: true, Exit: code, Took: time.Since(start), TimedOut: true, ExecutionID: job.JobID}
	}
	if job.Error != "" && code < 0 {
		return Result{Out: "[BLOCKED] OSM sandbox unavailable: " + strings.TrimSpace(job.Error), Input: in, Blocked: "OSM sandbox unavailable", Exit: code, Took: time.Since(start), ExecutionID: job.JobID}
	}
	// Compress verbose scanner output to reduce token consumption.
	// The full output is already preserved in the spill file via Box.Limit.
	out = compressToolOutput(name, out)
	return Result{Out: out, Input: in, Ran: true, Exit: code, Took: time.Since(start), ExecutionID: job.JobID}
}
