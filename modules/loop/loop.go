package loop

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/hooks"
	"caesar-osm/modules/intel"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
	"caesar-osm/modules/webresearch"
)

func Text(w io.Writer) func(Event) {
	return func(ev Event) {
		var s string
		switch ev.Kind {
		case "step":
			s = fmt.Sprintf("[step %d] %d+%d tokens", ev.Step, ev.Prompt, ev.Gen)
		case "tool":
			s = fmt.Sprintf("[%s] %s\n  -> %.300s", ev.Tool, ev.Args, ev.Out)
		case "answer":
			s = "[answer] " + ev.Text
		case "verdict":
			if v := ev.Verdict; v.OK {
				s = fmt.Sprintf("[gate] accepted %s (proof %s)", v.Claim, v.ExecID)
			} else {
				s = fmt.Sprintf("[gate] rejected %s: %s", v.Claim, v.Reason)
			}
		default:
			s = ev.Text
		}
		fmt.Fprintln(w, Clean(s))
	}
}

type Config struct {
	Named       bool                              // the task names the flag format, so the model's wrapper is kept
	MaxSteps    int                               // model turns with tool calls per attempt (push-backs and refused repeats don't count)
	Attempts    int                               // fresh attempts when one ends without an accepted flag
	Ctx         int                               // the model server's context window, in tokens
	Effort      string                            // off|low|medium|high|xhigh; "" = high
	Reply       int                               // tokens allowed per reply; 0 = 2048, what the 1.7B was trained with
	Log         func(Event)                       // progress for people; nil = quiet
	Live        func(c tools.Call) io.WriteCloser // a jailed command's output while it runs (closed when it ends); nil = none
	Delegate    bool                              // offer the delegate tool: a helper with its own context runs a sub-task (the chat)
	Agents      []tools.Agent                     // the kinds of helper delegate offers
	Models      map[string]HelperModel            // by the name a kind gives
	AtOnce      int                               // helpers working at the same time; 0 = 4
	Inbox       func() []string                   // what the user typed since the last step, for the model to see now; nil = none
	Helper      bool                              // a helper: told when its limits are near, so that it reports in time
	NoFlagCheck bool                              // not a flag job (a chat message about something else): no push-back, only found flags reported
	AttackPath  AttackPathConfig                  // attack-path planner settings (decision guidance; analysis-only)
	Reviewer    ReviewerConfig                    // independent reviewer-role configuration (ADR-6)
}

// Event is one piece of progress. Kind: step (a model reply: Step, Prompt, Gen tokens, TPS), tool (Tool, Args as the model
// sent them, Out as the model saw it), answer (Text), user (Text: what the user added), verdict (Verdict), note (Text, prefixed "[agent] ", ...).
// Args, Out and Text are untrusted: clean them (Clean) before printing.
type Event struct {
	Kind              string
	Step, Prompt, Gen int
	TPS               float64
	Tool, Args, Out   string
	Result            tools.Result // tool: how the call went (Ran, Exit, Took)
	Text              string
	Verdict           evidence.Verdict
	Sub               int // the helper it comes from, 0 = the main agent
}

type Engine struct {
	Answer         string // the last attempt's final reply
	Model          *model.Client
	Gateway        model.Gateway       // role-based LLM provider gateway (planner/executor/reviewer)
	Usage          *model.UsageTracker // per-role token & call tracking
	Tools          *tools.Tools
	State          *blackboard.State
	Audit          *audit.Log
	EventSink      events.Sink // optional canonical structured event stream
	Sup            Supervisor
	Hooks          hooks.Hooks // the user's scripts around each call
	Planner        RuntimePlanner
	CoverageMatrix *coverage.Matrix                                    // 2.0 coverage matrix
	Graph          *attackgraph.Graph                                  // 2.0 queryable asset & exploration graph
	ContextBuilder ContextBuilder                                      // 2.0 priority-ordered context builder
	Intel          *intel.Manager                                      // persistent memory, domain workspaces & local learning
	Domain         string                                              // active engagement domain for Intel reporting
	FlagTarget     string                                              // local challenge directory/path: what flag proof must reference
	OnVerified     func(claim, execInput, execArgs, execOutput string) // optional verified-lesson hook
	Cfg            Config

	// Learned from provider 413/429 responses with an explicit per-minute token limit.
	tpmMu         sync.Mutex
	tpmLimit      int
	rpmLimit      int // learned requests-per-minute cap, paced between requests
	tpmRetryAfter time.Duration
	win           rateWindow // spend inside the current provider per-minute window

	supMu    sync.Mutex
	crewMu   sync.Mutex // protects crew and helper fields
	crew     []*helper  // the conversation's helpers, id = index+1; only the turn's goroutine adds
	slots    chan struct{}
	logMu    sync.Mutex     // helpers report progress too: one event at a time
	failures *FailureMemory // structured failure memory, persists across attempts and compaction

	apMu         sync.Mutex // guards the cached attack-path prompt section
	apCache      attackPathCache
	intelMu      sync.Mutex // guards the cached engagement context section
	intelTk      string
	intelTx      string
	schemaMu     sync.Mutex // guards the phase-filtered tool schema cache
	schemaKey    string
	schemaCached json.RawMessage
	exploitSeen  bool       // an exploitation-family tool ran: recon schema phase over
	snapShrink   bool       // an overflow retry wants the smallest sound snapshot
	graphMu      sync.Mutex // guards incremental graph/planner sync counters
	graphDone    graphProgress
	plannerKey   string
	plannerSnap  AttackPathSnapshot
	plannerOK    bool
	plannerAlign func(tool, args, input string) AttackPathAlignment
}

// attackPathCache remembers the last rendered attack-path section keyed by the
// graph shape, so an unchanged planner result is not re-injected each attempt.
type attackPathCache struct{ key, text string }

// graphProgress remembers how much of the blackboard the attack graph already
// holds, so syncing adds only what is new instead of replaying every asset and
// execution on every tool call.
type graphProgress struct{ assets, execs, findings int }

// overflowRE is kept for tests and callers that classify raw provider text; the
// loop itself uses model.PromptReductionNeeded, which never treats a per-minute
// rate limit as a context overflow.
var overflowRE = regexp.MustCompile(`(?i)HTTP 413|request too large|context[ _](size|length|window|limit)|too long|too many tokens`)

func rejectedUnknownTool(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "not in request.tools") &&
		(strings.Contains(s, "attempted to call tool") || strings.Contains(s, "tool call validation failed"))
}

const (
	replyRoom    = 2048  // tokens kept free for the reply (= max new tokens)
	summaryChars = 4000  // state summary size when it replaces old history
	clearAt      = 32000 // tokens: past this (or half the window) old tool output is cleared
	// keepOutputs: newest tool outputs kept whole in the conversation when
	// trimming. Older outputs are not lost: the blackboard keeps every
	// execution record, the rendered per-turn context summarizes them, and the
	// Box spill files retain the complete raw output for later retrieval.
	keepOutputs = 2
	huntSteps   = 10  // left when a hunt hears what is open, if it hasn't wanted to end before
	huntCalls   = 5   // requests with test accounts that make a turn a hunt
	clearHead   = 200 // chars a cleared output keeps from its start
	replyFloor  = 512 // least completion allowance once a TPM limit is learned
)

// estTokens estimates prompt tokens for a run of messages using the same
// 4-chars-per-token approximation the context builder applies, so compaction
// triggers on the actual token budget instead of an arbitrary char threshold.
func estTokens(msgs []model.Msg) int { return charsTokens(chars(msgs)) }

// charsTokens converts a character count to a conservative token estimate.
func charsTokens(n int) int { return (n + 3) / 4 }

// SetFailureMemory installs a session-shared failure memory on the engine and
// wires it into a default supervisor that has none, so failure records survive
// engine rebuilds (provider switches) within one Blackboard session (W5 fix).
func (e *Engine) SetFailureMemory(m *FailureMemory) {
	if e == nil || m == nil {
		return
	}
	e.supMu.Lock()
	defer e.supMu.Unlock()
	e.failures = m
	if ds, ok := e.Sup.(*DefaultSupervisor); ok && ds != nil && ds.Failures == nil {
		ds.Failures = m
	}
}

// SharedFailureMemory exposes the engine's failure-memory identity so callers
// can verify state handoff across engine rebuilds.
func (e *Engine) SharedFailureMemory() *FailureMemory {
	if e == nil {
		return nil
	}
	e.supMu.Lock()
	defer e.supMu.Unlock()
	return e.failures
}

// SetSnapShrink forces the overflow-shrink flag (tests and overflow control).
func (e *Engine) SetSnapShrink(v bool) {
	e.schemaMu.Lock()
	e.snapShrink = v
	e.schemaMu.Unlock()
}

// SnapShrinkSet reports the overflow-shrink flag.
func (e *Engine) SnapShrinkSet() bool {
	e.schemaMu.Lock()
	defer e.schemaMu.Unlock()
	return e.snapShrink
}

// ResetAttemptState clears per-attempt engine flags — currently the sticky
// overflow-shrink marker — so a fresh attempt starts with the full context
// window instead of a leftover smallest-snapshot budget (W7 fix).
func (e *Engine) ResetAttemptState() {
	e.SetSnapShrink(false)
}

func (e *Engine) sup() Supervisor {
	e.supMu.Lock()
	defer e.supMu.Unlock()
	if e.Sup == nil {
		e.Sup = &DefaultSupervisor{}
	}
	if ds, ok := e.Sup.(*DefaultSupervisor); ok {
		if ds.Memory == nil && e.Intel != nil {
			ds.Memory = e.Intel.Memory()
		}
		if ds.Domain == "" {
			ds.Domain = e.intelDomain()
		}
		// Wire failure memory lazily on first access so it is available across
		// NewAttempt() resets. The Engine owns the FailureMemory lifetime.
		if ds.Failures == nil {
			if e.failures == nil {
				e.failures = NewFailureMemory()
			}
			ds.Failures = e.failures
		}
	}
	return e.Sup
}

func (e *Engine) auditWrite(kind string, fields map[string]any) error {
	if e.Audit == nil {
		return nil
	}
	return e.Audit.Write(kind, fields)
}

func (e *Engine) auditKilled() bool {
	return e.Audit != nil && e.Audit.Killed()
}

func (e *Engine) auditWatch(ctx context.Context) (context.Context, context.CancelFunc) {
	if e.Audit == nil {
		return ctx, func() {}
	}
	return e.Audit.Watch(ctx)
}

func (e *Engine) emit(ev Event) {
	e.logMu.Lock()
	defer e.logMu.Unlock()
	if e.Cfg.Log != nil {
		e.Cfg.Log(ev)
	}
	if e.EventSink != nil {
		e.EventSink.Emit(ToCanonicalEvent("", "", ev))
	}
}

func (e *Engine) note(format string, a ...any) {
	e.emit(Event{Kind: "note", Text: fmt.Sprintf(format, a...)})
}

func (e *Engine) reply() int { return cmp.Or(e.Cfg.Reply, replyRoom) }

func (e *Engine) SetRateLimit(limit int, wait time.Duration) {
	if e == nil || limit <= 0 && wait <= 0 {
		return
	}
	e.tpmMu.Lock()
	defer e.tpmMu.Unlock()
	if limit > 0 {
		e.tpmLimit = limit
	}
	if wait > 0 {
		e.tpmRetryAfter = wait
	}
}

func (e *Engine) rateLimit() (int, time.Duration) {
	if e == nil {
		return 0, 0
	}
	e.tpmMu.Lock()
	defer e.tpmMu.Unlock()
	return e.tpmLimit, e.tpmRetryAfter
}

// providerWindow is the provider's per-minute window length; a var so tests shrink it.
var providerWindow = time.Minute

// rateWindow is one provider per-minute window of spend: tokens and requests.
type rateWindow struct {
	start    time.Time
	tokens   int
	requests int
}

// SetRPMLimit records a requests-per-minute cap learned from a provider 429.
func (e *Engine) SetRPMLimit(limit int) {
	if e == nil || limit <= 0 {
		return
	}
	e.tpmMu.Lock()
	defer e.tpmMu.Unlock()
	e.rpmLimit = limit
}

func (e *Engine) rollWindowLocked(now time.Time) {
	if e.win.start.IsZero() || now.Sub(e.win.start) >= providerWindow {
		e.win = rateWindow{start: now}
	}
}

// markRequest counts one model request against the current provider window;
// 429 answers count on the provider's side too, so attempts are counted before sending.
func (e *Engine) markRequest() {
	e.tpmMu.Lock()
	defer e.tpmMu.Unlock()
	e.rollWindowLocked(time.Now())
	e.win.requests++
}

// markTokens adds a completed request's reported token spend to the window.
func (e *Engine) markTokens(n int) {
	if n <= 0 {
		return
	}
	e.tpmMu.Lock()
	defer e.tpmMu.Unlock()
	e.rollWindowLocked(time.Now())
	e.win.tokens += n
}

// paceWait returns how long to wait before the next request so it fits the
// learned per-minute token and request budgets, instead of burning a 429 on it.
func (e *Engine) paceWait(estTokens int) time.Duration {
	if e == nil {
		return 0
	}
	e.tpmMu.Lock()
	defer e.tpmMu.Unlock()
	now := time.Now()
	e.rollWindowLocked(now)
	var wait time.Duration
	if e.rpmLimit > 0 && e.win.requests >= e.rpmLimit {
		wait = e.win.start.Add(providerWindow).Sub(now)
	}
	if e.tpmLimit > 0 && e.win.tokens+max(estTokens, 0) >= e.tpmLimit {
		if w := e.win.start.Add(providerWindow).Sub(now); w > wait {
			wait = w
		}
	}
	return max(0, min(wait, providerWindow))
}

func (e *Engine) params() model.Params {
	// Start with the configured reply budget (Cfg.Reply) as the ceiling, then
	// further constrain by the executor provider's known MaxOutputTokens and by
	// any learned TPM limit.
	maxOut := e.reply()
	if e.Gateway != nil {
		if p := e.Gateway.For(model.RoleExecutor); p != nil {
			if m := p.Capabilities().MaxOutputTokens; m > 0 && m < maxOut {
				maxOut = m
			}
		}
	}
	p := model.Params{Temperature: 0.7, TopP: 0.8, TopK: 20, MaxTokens: maxOut, Effort: e.Cfg.Effort, Operation: "investigation"}
	if limit, _ := e.rateLimit(); limit > 0 {
		// A learned per-minute token budget caps the completion allowance so a
		// request can fit the window, but never below a working floor: a floor of
		// a few hundred tokens only produces truncated replies and wasted retry
		// steps. The cap also never reserves more than the budget itself.
		cap := limit / 2
		if cap > p.MaxTokens {
			cap = p.MaxTokens
		}
		floor := replyFloor
		if limit < 2*floor {
			floor = max(256, limit-256)
		}
		if cap < floor {
			cap = floor
		}
		if headroom := max(256, limit-256); cap > headroom {
			cap = headroom
		}
		p.MaxTokens = cap
	}
	if eff, _ := model.NormalizeEffort(p.Effort); eff != "" && eff != "off" {
		p.Temperature, p.TopP = 0.6, 0.95
	}
	return p
}

// AttackPathSnapshot returns the current planner snapshot from the runtime.
// On planner error it returns an empty disabled/error snapshot and false; callers
// must not treat this as a reusable cached graph. The result is memoized against
// the blackboard version between calls.
func (e *Engine) AttackPathSnapshot() (AttackPathSnapshot, bool) {
	return e.cachedPlannerSnapshot()
}

// LastAttackPathSnapshot returns the last planner snapshot observed by the engine.
func (e *Engine) LastAttackPathSnapshot() (AttackPathSnapshot, bool) {
	return e.cachedPlannerSnapshot()
}

func (e *Engine) webResearchContext() string {
	if e == nil || e.Tools == nil || e.Tools.Extra == nil || strings.TrimSpace(e.Tools.Extra.RunDir) == "" {
		return ""
	}
	store := webresearch.NewStore(e.Tools.Extra.RunDir)
	corrs, err := store.LoadCorrelations()
	if err != nil || len(corrs) == 0 {
		return ""
	}
	findings := []webresearch.Finding{}
	b, err := store.ReadArtifact(store.Dir + "/findings.jsonl")
	if err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var f webresearch.Finding
			if json.Unmarshal([]byte(line), &f) == nil {
				findings = append(findings, f)
			}
		}
	}
	return webresearch.SummarizeForPrompt(corrs, findings, 5)
}

// reconResearchContext builds a research prompt from recon-discovered assets
// that have technology information but haven't been researched yet. The list is
// ranked and capped: a target with tens of thousands of hosts must not turn
// this section into the whole prompt.
func (e *Engine) reconResearchContext() string {
	if e.Tools == nil || e.Tools.Extra == nil || e.Tools.Extra.Recon == nil {
		return ""
	}
	assets := e.Tools.Extra.Recon.ResearchAssets()
	if len(assets) == 0 {
		return ""
	}
	if len(assets) > researchAssetsShown {
		assets = assets[:researchAssetsShown]
	}
	var b strings.Builder
	b.WriteString("[Recon research] These assets were discovered during recon and may need technology research:\n")
	for _, a := range assets {
		b.WriteString("  - " + a + "\n")
	}
	b.WriteString("Research the technologies running on these assets and their known vulnerabilities before testing.\n")
	return b.String()
}

// researchAssetsShown caps the recon research section of the prompt.
const researchAssetsShown = 8

// attackPathContext builds a deterministic attack-path summary from current blackboard state.
// It is analysis-only: no tool execution, no scope bypass, no evidence invention. The summary is
// cached against the blackboard version so an unchanged graph is not re-rendered into every
// attempt's prompt.
func (e *Engine) attackPathContext() string {
	snap, ok := e.AttackPathSnapshot()
	if !ok || !snap.Enabled || len(snap.Results) == 0 {
		return ""
	}
	key := fmt.Sprintf("%d/%d/%d", snap.GraphNodes, snap.GraphEdges, len(snap.Results))
	e.apMu.Lock()
	cached := e.apCache
	e.apMu.Unlock()
	if cached.key == key {
		return cached.text
	}
	text := e.renderAttackPath(snap)
	e.apMu.Lock()
	e.apCache = attackPathCache{key: key, text: text}
	e.apMu.Unlock()
	return text
}

func (e *Engine) renderAttackPath(snap AttackPathSnapshot) string {
	results := snap.Results
	if len(results) > 3 {
		results = results[:3]
	}
	var b strings.Builder
	b.WriteString("[Attack-path analysis (engine-generated, evidence-proven)]\n")
	fmt.Fprintf(&b, "Graph: %d nodes, %d edges. Discovered paths: %d (showing top %d).\n", snap.GraphNodes, snap.GraphEdges, snap.Discovered, len(results))
	b.WriteString("Guidance only: use this to prioritize next actions. Do not treat inferred evidence as confirmed. Do not bypass scope/evidence/safety checks.\n")
	for i := range results {
		r := results[i]
		fmt.Fprintf(&b, "\nPath %d: %s\n", i+1, r.Summary)
		fmt.Fprintf(&b, "Recommendation: %s (score %.2f, valid=%v)\n", r.Reviewer.Recommendation, r.Score, r.Valid)
		if len(r.LLMContext.PathNodes) > 0 {
			fmt.Fprintf(&b, "Nodes: %s\n", strings.Join(r.LLMContext.PathNodes, " -> "))
		}
		if len(r.LLMContext.OpenPrerequisites) > 0 {
			fmt.Fprintf(&b, "Open prerequisites: %s\n", strings.Join(r.LLMContext.OpenPrerequisites, "; "))
		}
	}
	b.WriteString("\nWARNING: Do not invent graph edges, evidence, or tool output. The evidence gate is authoritative.\n")
	return b.String()
}

// Run works the task until a flag passes the gate, the attempts run out, a cap or the kill switch stops it, or
// ctx is cancelled. Status: solved | unsolved | killed | error. The state is saved after every step.
func (e *Engine) Run(ctx context.Context) (string, error) {
	st := e.State
	stSnap := st.Snapshot()
	_ = e.auditWrite("start", map[string]any{"task": stSnap.Task, "scope": stSnap.Scope, "assets": stSnap.Assets, "attempt": stSnap.Attempt})
	resumed := len(stSnap.Execs) > 0
	for {
		answer, stop, err := e.attempt(ctx, resumed)
		resumed = false
		if err != nil {
			_, _ = e.finish("error", err.Error())
			return "error", err
		}
		e.Answer = answer
		proven := slices.ContainsFunc(st.Findings(), func(v evidence.Verdict) bool { return v.OK })
		if stop == "killed" {
			return e.finish("killed", "kill switch or interrupt")
		}
		if e.Gate(answer, st.Task()) || (proven && e.Cfg.NoFlagCheck) {
			return e.finish("solved", "")
		}
		if stop != "" || st.Attempt() >= e.Cfg.Attempts {
			return e.finish("unsolved", stop)
		}
		// Non-flag web runs get a follow-up attempt only when there are open
		// coverage cells or hypotheses: a completed investigation that
		// legitimately found nothing must not rerun from scratch.
		if e.Cfg.NoFlagCheck && e.CoverageMatrix != nil &&
			(len(st.Execs()) == 0 || e.openCoverageWork() == "" && !e.hasOpenHypothesis()) {
			return e.finish("unsolved", stop)
		}
		st.SetAttempt(st.Attempt() + 1)
		e.sup().NewAttempt()
		e.ResetAttemptState()
		e.note("[agent] no accepted flag: fresh attempt %d/%d", st.Attempt(), e.Cfg.Attempts)
	}
}

func (e *Engine) intelDomain() string {
	if e == nil || e.Intel == nil {
		return ""
	}
	if d := strings.TrimSpace(e.Domain); d != "" {
		return d
	}
	if e.State != nil {
		if assets := e.State.Assets(); len(assets) > 0 && strings.TrimSpace(assets[0]) != "" {
			return strings.TrimSpace(assets[0])
		}
		if sc := strings.TrimSpace(e.State.Scope()); sc != "" {
			return strings.Split(sc, ",")[0]
		}
	}
	return ""
}

func (e *Engine) finish(status, reason string) (string, error) {
	e.State.SetStatus(status)
	if dom := e.intelDomain(); dom != "" {
		_ = e.Intel.ExtractLessons(dom)
	}
	_ = e.auditWrite("end", map[string]any{"status": status, "reason": reason})
	e.note("[agent] %s %s", status, cleanReason(reason))
	return status, e.State.Save()
}

// cleanReason strips raw provider JSON and organization identifiers from
// user-facing failure notes; the full reason stays in the audit log.
func cleanReason(s string) string {
	if idx := strings.Index(s, "{"); idx >= 0 && strings.Contains(strings.ToLower(s), `"error"`) {
		s = strings.TrimSpace(s[:idx])
	}
	if i := strings.Index(s, " in organization `"); i >= 0 {
		if j := strings.Index(s[i:], " on "); j >= 0 {
			s = s[:i] + s[i+j:]
		} else {
			s = s[:i]
		}
	}
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// flagName: HTB{...}, picoCTF{...}, flag{...}: what counts as a flag where nobody spoke of one.
var flagName = regexp.MustCompile(`^([A-Z0-9_]+|(?i:\w*(flag|ctf)\w*))\{`)

// technicalClaimRE extracts verifiable technical claims from the model's answer.
// Web/SPA/Firebase findings use different vocabulary than classic CTF exploits,
// so those claim families are included here rather than skipped by the gate.
var technicalClaimRE = regexp.MustCompile(`(?i)\b(port\s+\d+|CVE-\d{4}-\d{4,}|sql\s+injection|xss|command\s+injection|rce|auth\s+bypass|xxe|path\s+traversal|etc/passwd|/etc/shadow|remote\s+code\s+execution|firestore\s+(?:security\s+)?rules|firebase\s+(?:config|api\s*key|misconfiguration|rules)|exposed\s+(?:api\s*key|secret|token|credential)|api\s*key\s*(?:leak|leaked|exposure|exposed)|hardcoded\s+(?:secret|key|token|credential)|client[- ]side\s+(?:auth|authorization|filtering|guard|check)\s*bypass|localstorage|sessionstorage|idor|insecure\s+direct\s+object\s+reference|open\s+(?:read|write)\s+(?:access|rule)|missing\s+(?:auth|authorization|access\s+control)|broken\s+access\s+control|privilege\s+escalation|csrf|open\s+redirect|feature\s+flag\s+tamper|cross[- ]origin\s+worker)\b`)

// extractTechnicalClaims finds non-flag technical assertions in the answer that can be
// verified against logged tool output.
func extractTechnicalClaims(answer, exclude string) []string {
	var claims []string
	seen := map[string]bool{}
	for _, m := range technicalClaimRE.FindAllString(answer, -1) {
		claim := strings.ToLower(strings.TrimSpace(m))
		if seen[claim] {
			continue
		}
		seen[claim] = true
		if exclude != "" && strings.Contains(strings.ToLower(exclude), claim) {
			continue
		}
		claims = append(claims, claim)
	}
	return claims
}

// Gate checks every flag in answer against the logged tool outputs (exclude: text the user gave, whose example
// flags are not finds), records every verdict, accepted or not (with NoFlagCheck only accepted ones), and reports
// whether one passed. Non-flag technical claims are also verified via VerifyClaims.
func (e *Engine) Gate(answer, exclude string) bool {
	ok := false
	for _, v := range evidence.VerifyFlags(answer, exclude, e.State.Obs(), e.Cfg.Named, e.flagChallenge()) {
		if e.Cfg.NoFlagCheck && !flagName.MatchString(v.Claim) {
			continue
		}
		if v.OK || !e.Cfg.NoFlagCheck {
			v = e.record(v)
		}
		ok = ok || v.OK
	}
	seenInCI := func(text, claim string) bool {
		return evidence.SeenIn(strings.ToLower(text), strings.ToLower(claim))
	}
	for _, v := range evidence.VerifyClaims(extractTechnicalClaims(answer, exclude), e.State.Obs(), seenInCI) {
		e.record(v)
	}
	return ok
}

// flagChallenge returns the local challenge location flag proof must reference:
// the CTF work directory when set, else scope, first asset, or engagement domain.
func (e *Engine) flagChallenge() string {
	if e == nil {
		return ""
	}
	if t := strings.TrimSpace(e.FlagTarget); t != "" {
		return t
	}
	if e.State != nil {
		if sc := strings.TrimSpace(e.State.Scope()); sc != "" {
			return sc
		}
		if a := e.State.Assets(); len(a) > 0 && strings.TrimSpace(a[0]) != "" {
			return strings.TrimSpace(a[0])
		}
	}
	return strings.TrimSpace(e.Domain)
}

// flagShaped reports whether a claim is a flag claim.
func flagShaped(claim string) bool {
	return len(evidence.Flags(claim)) > 0
}

// flagClaimCorroborated upholds a flag verdict that lacked reviewer concurrence
// only when it is independently corroborated: either at least two eligible
// challenge-derived observations printed the flag, or the proving execution is
// a direct (non-script) run whose output printed it.
func (e *Engine) flagClaimCorroborated(v evidence.Verdict) bool {
	if e == nil || e.State == nil {
		return false
	}
	hits := 0
	for _, o := range evidence.FlagProofObs(e.State.Obs(), e.flagChallenge()) {
		if evidence.PrintedPresent(o.Out, v.Claim) {
			hits++
		}
	}
	if hits == 0 {
		return false
	}
	if hits >= 2 {
		return true
	}
	for _, x := range e.State.Execs() {
		if x.ID == v.ExecID {
			return !strings.Contains(strings.ToLower(x.Tool), "script")
		}
	}
	return false
}

func (e *Engine) record(v evidence.Verdict) evidence.Verdict {
	if e == nil || e.State == nil {
		return v
	}
	if v.OK && v.ExecID != "" && v.Source != "evidence_gate+reviewer" {
		decision := e.ReviewClaim(context.Background(), v.Claim, []string{v.ExecID}, "", v.Confidence)
		v.CorrelationID = decision.CorrelationID
		v.CandidateStatus = decision.CandidateStatus
		switch decision.Status {
		case "concurred":
			v.Source = "evidence_gate+reviewer"
			v.Status = "reviewer_concurred"
		case "unreviewed":
			// A missing reviewer provider leaves evidence verification authoritative.
		default:
			v.OK = false
			v.Status = "reviewer_" + decision.Status
			v.Reason = "reviewer " + decision.Status + ": " + decision.Reason
		}
	}
	// Flag claims fail closed without reviewer concurrence: an unreviewed or
	// ambiguous reviewer decision must be backed by independent challenge-derived
	// corroboration before the run may end solved on that flag.
	if v.OK && v.Source != "evidence_gate+reviewer" && flagShaped(v.Claim) && !e.flagClaimCorroborated(v) {
		v.OK = false
		v.Status = "needs_human_review"
		v.CandidateStatus = "needs_human_review"
		v.Reason = "flag claim lacks reviewer concurrence and independent challenge-derived corroboration"
	}
	if v.CorrelationID == "" {
		v.CorrelationID = candidateCorrelationID(v.Claim, e.State.Scope())
	}
	if v.CandidateStatus == "" {
		if v.OK {
			v.CandidateStatus = "validated"
		} else {
			v.CandidateStatus = "rejected"
		}
	}
	e.State.Find(v)
	evidenceIDs := []string{}
	assetRef := e.State.Scope()
	serviceIdentity := ""
	if v.ExecID != "" {
		evidenceIDs = append(evidenceIDs, v.ExecID)
		for _, execution := range e.State.Execs() {
			if execution.ID == v.ExecID && execution.Target != "" {
				assetRef = execution.Target
				serviceIdentity = execution.Tool
				break
			}
		}
	}
	e.State.UpsertHypothesis(blackboard.HypothesisRecord{
		ID: v.CorrelationID, CorrelationID: v.CorrelationID, AssetRef: assetRef, ServiceIdentity: serviceIdentity,
		DiscoverySource: "evidence_gate", Statement: v.Claim, Status: v.CandidateStatus,
		Reason: v.Reason, EvidenceIDs: evidenceIDs, LastChangedAt: time.Now().UTC(),
	})
	if v.ExecID != "" && e.Tools != nil {
		for _, recorded := range e.State.Execs() {
			if recorded.ID != v.ExecID || recorded.ExecutionID == "" {
				continue
			}
			if correlator, ok := e.Tools.ExecutionObserver.(interface {
				Correlate(jobID, correlationID string) error
			}); ok {
				if err := correlator.Correlate(recorded.ExecutionID, v.CorrelationID); err != nil {
					_ = e.auditWrite("correlation_link_failure", map[string]any{
						"correlation_id": v.CorrelationID, "exec_id": v.ExecID,
						"execution_job_id": recorded.ExecutionID, "reason": err.Error(),
					})
				}
			}
			break
		}
	}
	if dom := e.intelDomain(); dom != "" {
		if ws, err := e.Intel.Domain(dom, e.State.Scope()); err == nil {
			if v.OK && v.ExecID != "" {
				// Flag literals are never persisted into intel memory: extracted
				// lessons and memory context would echo an old challenge's flag
				// into later sessions' prompts. Store the capture kind instead.
				intelType, intelDesc := v.Claim, fmt.Sprintf("Verified claim %q via execution %s", v.Claim, v.ExecID)
				if flagShaped(v.Claim) {
					intelType, intelDesc = "flag-capture", "Verified flag capture via execution "+v.ExecID
				}
				_ = ws.AddConfirmedFinding(intel.ConfirmedFinding{
					VulnerabilityType: intelType,
					AffectedTarget:    dom,
					Description:       intelDesc,
					ReproductionSteps: []string{fmt.Sprintf("Review execution %s in tool-outputs/", v.ExecID)},
					EvidenceRefs:      []intel.EvidenceRef{{ExecID: v.ExecID, Summary: intelType}},
					Impact:            "Confirmed security finding",
					Confidence:        "high",
					ValidationStatus:  "confirmed",
				})
			} else if !v.OK {
				_ = ws.AddHypothesis(intel.Hypothesis{
					Target:    dom,
					Statement: v.Claim,
					Status:    "rejected",
					Reason:    v.Reason,
				})
			}
		}
	}
	if e.OnVerified != nil && v.OK && v.ExecID != "" {
		var input, args, output string
		for _, ex := range e.State.Execs() {
			if ex.ID == v.ExecID {
				input, args, output = ex.Input, ex.Args, ex.Out
				break
			}
		}
		if input != "" {
			e.OnVerified(v.Claim, input, args, output)
		}
	}
	_ = e.auditWrite("verdict", map[string]any{"claim": v.Claim, "correlation_id": v.CorrelationID, "candidate_status": v.CandidateStatus,
		"given": v.Given, "ok": v.OK, "exec_id": v.ExecID, "reason": v.Reason})
	e.emit(Event{Kind: "verdict", Verdict: v})
	e.SyncGraph()
	return v
}

// attempt runs one episode. answer: the final reply ("" if none). stop: "killed", a cap reason, or "".
