package main

import (
	"bufio"
	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/caido"
	"caesar-osm/modules/config"
	"caesar-osm/modules/intel"
	"caesar-osm/modules/intent"
	"caesar-osm/modules/loop"
	"caesar-osm/modules/model"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
	"context"
	"fmt"
	"golang.org/x/term"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func init() {
	intent.TargetExtractor = ExtractTargetsFromPrompt
}

const defaultTargetRequestRate = 10 // requests/packets per second when the engagement has no explicit rate.

func effectiveTargetRequestRate(configured int) int {
	if configured > 0 {
		return configured
	}
	return defaultTargetRequestRate
}

// App coordinates the OSM CLI, configuration, Blackboard sessions, and loop.Engine.
type App struct {
	cfg       config.Config
	cfgPath   string
	runsDir   string
	ui        *UI
	extraDirs []string // extra readable/writable dirs from --work-dir flags

	mu                  sync.Mutex
	sessionID           string
	sessionDir          string
	state               *blackboard.State
	audit               *audit.Log
	policy              *scope.Policy
	tools               *tools.Tools
	engine              *loop.Engine
	graph               *attackgraph.Graph
	reconMap            *recon.Map
	caidoCli            *caido.Client
	intelMgr            *intel.Manager
	usage               *model.UsageTracker
	usageMu             sync.Mutex
	usageLog            []model.UsageRecord
	rateLimitEvents     int
	msgs                []model.Msg
	chatMsgs            []model.Msg
	pendingScope        string
	effortOverride      string
	outputMode          OutputMode
	engines             *runtime.EngineRegistry
	activeGoal          string
	lastPrompt          string
	lastAnswer          string
	lastClip            string
	exportParent        string
	exportPending       bool
	planMode            bool
	activeCTF           bool
	ctfDir              string
	ctfKind             string
	sessionAllowedTools map[string]bool

	// failureMemory persists structured failure records keyed to the active
	// Blackboard session across provider switches and engine rebuilds (W5 fix).
	// A new engine inherits this instead of starting with an empty memory.
	failureMemory *loop.FailureMemory

	inboxMu sync.Mutex
	inbox   []string

	running     atomic.Bool
	interactive atomic.Bool
	confirming  atomic.Bool
	cancel      context.CancelFunc
	runDoneCh   chan struct{}

	confirmMu sync.Mutex
	promptMu  sync.Mutex
	lineCh    chan string
	readyCh   chan struct{}
}

// NewApp initializes an App from validated configuration.
func NewApp(cfg config.Config, cfgPath, runsDir string, ui *UI) *App {
	a := &App{
		cfg:        cfg,
		cfgPath:    cfgPath,
		runsDir:    runsDir,
		ui:         ui,
		outputMode: OutputNormal,
		engines:    newDefaultEngineRegistry(nil),
		usage:      model.NewUsageTracker(),
		lineCh:     make(chan string, 32),
		readyCh:    make(chan struct{}, 1),
	}
	if ui != nil {
		ui.suppressActivity = a.confirming.Load
	}
	return a
}

// recordUsage stores a bounded, sanitized per-request token sample.
func (a *App) recordUsage(r model.UsageRecord) {
	a.usageMu.Lock()
	defer a.usageMu.Unlock()
	const maxSamples = 200
	if len(a.usageLog) >= maxSamples {
		copy(a.usageLog, a.usageLog[1:])
		a.usageLog = a.usageLog[:maxSamples-1]
	}
	a.usageLog = append(a.usageLog, r)
	if r.RateLimited {
		a.rateLimitEvents++
	}
	if r.RateLimitLimit > 0 || r.RetryAfter > 0 {
		a.mu.Lock()
		eng := a.engine
		a.mu.Unlock()
		if eng != nil {
			if r.RateLimitKind == "rpm" {
				// A requests-per-minute cap is paced by request count, not tokens.
				eng.SetRPMLimit(r.RateLimitLimit)
				eng.SetRateLimit(0, r.RetryAfter)
			} else {
				eng.SetRateLimit(r.RateLimitLimit, r.RetryAfter)
			}
		}
	}
}

func (a *App) usageSamples() ([]model.UsageRecord, int) {
	a.usageMu.Lock()
	defer a.usageMu.Unlock()
	return append([]model.UsageRecord(nil), a.usageLog...), a.rateLimitEvents
}

// lastRateLimit returns the most recent provider rate limit seen in usage
// records: its value and unit ("tpm" or "rpm"), or zero values when none.
func (a *App) lastRateLimit() (limit int, kind string) {
	a.usageMu.Lock()
	defer a.usageMu.Unlock()
	for i := len(a.usageLog) - 1; i >= 0; i-- {
		if r := a.usageLog[i]; r.RateLimitLimit > 0 {
			return r.RateLimitLimit, r.RateLimitKind
		}
	}
	return 0, ""
}

// attachUsage wires token observability onto a provider without changing its behavior.
func attachUsage(p model.Provider, fn func(model.UsageRecord)) {
	switch v := p.(type) {
	case *model.ClientProvider:
		if v != nil && v.Client != nil {
			v.Client.OnUsage = fn
			// Callers (completeChat / loop.Turn) pace provider windows with visible
			// status; keep one client-level busy retry to avoid layered waits.
			if v.Client.MaxRetries <= 0 {
				v.Client.MaxRetries = 1
			}
		}
	case *model.FallbackProvider:
		if v != nil {
			attachUsage(v.Primary, fn)
			attachUsage(v.Secondary, fn)
		}
	}
}

func (a *App) attachGatewayUsage(gw model.Gateway) {
	rg, ok := gw.(*model.RoleGateway)
	if !ok || rg == nil {
		return
	}
	attachUsage(rg.Default, a.recordUsage)
	for _, p := range rg.Providers {
		attachUsage(p, a.recordUsage)
	}
}

// StartStdinReader reads lines from stdin on a single goroutine to avoid concurrent read races.
func (a *App) StartStdinReader(r *os.File) {
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			a.lineCh <- sc.Text()
		}
		close(a.lineCh)
	}()
}

// RunInteractive runs the normal-CLI conversational loop.
func (a *App) RunInteractive(ctx context.Context) int {
	a.interactive.Store(true)
	defer a.interactive.Store(false)
	a.showBanner()
	isTTY := term.IsTerminal(int(os.Stdin.Fd()))
	a.StartInputReader(os.Stdin)

	for {
		if isTTY {
			select {
			case a.readyCh <- struct{}{}:
			default:
			}
		} else {
			a.promptMu.Lock()
			target := a.currentTargetLabel()
			fmt.Print(a.ui.PromptString(target))
			a.promptMu.Unlock()
		}

		var line string
		var ok bool
		select {
		case <-ctx.Done():
			_ = a.CancelActive()
			return 0
		case line, ok = <-a.lineCh:
			if !ok {
				_ = a.CancelActive()
				return 0
			}
		}

		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if exit, code := a.HandleInput(ctx, line); exit {
			return code
		}
		a.waitActive(ctx)
		a.promptPendingExport(ctx)
	}
}

func (a *App) waitActive(ctx context.Context) {
	a.mu.Lock()
	ch := a.runDoneCh
	a.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case <-ch:
	case <-ctx.Done():
	}
}

// HandleInput processes either an optional slash command, !shell command, or natural-language instruction.
func (a *App) HandleInput(ctx context.Context, input string) (exit bool, code int) {
	if strings.HasPrefix(input, "/") {
		return a.handleSlash(ctx, input)
	}
	if strings.HasPrefix(input, "!") {
		shellCmd := strings.TrimSpace(strings.TrimPrefix(input, "!"))
		if shellCmd != "" {
			a.mu.Lock()
			eng, st := a.engine, a.state
			a.mu.Unlock()
			if eng == nil || st == nil || eng.State != st || eng.Tools == nil {
				a.ui.Err("[BLOCKED] no active scoped OSM sandbox is available")
				return false, 0
			}
			r := eng.RunUserCommand(ctx, shellCmd)
			if r.Out != "" {
				fmt.Fprint(a.ui.out, r.Out)
				if !strings.HasSuffix(r.Out, "\n") {
					fmt.Fprintln(a.ui.out)
				}
			}
			if r.Blocked != "" {
				a.ui.Err("[BLOCKED] " + r.Blocked)
			} else if r.Ran {
				a.ui.Info(fmt.Sprintf("exit %d (%s)", r.Exit, r.Took.Round(time.Millisecond)))
			}
		}
		return false, 0
	}

	cls := a.classifyInput(input)
	a.mu.Lock()
	a.lastPrompt = input
	a.mu.Unlock()

	// Explicit stop is honored whether an investigation is running or idle.
	if cls.Kind == intent.KindStop {
		if !a.CancelActive() {
			a.ui.Info("No active investigation running.")
		}
		return false, 0
	}

	// If an investigation is currently running, distinguish conversational
	// messages and informational questions from instructions that actually
	// change the investigation. A greeting must never be injected into the
	// task stream or cancel an active run.
	if a.running.Load() {
		switch cls.Kind {
		case intent.KindGreeting, intent.KindGoodbye, intent.KindSmalltalk:
			a.runConversationAside(ctx, input, false)
			return false, 0
		case intent.KindStatus:
			a.showStatus()
			return false, 0
		case intent.KindQuestion, intent.KindExplainFindings:
			a.runConversationAside(ctx, input, intent.NeedsResearchTools(cls, input))
			return false, 0
		default:
			a.queueInbox(input)
			a.ui.Info("Queued instruction for the active agent.")
			return false, 0
		}
	}

	// Natural-language intent routing when idle.
	lower := strings.ToLower(input)
	switch {
	case lower == "exit" || lower == "quit":
		return true, 0
	case lower == "help" || lower == "what can you do?":
		a.showHelp()
		return false, 0
	case lower == "list sessions" || lower == "show sessions" || lower == "sessions":
		a.listSessions()
		return false, 0
	case lower == "show status" || lower == "status" || lower == "what did you find?" || lower == "what have you found?":
		if a.state != nil {
			a.showStatus()
			return false, 0
		}
	case strings.HasPrefix(lower, "generate report") || strings.HasPrefix(lower, "write report") || lower == "report":
		a.generateReport("")
		return false, 0
	case lower == "show providers" || lower == "providers":
		a.ui.PrintProviders(a.cfg)
		return false, 0
	}

	// An action-like follow-up misclassified as smalltalk while a session is
	// active must resume the investigation rather than be answered by tool-less
	// chat. Informational questions stay in chat (where chat.go warns if the
	// message looks like an active follow-up).
	if cls.Kind == intent.KindSmalltalk && !cls.Constraints.NoTools {
		a.mu.Lock()
		hasSession := a.state != nil
		a.mu.Unlock()
		if hasSession && intent.LooksLikeActiveFollowUp(input) {
			a.StartInvestigation(ctx, input, "")
			return false, 0
		}
	}

	// Conversational and informational turns never start an investigation,
	// even when a session is active or a scope is pending.
	switch cls.Kind {
	case intent.KindGreeting, intent.KindGoodbye, intent.KindSmalltalk,
		intent.KindQuestion, intent.KindExplainFindings, intent.KindClarification,
		intent.KindChangeTask:
		a.StartChatWithIntent(ctx, input, cls)
		return false, 0
	case intent.KindStatus:
		if a.state != nil {
			a.showStatus()
			return false, 0
		}
		a.StartChatWithIntent(ctx, input, cls)
		return false, 0
	case intent.KindReport:
		a.generateReport("")
		return false, 0
	case intent.KindCTF:
		a.handleCTF(ctx, input)
		return false, 0
	case intent.KindContinue:
		a.mu.Lock()
		hasSession := a.state != nil
		a.mu.Unlock()
		if !hasSession {
			a.StartChatWithIntent(ctx, input, cls)
			return false, 0
		}
		a.StartInvestigation(ctx, input, "")
		return false, 0
	}

	// Missing target for an investigation: ask for essential information
	// instead of guessing a scope or starting an unrelated workflow.
	if cls.Kind == intent.KindInvestigation && cls.NeedsClarification {
		a.mu.Lock()
		hasPendingScope := a.pendingScope != ""
		hasExtraDirs := len(a.extraDirs) > 0
		a.mu.Unlock()
		if !hasPendingScope && !hasExtraDirs {
			a.ui.Warn("No target or scope found in your request. Specify a domain, IP, CIDR, or URL (e.g. \"Investigate example.com\") or use /scope <target>.")
			return false, 0
		}
	}

	// Default: natural-language investigation or follow-up.
	a.StartInvestigationWithIntent(ctx, input, "", cls.Supersedes)
	return false, 0
}
