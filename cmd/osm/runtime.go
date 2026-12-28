package main

import (
	"bufio"
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/term"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/caido"
	"caesar-osm/modules/config"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/execution"
	"caesar-osm/modules/exploitation"
	"caesar-osm/modules/intel"
	"caesar-osm/modules/loop"
	"caesar-osm/modules/model"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/report"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
)

const defaultTargetRequestRate = 10 // requests/packets per second when the engagement has no explicit rate.

func effectiveTargetRequestRate(configured int) int {
	if configured > 0 {
		return configured
	}
	return defaultTargetRequestRate
}

// App coordinates the OSM CLI, configuration, Blackboard sessions, and loop.Engine.
type App struct {
	cfg     config.Config
	cfgPath string
	runsDir string
	ui      *UI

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
	activeGoal          string
	lastPrompt          string
	lastAnswer          string
	lastClip            string
	exportParent        string
	exportPending       bool
	planMode            bool
	activeCTF           bool
	sessionAllowedTools map[string]bool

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
	return &App{
		cfg:     cfg,
		cfgPath: cfgPath,
		runsDir: runsDir,
		ui:      ui,
		usage:   model.NewUsageTracker(),
		lineCh:  make(chan string, 32),
		readyCh: make(chan struct{}, 1),
	}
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
			eng.SetRateLimit(r.RateLimitLimit, r.RetryAfter)
		}
	}
}

func (a *App) usageSamples() ([]model.UsageRecord, int) {
	a.usageMu.Lock()
	defer a.usageMu.Unlock()
	return append([]model.UsageRecord(nil), a.usageLog...), a.rateLimitEvents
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

	// If an investigation is currently running, queue the instruction or handle inline intent.
	if a.running.Load() {
		lower := strings.ToLower(input)
		switch {
		case lower == "pause" || lower == "stop" || lower == "cancel":
			if !a.CancelActive() {
				a.ui.Info("No active investigation running.")
			}
			return false, 0
		case lower == "status" || lower == "what is the status?" || lower == "progress":
			a.showStatus()
			return false, 0
		default:
			a.queueInbox(input)
			a.ui.Info("Queued instruction for the active agent.")
			return false, 0
		}
	}

	// Natural-language intent routing when idle.
	lower := strings.ToLower(strings.TrimSpace(input))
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

	// Casual greetings/smalltalk always get a natural human-like conversational reply.
	if isConversationalGreeting(input) {
		a.mu.Lock()
		a.lastPrompt = input
		a.mu.Unlock()
		a.StartChat(ctx, input)
		return false, 0
	}

	// If no session is active and no target/scope is present, talk naturally like a human assistant.
	a.mu.Lock()
	hasSession := a.state != nil
	hasPendingScope := a.pendingScope != ""
	a.lastPrompt = input
	a.mu.Unlock()

	if !hasSession && !hasPendingScope {
		extractedScope, _ := ExtractTargetsFromPrompt(input)
		if extractedScope == "" {
			a.StartChat(ctx, input)
			return false, 0
		}
	}

	// Default: natural-language investigation or follow-up!
	a.StartInvestigation(ctx, input, "")
	return false, 0
}

func (a *App) handleSlash(ctx context.Context, input string) (exit bool, code int) {
	fields := strings.Fields(input)
	cmd := strings.ToLower(fields[0])
	if canonical, ok := slashAliases[cmd]; ok {
		cmd = canonical
	}
	arg := strings.TrimSpace(strings.TrimPrefix(input, fields[0]))

	switch cmd {
	case "/exit":
		_ = a.CancelActive()
		return true, 0
	case "/help":
		a.handleHelp(arg)
	case "/status":
		a.showStatus()
	case "/sessions", "/resume":
		if arg != "" {
			if err := a.ResumeSession(arg); err != nil {
				a.ui.Err(err.Error())
			}
		} else {
			a.listSessions()
		}
	case "/open":
		if arg == "" {
			a.ui.Warn("Usage: /open <session-id>")
		} else if err := a.ResumeSession(arg); err != nil {
			a.ui.Err(err.Error())
		}
	case "/scope":
		if arg == "" {
			a.ui.Warn("Usage: /scope <host|cidr|*.domain,...>")
		} else {
			a.setScope(arg)
		}
	case "/models":
		a.handleModels(arg)
	case "/connect":
		a.handleConnect(arg)
	case "/test-provider":
		name := cmp.Or(arg, a.cfg.ActiveProvider)
		a.testProvider(ctx, name)
	case "/findings":
		a.showFindings()
	case "/report":
		a.generateReport(arg)
	case "/writeup":
		a.generateWriteup(arg)
	case "/pause":
		if !a.CancelActive() {
			a.ui.Info("No active investigation running.")
		}
	case "/mode":
		a.setMode(arg)
	case "/new":
		a.clearConversation(false)
	case "/clear":
		a.clearConversation(true)
	case "/retry":
		a.mu.Lock()
		lp := a.lastPrompt
		a.mu.Unlock()
		if lp == "" {
			a.ui.Info("Nothing to retry yet.")
		} else {
			a.HandleInput(ctx, lp)
		}
	case "/copy":
		a.copyLastAnswer()
	case "/clip":
		a.showClip()
	case "/export":
		a.exportConversation(arg)
	case "/save-session":
		a.saveSessionCommand(arg)
	case "/context":
		a.showContext()
	case "/compact":
		a.compactConversation()
	case "/cost":
		a.showCost()
	case "/btw":
		a.runBTW(ctx, arg)
	case "/skills":
		a.showSkills()
	case "/lessons":
		a.handleLessons(arg)
	case "/memory":
		a.handleMemory(arg)
	case "/tools":
		a.showAllTools()
	case "/install-tools":
		a.installToolsCmd(ctx, arg, false)
	case "/update-tools":
		a.installToolsCmd(ctx, arg, true)
	case "/doctor":
		a.runDoctor(ctx)
	case "/recon":
		a.showRecon(arg)
	case "/graph":
		a.showGraph()
	case "/tasks":
		a.showTasks()
	case "/goal":
		a.handleGoal(arg)
	case "/ctf":
		a.handleCTF(ctx, arg)
	case "/plan":
		if arg == "" {
			a.ui.Warn("Usage: /plan <task>")
		} else {
			a.setMode("plan")
			a.HandleInput(ctx, arg)
		}
	case "/think":
		a.handleThink(arg)
	case "/steps":
		a.handleSteps(arg)
	case "/workspace":
		a.handleWorkspace(arg)
	case "/rules":
		a.handleRules(arg)
	case "/hooks":
		a.handleHooks(arg)
	case "/caido":
		a.handleCaido(ctx, arg)
	case "/accounts":
		a.handleAccounts(ctx, arg)
	case "/mcp":
		a.handleMCP(arg)
	case "/jobs":
		a.handleJobs(arg)
	case "/agents":
		a.handleAgents(arg)
	case "/checkpoint":
		a.handleCheckpoint()
	case "/undo":
		a.handleUndo(arg)
	case "/version":
		a.ui.Info("caesar-osm " + appVersion)
	default:
		a.ui.Warn(fmt.Sprintf("Unknown command %q. Type /help or type `/` to browse commands.", cmd))
	}
	return false, 0
}

// StartInvestigation initializes or continues an investigation from natural language and runs it asynchronously.
func (a *App) StartInvestigation(ctx context.Context, prompt, explicitScope string) {
	if a.running.Load() {
		a.queueInbox(prompt)
		return
	}

	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	requestedExportParent := outputParentFromPrompt(prompt)

	if st == nil {
		scopeStr := cmp.Or(explicitScope, a.pendingScope)
		extractedScope, assets := ExtractTargetsFromPrompt(prompt)
		if scopeStr == "" {
			scopeStr = extractedScope
		}
		if scopeStr == "" {
			a.ui.Warn("No target or scope found in your request. Specify a domain, IP, CIDR, or URL (e.g. \"Investigate example.com\") or use /scope <target>.")
			return
		}
		if len(assets) == 0 {
			assets = strings.Split(scopeStr, ",")
		}
		id, dir, newSt, al, pol, err := CreateSession(a.runsDir, prompt, scopeStr, assets)
		if err != nil {
			a.ui.Err("Failed to initialize investigation: " + err.Error())
			return
		}
		a.mu.Lock()
		a.sessionID = id
		a.sessionDir = dir
		a.state = newSt
		a.audit = al
		a.policy = pol
		a.exportParent = requestedExportParent
		a.exportPending = false
		a.pendingScope = ""
		a.msgs = nil
		a.mu.Unlock()
		a.ui.Success(fmt.Sprintf("Initialized investigation %s (scope: %s)", id, pol.Scope().String()))
	} else {
		// Crash-recovery gate: if a destructive action was interrupted mid-flight, require explicit confirmation.
		if pd := st.PendingDestructive(); pd != nil {
			if !a.confirmAction(fmt.Sprintf("Crash Recovery: interrupted destructive action pending:\nTool: %s\nInput: %s\nRe-confirm execution?", pd.Tool, pd.Input)) {
				a.ui.Warn("Interrupted destructive action skipped; clearing pending marker.")
			}
			st.ClearPendingDestructive()
			_ = st.Save()
		}
		st.AddTask(prompt)
		_ = st.Save()
		if requestedExportParent != "" {
			a.mu.Lock()
			a.exportParent = requestedExportParent
			a.mu.Unlock()
		}
	}

	bus := NewEventBus()
	eng, err := a.buildEngine(bus)
	if err != nil {
		bus.Close()
		a.ui.Err("Failed to configure agent runtime: " + err.Error())
		return
	}
	a.attachGatewayUsage(eng.Gateway)

	doneCh := make(chan struct{})
	runCtx, cancel := context.WithCancel(ctx)
	a.mu.Lock()
	a.engine = eng
	a.cancel = cancel
	a.runDoneCh = doneCh
	a.mu.Unlock()

	a.running.Store(true)
	bus.StartDispatcher(runCtx, a.ui.HandleEvent)

	go func() {
		defer a.ui.StopActivity()
		defer func() {
			bus.Close()
			a.running.Store(false)
			a.mu.Lock()
			a.cancel = nil
			a.runDoneCh = nil
			a.mu.Unlock()
			close(doneCh)
		}()

		bus.EmitCritical(UIEvent{Kind: EvPhase, Text: "Autonomous Investigation Active"})
		bus.EmitCritical(UIEvent{Kind: EvActivity, Text: "OSM is thinking..."})
		status, runErr := eng.Run(runCtx)
		a.finishRunExport()
		if strings.TrimSpace(eng.Answer) != "" {
			a.mu.Lock()
			a.lastAnswer = strings.TrimSpace(eng.Answer)
			a.mu.Unlock()
		}
		bus.EmitCritical(UIEvent{Kind: EvDone, Status: status, Err: runErr})
	}()
}

// RunSingleShot runs one investigation or conversational prompt synchronously (used for -prompt CLI mode).
func (a *App) RunSingleShot(ctx context.Context, prompt, explicitScope string) int {
	a.mu.Lock()
	hasSession := a.state != nil
	hasPendingScope := a.pendingScope != ""
	a.mu.Unlock()

	if explicitScope == "" && !hasSession && !hasPendingScope {
		extractedScope, _ := ExtractTargetsFromPrompt(prompt)
		if extractedScope == "" {
			a.StartChat(ctx, prompt)
			return 0
		}
	}

	a.StartInvestigation(ctx, prompt, explicitScope)
	for a.running.Load() {
		select {
		case <-ctx.Done():
			a.CancelActive()
			return 2
		case <-time.After(50 * time.Millisecond):
		}
	}
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		return 2
	}
	if st.Status() == "error" || st.Status() == "killed" {
		return 2
	}
	return 0
}

func (a *App) buildEngine(bus *EventBus) (*loop.Engine, error) {
	a.mu.Lock()
	st := a.state
	al := a.audit
	pol := a.policy
	dir := a.sessionDir
	id := a.sessionID
	a.mu.Unlock()

	gw, execCli, execCfg, err := a.cfg.BuildGateway(
		bus.ModelStreamer(),
		func(why string) {
			bus.EmitCritical(UIEvent{Kind: EvBusy, Text: why})
		},
	)
	if err != nil {
		return nil, err
	}
	execCli.OnUsage = a.recordUsage
	// loop.Turn handles per-minute waits and context compaction; bound the
	// client's own retries so the two layers do not wait through the same window twice.
	execCli.MaxRetries = 1

	home, _ := os.UserHomeDir()
	cwd, _ := os.Getwd()
	var reconMap *recon.Map
	if assets := st.Assets(); len(assets) > 0 {
		if rm, err := recon.Open(dir, assets[0]); err == nil {
			reconMap = rm
		}
	}
	journal, err := execution.NewFileJournal(filepath.Join(dir, "execution-journal.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("initialize execution journal: %w", err)
	}

	rules := a.effectiveRules()
	accounts := a.effectiveAccounts()
	var cb tools.Callback
	if rules.Callback != "" {
		if strings.Contains(rules.Callback, "://") {
			cb.URL = rules.Callback
		} else {
			cb.Listen = rules.Callback
		}
	}
	if a.caidoCli == nil && a.cfg.Caido.URL != "" {
		if cli, err := caido.New(caido.Config{
			URL:     a.cfg.Caido.URL,
			Token:   a.cfg.Caido.Token,
			Refresh: a.cfg.Caido.Refresh,
		}); err == nil {
			cli.Saved = func(nc caido.Config) {
				a.cfg.Caido.URL = nc.URL
				a.cfg.Caido.Token = nc.Token
				a.cfg.Caido.Refresh = nc.Refresh
				if a.cfgPath != "" {
					_ = config.Save(a.cfgPath, a.cfg)
				}
			}
			a.caidoCli = cli
		}
	}

	t := &tools.Tools{
		Box: tools.Box{
			Dir:  cwd,
			Home: filepath.Join(dir, "jail-home"),
			// Keep the host home out of the jailed host view. The active work
			// directory and per-session jail home are separately bound writable.
			Hide: []string{
				home, cwd, filepath.Join(dir, "jail-home"),
			},
			Show: pathDirectories(os.Getenv("PATH")),
			Net:  true,
			// Network-capable tool calls fail closed inside Box when the scoped
			// network namespace cannot be started. Never silently use host networking.
			Policy:  pol,
			Timeout: 2 * time.Minute,
		},
		Plan:              a.planMode,
		MaxConcurrent:     4,
		ExecutionObserver: journal,
		Ask:               a.makeAskFunc(),
		Watch: func(ctx context.Context) (context.Context, context.CancelFunc) {
			if al == nil {
				return ctx, func() {}
			}
			return al.Watch(ctx)
		},
		Extra: &tools.Extra{
			Skills:        filepath.Join(cwd, "skills"),
			Lessons:       filepath.Join(home, ".osm", "lessons"),
			Memory:        filepath.Join(home, ".osm", "memory.md"),
			Accounts:      accounts,
			Look:          true,
			Headers:       rules.Headers,
			Rate:          effectiveTargetRequestRate(rules.Rate),
			Callback:      cb,
			OneBug:        rules.OneBug,
			Done:          rules.Done,
			Caido:         a.caidoCli,
			Recon:         reconMap,
			ReconDir:      dir,
			MCP:           a.cfg.MCP,
			RunDir:        dir,
			Investigation: id,
			WebResearch: tools.WebResearchConfig{
				GoogleAPIKey:    a.cfg.WebResearch.GoogleAPIKey,
				GoogleCSEID:     a.cfg.WebResearch.GoogleCSEID,
				NVDAPIKey:       a.cfg.WebResearch.NVDAPIKey,
				GitHubToken:     a.cfg.WebResearch.GitHubToken,
				SearxNGEndpoint: a.cfg.WebResearch.SearxNGEndpoint,
				MaxResults:      a.cfg.WebResearch.MaxResults,
				TimeoutSeconds:  a.cfg.WebResearch.TimeoutSeconds,
			},
		},
	}
	t.BindScopePolicy(pol)
	if _, err := t.EnableOSEngine(); err != nil {
		a.ui.Warn("OS execution tools are unavailable: " + err.Error())
	}

	tier := exploitation.TierAutoSafe
	switch strings.ToLower(a.cfg.ApprovalMode) {
	case "ask":
		tier = exploitation.TierAsk
	case "yolo":
		tier = exploitation.TierYolo
	}
	t.RegisterExploitation(tools.ExploitationToolConfig{
		Tier:          tier,
		Audit:         al,
		Blackboard:    st,
		EffectChecker: &tools.HTTPContentEffectChecker{Tools: t, Blackboard: st, Audit: al},
	})

	if a.intelMgr == nil && home != "" {
		if mgr, _, ierr := intel.NewManager(filepath.Join(home, ".osm", "intel-memory"), filepath.Join(home, ".osm", "intel-reports")); ierr == nil {
			a.intelMgr = mgr
		}
	}
	var domain string
	if assets := st.Assets(); len(assets) > 0 {
		domain = assets[0]
	}

	maxSteps := a.cfg.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 40
	}
	ctxTokens := execCfg.ContextTokens
	if ctxTokens <= 0 {
		ctxTokens = 32768
	}

	a.mu.Lock()
	g := a.graph
	if g == nil {
		g = attackgraph.New()
		a.graph = g
	}
	a.tools = t
	a.reconMap = reconMap
	effort := cmp.Or(a.effortOverride, execCfg.Effort, "high")
	a.mu.Unlock()

	cov := coverage.NewMatrix()
	for _, cell := range st.Coverage() {
		cov.Upsert(cell)
	}
	g.LoadSnapshot(st.Graph())
	eng := &loop.Engine{
		Model:          execCli,
		Gateway:        gw,
		Sup:            &loop.DefaultSupervisor{BlockRepeats: true},
		Usage:          a.usage,
		Tools:          t,
		State:          st,
		Audit:          al,
		Hooks:          a.cfg.Hooks,
		Intel:          a.intelMgr,
		Domain:         domain,
		CoverageMatrix: cov,
		Graph:          g,
		ContextBuilder: loop.PriorityContextBuilder{},
		Cfg: loop.Config{
			MaxSteps:    maxSteps,
			Attempts:    investigationAttempts(a.activeCTF),
			Ctx:         ctxTokens,
			Effort:      effort,
			Reply:       execCfg.MaxTokens,
			NoFlagCheck: !a.activeCTF,
			Delegate:    true,
			Reviewer:    loop.ReviewerConfig{Mode: loop.ReviewerModeAll},
			Log:         bus.LoopLogger(),
			Live:        bus.LiveToolFactory(),
			Inbox:       a.drainInbox,
		},
	}
	eng.RestoreCoverage()
	eng.SyncGraph()
	return eng, nil
}

// pathDirectories re-exposes executable search directories as read-only
// mounts after the home and active work locations are hidden.
func pathDirectories(pathValue string) []string {
	var paths []string
	seen := make(map[string]bool)
	for _, entry := range filepath.SplitList(pathValue) {
		if entry == "" {
			continue
		}
		abs, err := filepath.Abs(entry)
		if err != nil {
			continue
		}
		if st, err := os.Stat(abs); err == nil && st.IsDir() && !seen[abs] {
			seen[abs] = true
			paths = append(paths, abs)
		}
	}
	return paths
}

func investigationAttempts(ctf bool) int {
	if ctf {
		return 2
	}
	return 1
}

func (a *App) queueInbox(msg string) {
	a.inboxMu.Lock()
	a.inbox = append(a.inbox, msg)
	a.inboxMu.Unlock()
}

func (a *App) drainInbox() []string {
	a.inboxMu.Lock()
	defer a.inboxMu.Unlock()
	if len(a.inbox) == 0 {
		return nil
	}
	out := a.inbox
	a.inbox = nil
	return out
}

// CancelActive cancels the running investigation and saves state.
// Returns true if an active investigation was running.
func (a *App) CancelActive() bool {
	a.mu.Lock()
	cancel := a.cancel
	st := a.state
	a.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	a.ui.StopActivity()
	a.ui.Note("Stopping investigation and saving state...")
	if st != nil {
		_ = st.Save()
	}
	return true
}

// ResumeSession loads an existing Blackboard session by ID or state.json path.
func (a *App) ResumeSession(idOrPath string) error {
	id, dir, st, al, pol, err := OpenSession(a.runsDir, idOrPath)
	if err != nil {
		return err
	}
	a.mu.Lock()
	if a.audit != nil {
		_ = a.audit.Close()
	}
	a.sessionID = id
	a.sessionDir = dir
	a.state = st
	a.audit = al
	a.policy = pol
	a.mu.Unlock()

	a.ui.Success(fmt.Sprintf("Opened session %s (status: %s, scope: %s)", id, st.Status(), pol.Scope().String()))
	a.showStatus()
	return nil
}

func (a *App) listSessions() {
	sessions, err := ListSessions(a.runsDir)
	if err != nil {
		a.ui.Err(err.Error())
		return
	}
	if len(sessions) == 0 {
		a.ui.Info("No saved investigation sessions found.")
		return
	}
	rows := make([][]string, 0, len(sessions))
	for _, s := range sessions {
		updated := "-"
		if !s.Updated.IsZero() {
			updated = s.Updated.Format("2006-01-02 15:04")
		}
		rows = append(rows, []string{
			s.ID,
			truncateRunes(s.Scope, 30),
			s.Status,
			fmt.Sprintf("%d", s.Steps),
			fmt.Sprintf("%d/%d", s.FindingsOK, s.FindingsTotal),
			updated,
		})
	}
	a.ui.RenderTable([]string{"Session ID", "Scope", "Status", "Steps", "Findings", "Updated"}, rows)
}

func (a *App) setScope(scopeStr string) {
	pol, err := scope.ParsePolicy(scopeStr, scope.SourceUser)
	if err != nil {
		a.ui.Err("Invalid scope: " + err.Error())
		return
	}
	a.mu.Lock()
	if a.policy != nil {
		a.policy.Update(pol.Scope(), scope.SourceUser)
	} else {
		a.pendingScope = pol.Scope().String()
	}
	a.mu.Unlock()
	a.ui.Success("Active scope set to: " + pol.Scope().String())
}

func (a *App) setMode(mode string) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "auto" {
		mode = "auto_safe"
	}
	switch mode {
	case "ask", "auto_safe", "yolo":
		a.planMode = false
		a.cfg.ApprovalMode = mode
		a.saveCfg()
		a.ui.Success("Approval mode set to: " + mode)
	case "plan":
		a.planMode = true
		a.ui.Success("Plan mode enabled (read-only tools only).")
	default:
		a.ui.Warn("Usage: /mode <ask|auto_safe|yolo|plan>")
	}
}

func (a *App) testProvider(ctx context.Context, name string) {
	status, lat, err := a.cfg.TestConnectivity(ctx, name)
	if err != nil {
		a.ui.Err(fmt.Sprintf("Provider %q connectivity failed (%s): %v", name, lat.Round(time.Millisecond), err))
		return
	}
	a.ui.Success(fmt.Sprintf("Provider %q reachable: %s (%s)", name, status, lat.Round(time.Millisecond)))
}

func (a *App) showStatus() {
	a.mu.Lock()
	st := a.state
	id := a.sessionID
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session. Describe an objective to start, or use /sessions to list saved sessions.")
		return
	}
	a.ui.PrintInvestigationState(id, st.Snapshot(), a.usage.Snapshot())
}

func (a *App) showFindings() {
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session.")
		return
	}
	findings := st.Findings()
	if len(findings) == 0 {
		a.ui.Info("No findings or verdicts recorded yet.")
		return
	}
	rows := make([][]string, 0, len(findings))
	for _, f := range findings {
		verdict := "REJECTED"
		if f.OK {
			verdict = "ACCEPTED"
		}
		rows = append(rows, []string{verdict, truncateRunes(f.Claim, 50), f.ExecID, truncateRunes(f.Reason, 40)})
	}
	a.ui.RenderTable([]string{"Verdict", "Claim", "Proof ID", "Reason"}, rows)
}

func (a *App) generateReport(file string) {
	a.mu.Lock()
	st := a.state
	a.mu.Unlock()
	if st == nil {
		a.ui.Info("No active session to report.")
		return
	}
	fs := report.From(st)
	if len(fs) == 0 {
		a.ui.Warn("No verified findings in Blackboard yet. Evidence Gate must accept at least one finding before generating a vulnerability report.")
		return
	}
	file = cmp.Or(strings.TrimSpace(file), "report-"+time.Now().Format("20060102-150405")+".md")
	b, err := report.Write(file, fs, appVersion)
	if err != nil {
		a.ui.Err("Report generation failed: " + err.Error())
		return
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		a.ui.Err("Failed to write report file: " + err.Error())
		return
	}
	a.ui.Success(fmt.Sprintf("Saved %d verified finding(s) to %s", len(fs), file))
}

func (a *App) showBanner() {
	p := a.cfg.Providers[a.cfg.ActiveProvider]
	a.mu.Lock()
	id := a.sessionID
	sc := ""
	if a.policy != nil {
		sc = a.policy.Scope().String()
	}
	a.mu.Unlock()
	a.ui.Banner(
		a.cfg.ActiveProvider,
		cmp.Or(p.Model, "default"),
		cmp.Or(a.cfg.ApprovalMode, "auto_safe"),
		tools.JailWorks(),
		id,
		sc,
	)
}

func (a *App) currentTargetLabel() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.policy != nil {
		if s := a.policy.Scope().String(); s != "" {
			return truncateRunes(s, 28)
		}
	}
	if a.pendingScope != "" {
		return truncateRunes(a.pendingScope, 28)
	}
	return ""
}

// commandUsage gives concise, actionable usage for slash commands.
var commandUsage = map[string]string{
	"/models":        "/models [provider|provider/model] — list providers or switch active model",
	"/connect":       "/connect [provider] — connect a preset or custom LLM provider",
	"/test-provider": "/test-provider [name] — test connectivity to an LLM provider",
	"/new":           "/new — start a fresh conversation and session",
	"/clear":         "/clear — clear screen and start a fresh conversation",
	"/resume":        "/resume [session-id] — continue an earlier investigation",
	"/sessions":      "/sessions — list saved Blackboard investigation sessions",
	"/open":          "/open <session-id> — open a saved session",
	"/retry":         "/retry — send your last message again",
	"/compact":       "/compact — keep conversation summary, drop older messages",
	"/goal":          "/goal [max N | status | clear | TEXT] — work toward a persistent objective",
	"/ctf":           "/ctf [URL] [description] — solve a CTF challenge",
	"/recon":         "/recon [TARGET] — inspect or open recon maps",
	"/graph":         "/graph — inspect the active attack surface graph",
	"/think":         "/think [off|low|medium|high|xhigh] — reasoning effort (bare cycles)",
	"/steps":         "/steps [N] — max tool steps per investigation",
	"/scope":         "/scope <TARGETS | file PATH> — hosts/CIDRs/wildcards the agent may touch (!HOST excludes)",
	"/workspace":     "/workspace [NAME | new NAME | show | delete NAME] — per-target scope, rules, and accounts",
	"/accounts":      "/accounts [add NAME | from ID NAME | private NAME VAL | renew NAME CMD | forget NAME] — test accounts",
	"/mode":          "/mode [ask|auto_safe|yolo|plan] — human-in-the-loop approval mode",
	"/plan":          "/plan <task> — look only: read and plan without making changes",
	"/tasks":         "/tasks — show the Blackboard task list",
	"/findings":      "/findings — show Evidence Gate verdicts and verified findings",
	"/btw":           "/btw <question> — side question without mutating investigation state",
	"/clip":          "/clip — show the last copied text (~/.osm/clipboard.txt)",
	"/copy":          "/copy — copy the last assistant answer to clipboard",
	"/context":       "/context — show context window budget and token estimate",
	"/status":        "/status — show active session, scope, coverage, findings, and usage",
	"/cost":          "/cost — show token usage and call counts per role",
	"/doctor":        "/doctor — check model server, sandbox, config, skills, and CLI tools",
	"/skills":        "/skills — list playbooks in ./skills and ~/.osm/skills",
	"/lessons":       "/lessons [forget NAME] — list or remove learned lessons",
	"/memory":        "/memory [show | add <note> | clear] — persistent notes",
	"/report":        "/report [FILE] — export verified findings (.md, .json, .sarif)",
	"/writeup":       "/writeup [FILE] — write a security report or CTF writeup",
	"/export":        "/export [FILE] — export conversation and findings as Markdown",
	"/save-session":  "/save-session [PARENT] — save full recon and session data",
	"/jobs":          "/jobs [stop N] — list or stop background OS/agent jobs",
	"/agents":        "/agents [N | stop N | max N] — inspect or control helper agents",
	"/checkpoint":    "/checkpoint — save a snapshot of the working directory",
	"/undo":          "/undo [list | N] — restore working directory from a checkpoint",
	"/hooks":         "/hooks [add <before|after> <tool_glob> <cmd> | clear] — tool hooks",
	"/rules":         "/rules [header K: V | rate N | note TEXT | onebug | done H B | callback ADDR | clear] — program rules",
	"/caido":         "/caido [connect [URL] | scope | off] — Caido proxy integration",
	"/mcp":           "/mcp [add <name> <url|cmd...> | remove <name>] — MCP servers",
	"/tools":         "/tools — show all agent tool groups and external pentest binaries",
	"/install-tools": "/install-tools [all | NAME...] — install missing CLI tools",
	"/update-tools":  "/update-tools — update installed CLI tools",
	"/pause":         "/pause — stop the active investigation and save state",
	"/version":       "/version — show version",
	"/help":          "/help [command] — list commands or show usage for one command",
	"/exit":          "/exit — quit OSM",
}

func (a *App) handleHelp(arg string) {
	fields := strings.Fields(arg)
	cmd := ""
	if len(fields) > 0 {
		cmd = strings.ToLower(fields[0])
	}
	if cmd != "" {
		if canonical, ok := slashAliases[cmd]; ok {
			cmd = canonical
		}
		if usage, ok := commandUsage[cmd]; ok {
			a.ui.Info(usage)
		} else {
			a.ui.Warn(fmt.Sprintf("Unknown command %q. Type /help to list commands.", cmd))
		}
		return
	}
	a.showHelp()
	rows := make([][]string, 0, len(slashMenuItems))
	for _, it := range slashMenuItems {
		rows = append(rows, []string{it.Label, it.Detail})
	}
	a.ui.RenderTable([]string{"Command", "Usage"}, rows)
	var aliases []string
	for k, v := range slashAliases {
		if k != v {
			aliases = append(aliases, k+" → "+v)
		}
	}
	slices.Sort(aliases)
	a.ui.Info("Aliases: " + strings.Join(aliases, ", "))
}

func (a *App) showHelp() {
	helpMD := `## Caesar OSM Commands & Natural Language

**Conversational & Natural Language**
Talk naturally (e.g. ` + "`hi`" + `, ` + "`explain SSRF`" + `) or describe an investigation target:
- ` + "`Investigate example.com`" + `
- ` + "`Check https://app.example.com/api for IDOR and SSRF`" + `
- ` + "`What have you found so far?`" + `
- ` + "`Generate a report`" + `

**Conversation & Context**
- ` + "`/new`" + ` / ` + "`/clear`" + ` — Reset conversation and active session
- ` + "`/btw <question>`" + ` — Ask a quick side question without mutating investigation state
- ` + "`/retry`" + ` — Re-run the last prompt
- ` + "`/copy`" + ` — Copy the last assistant response to clipboard
- ` + "`/export [file]`" + ` — Export conversation and findings to Markdown
- ` + "`/save-session [parent]`" + ` — Copy the complete session, recon map, and evidence under a target-named folder
- ` + "`/context`" + ` — Show context window budget and estimated tokens
- ` + "`/compact`" + ` — Trim older chat messages to free context space
- ` + "`/cost`" + ` — Show token usage and call counts per role

**Investigation, Recon & Reporting**
- ` + "`/status`" + ` — Show active session, scope, coverage, findings, and token usage
- ` + "`/sessions`" + ` — List saved Blackboard investigation sessions
- ` + "`/open <id>`" + ` — Resume a saved session (with crash-recovery checks)
- ` + "`/scope <list>`" + ` — Set or update the active target scope
- ` + "`/goal [obj|status|clear]`" + ` — Set or inspect the investigation goal
- ` + "`/tasks`" + ` — Show Blackboard task list
- ` + "`/recon [target]`" + ` — Inspect recon maps (assets, steps, leads)
- ` + "`/graph`" + ` — Inspect the active attack surface graph
- ` + "`/findings`" + ` — Display Evidence Gate verdicts and verified findings
- ` + "`/report [file]`" + ` — Export verified findings (Markdown, JSON, or SARIF by extension)
- ` + "`/writeup [file]`" + ` — Generate a security investigation writeup
- ` + "`/plan <task>`" + ` — Run a task in safe/ask planning mode

**Tools, Knowledge & Runtime**
- ` + "`/tools`" + ` — List registered agent tools
- ` + "`/skills`" + ` — List available security playbooks in ./skills and ~/.osm/skills
- ` + "`/memory [show|add|clear]`" + ` — View or update persistent ~/.osm/memory.md
- ` + "`/doctor`" + ` — Run environment, sandbox, provider, and CLI tool diagnostics
- ` + "`/rules`" + ` — Show active scope, approval, and evidence gate rules
- ` + "`/hooks`" + ` / ` + "`/caido`" + ` / ` + "`/accounts`" + ` / ` + "`/mcp`" + ` — Integration status

**Providers & Settings**
- ` + "`/models [provider]`" + ` / ` + "`/providers`" + ` — List providers or switch active provider
- ` + "`/connect <name> <url> <model> [key_env]`" + ` — Add/update a provider and activate it
- ` + "`/test-provider [name]`" + ` — Test connectivity to an LLM provider
- ` + "`/mode <ask|auto_safe|yolo>`" + ` — Set human-in-the-loop approval tier
- ` + "`/think [off|low|medium|high|xhigh]`" + ` — Set or cycle reasoning effort
- ` + "`/steps [N]`" + ` — Set max tool steps per investigation
- ` + "`/pause`" + ` / ` + "`/cancel`" + ` — Stop the active task and save state
- ` + "`/version`" + ` / ` + "`/exit`" + ` — Show version or quit OSM`
	a.ui.PrintMarkdown(helpMD)
}
