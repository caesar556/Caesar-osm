package main

import (
	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/caido"
	"caesar-osm/modules/config"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/execution"
	"caesar-osm/modules/exploitation"
	"caesar-osm/modules/intel"
	"caesar-osm/modules/loop"
	"caesar-osm/modules/model"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/tools"
	"cmp"
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// taskNeedsStrongerReasoning reports whether any task (reverse engineering,
// cryptography, exploitation, privilege escalation, code audit, or multi-step
// root-cause analysis) benefits from a stronger reasoning model.
func taskNeedsStrongerReasoning(goal, ctfKind string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(ctfKind)) {
	case "crackme", "pwn", "dotnet_java", "multi_stage":
		return "ctf kind=" + ctfKind, true
	}
	g := strings.ToLower(goal)
	if strings.TrimSpace(g) == "" {
		return "", false
	}
	categories := []struct {
		label string
		terms []string
	}{
		{"reverse/decompilation", []string{"reverse", "keygen", "crackme", "disassembl", "decompil", "obfuscat", "state machine", "bytecode", "firmware", "binary analysis", "elf ", "pe32", "apk"}},
		{"crypto/constraint solving", []string{"crypto", "cipher", "rsa", "aes", "prng", "lattice", "z3", "discrete log", "elliptic", "hash crack", "decrypt"}},
		{"exploitation/chaining", []string{"buffer overflow", "rop", "heap", "ret2libc", "shellcode", "privesc", "privilege escalation", "exploit chain", "deserializ", "race condition", "ssrf", "sqli", "rce"}},
		{"deep audit/analysis", []string{"root cause", "code audit", "architecture review", "multi-step", "complex", "vulnerability chain"}},
	}
	for _, cat := range categories {
		for _, term := range cat.terms {
			if strings.Contains(g, term) {
				return cat.label, true
			}
		}
	}
	return "", false
}

// selectStrongerProvider returns a distinct planner or reviewer provider from
// gw when configured separately from the default executor provider.
func selectStrongerProvider(gw *model.RoleGateway, current model.Provider) (model.Provider, string, bool) {
	if gw == nil {
		return nil, "", false
	}
	for _, role := range []string{model.RoleReviewer, model.RolePlanner} {
		cand := gw.For(role)
		if cand == nil || cand == current {
			continue
		}
		// Skip if both wrap the exact same model client.
		curCP, curOK := current.(*model.ClientProvider)
		candCP, candOK := cand.(*model.ClientProvider)
		if curOK && candOK && curCP.Client != nil && candCP.Client != nil &&
			curCP.Client.Model == candCP.Client.Model && curCP.Client.URL == candCP.Client.URL {
			continue
		}
		return cand, role, true
	}
	return nil, "", false
}

func isLightweightModel(name string) bool {
	n := strings.ToLower(name)
	for _, tok := range []string{"flash-lite", "-mini", "_mini", "/mini", "-nano", "_nano", "/nano", "haiku", "-tiny", "-small"} {
		if strings.Contains(n, tok) {
			return true
		}
	}
	return false
}

func (a *App) buildEngine(bus *EventBus) (*loop.Engine, error) {
	a.mu.Lock()
	st := a.state
	al := a.audit
	pol := a.policy
	dir := a.sessionDir
	id := a.sessionID
	ctfDir := a.ctfDir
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
	var execProv model.Provider
	if gw != nil {
		execProv = gw.For(model.RoleExecutor)
	}
	if execProv == nil {
		execProv = &model.ClientProvider{Client: execCli, Caps: execCfg.Capabilities()}
	}
	// General reasoning-based model routing: escalate ANY reasoning-heavy task
	// (not just reverse engineering) to a configured stronger role provider
	// (planner/reviewer) when one exists in the RoleGateway.
	a.mu.Lock()
	goalText := cmp.Or(a.activeGoal, a.lastPrompt)
	ctfKind := ""
	if a.activeCTF {
		ctfKind = a.ctfKind
	}
	a.mu.Unlock()
	if reason, needsStronger := taskNeedsStrongerReasoning(goalText, ctfKind); needsStronger {
		if routedProv, routedRole, ok := selectStrongerProvider(gw, execProv); ok {
			execProv = routedProv
			if cp, isCP := routedProv.(*model.ClientProvider); isCP && cp.Client != nil {
				execCli = cp.Client
				execCli.OnUsage = a.recordUsage
				execCli.MaxRetries = 1
			}
			a.ui.Info(fmt.Sprintf("Model routing: escalated to %s role for reasoning-heavy task (%s)", routedRole, reason))
		} else if isLightweightModel(execCfg.Model) {
			a.ui.Warn(fmt.Sprintf("Task needs deeper reasoning (%s), but active model is %s with no distinct planner/reviewer role configured.", reason, execCfg.Model))
		}
	}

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

	// fileOnlyMode: no network scope is set (pure local-file CTF or --work-dir investigation).
	// In this mode Net must be false so run_shell / os_exec go through the plain bwrap path
	// instead of the netjail path, which blocks all network jobs when scope is empty.
	fileOnlyMode := pol == nil || pol.Scope().Empty()

	skillsDir := resolveSkillsDir()
	if len(tools.Skills(skillsDir)) == 0 {
		a.ui.Warn("No playbooks/skills found (checked ./skills, <binary>/../skills, ~/.osm/skills); load \"ctf-*\" will be unavailable.")
	}
	t := &tools.Tools{
		Box: tools.Box{
			Dir:       cwd,
			Home:      filepath.Join(dir, "jail-home"),
			ExtraDirs: a.extraDirs,
			// Keep the host home out of the jailed host view. The active work
			// directory and per-session jail home are separately bound writable.
			Hide: []string{
				home, cwd, filepath.Join(dir, "jail-home"),
			},
			Show: pathDirectories(os.Getenv("PATH")),
			// Net=true only when there is an actual scope to enforce. With no scope
			// the netjail blocks every command with "network job has no active scope".
			Net: !fileOnlyMode,
			// Network-capable tool calls fail closed inside Box when the scoped
			// network namespace cannot be started. Never silently use host networking.
			Policy:  pol,
			Timeout: 5 * time.Minute,
			// Per-tool timeout overrides for known long-running security tools.
			// These are separate from the agent-iteration timeout so a long nmap
			// or Metasploit run is not terminated by a model-turn context deadline.
			ToolTimeouts: map[string]time.Duration{
				"nmap":          20 * time.Minute,
				"masscan":       20 * time.Minute,
				"msfconsole":    15 * time.Minute,
				"sqlmap":        20 * time.Minute,
				"nikto":         20 * time.Minute,
				"gobuster":      15 * time.Minute,
				"ffuf":          15 * time.Minute,
				"wfuzz":         15 * time.Minute,
				"hydra":         20 * time.Minute,
				"john":          30 * time.Minute,
				"hashcat":       30 * time.Minute,
				"nuclei":        15 * time.Minute,
				"wpscan":        15 * time.Minute,
				"enum4linux":    10 * time.Minute,
				"enum4linux-ng": 10 * time.Minute,
				"smbclient":     10 * time.Minute,
				"rpcclient":     10 * time.Minute,
				"python3":       10 * time.Minute,
				"python":        10 * time.Minute,
			},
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
			Skills:        skillsDir,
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
	if !fileOnlyMode {
		if _, err := tools.Browser(); err != nil {
			a.ui.Warn("Browser crawl unavailable (no Chrome/Chromium in PATH): using static HTML/JS crawl fallback.")
		}
		if len(accounts) == 0 {
			a.ui.Warn("No test accounts configured: prove_access and prove_change are unavailable; add accounts with /accounts to enable auth/authz proofs.")
		}
	}
	// Dynamic, task-driven tool management and bounded web recovery. Registered
	// on the existing ToolRegistry; the agent chooses tools per task rather than
	// loading a fixed bundle every session.
	t.EnableAutonomousTooling()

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
		if mgr, _, ierr := intel.NewManager(
			filepath.Join(home, ".osm", "intel-memory"),
			filepath.Join(home, ".osm", "intel-reports"),
		); ierr == nil {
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
	// Local CTF chains often need many enumerate/decode/crack steps.
	if a.activeCTF && maxSteps < 60 {
		maxSteps = 60
	}
	execCaps := execProv.Capabilities()
	ctxTokens := execCaps.ContextTokens
	if ctxTokens <= 0 {
		ctxTokens = 32768
	}

	// Dynamic reply budget: use MaxOutputTokens when the catalog/user set it,
	// otherwise fall back to what the config says, then replyRoom.
	//
	// This is intentionally not prompt-size-driven here: prompt size changes
	// every step. The loop's params() and EffectiveContextBudget already shrink
	// the per-step budget when the prompt grows; what we set here is the ceiling
	// that neither the config's raw max_tokens nor any hardcoded constant should
	// silently override.
	configuredReply := execCfg.MaxTokens // explicit user setting, may be 0
	catalogMax := execCaps.MaxOutputTokens
	replyBudget := catalogMax
	if configuredReply > 0 {
		// User explicitly set max_tokens: respect it, but cap at the catalog's
		// known ceiling so we don't send a request the model must reject.
		if catalogMax > 0 && configuredReply > catalogMax {
			replyBudget = catalogMax
		} else {
			replyBudget = configuredReply
		}
	}
	if replyBudget <= 0 {
		replyBudget = 2048 // safe default for unknown models with no config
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
	// Retrieve or create a session-scoped FailureMemory so it persists across
	// provider switches and engine rebuilds (W5 fix). The memory is keyed to
	// the session lifecycle: cleared when a new session is created, handed off
	// to every subsequent engine built for the same session.
	if a.failureMemory == nil {
		a.failureMemory = loop.NewFailureMemory()
	}
	failMem := a.failureMemory
	a.mu.Unlock()

	cov := coverage.NewMatrix()
	for _, cell := range st.Coverage() {
		cov.Upsert(cell)
	}
	// Local CTF runs seed one coverage cell so coverage_assess always has a real
	// cell to record against ("solve-challenge"/"ctf-*" playbook names map to it),
	// and remember the challenge directory the flag proof must reference.
	flagTarget := strings.TrimSpace(ctfDir)
	if flagTarget == "" {
		for _, d := range a.extraDirs {
			if d != "" {
				flagTarget = d
				break
			}
		}
	}
	if a.activeCTF {
		cov.Upsert(coverage.CoverageCell{
			Asset:    "ctf",
			Endpoint: "solve",
			// Parameter intentionally empty: the cell key stays "ctf|solve||flag-capture".
			VulnClass: "flag-capture",
			Priority: 1,
			Reason:    "Local CTF challenge: capture the flag from the challenge artifacts.",
		})
		st.SetCoverage(cov.Cells())
	} else if pol != nil && !pol.Scope().Empty() {
		// Web investigations need a baseline coverage grid so coverage_assess
		// has real cells to enforce and the planner has candidates to rank.
		asset := domain
		if asset == "" {
			asset = st.Scope()
		}
		endpoint := "/"
		if u, err := url.Parse(asset); err == nil && u.Host != "" {
			asset, endpoint = u.Host, "/"
		}
		asset = strings.TrimRight(asset, "/")
		if asset != "" {
			for _, seed := range []struct {
				cls, reason string
				priority    float64
			}{
				{"js-secrets", "Extract and statically analyze HTML, inline scripts, and JS bundles for API endpoints, firebaseConfig, secrets, and storage keys.", 0.90},
				{"api-endpoints", "Enumerate API, Worker, Cloud Function, and Firebase/Firestore endpoints exposed by the web app and its scripts.", 0.88},
				{"auth-authz", "Check authentication and authorization on discovered endpoints, including Firestore/RTDB access controls.", 0.85},
				{"client-side-storage", "Inspect localStorage/sessionStorage guards and client-side authorization logic for bypasses.", 0.80},
			} {
				cov.Upsert(coverage.CoverageCell{
					Asset: asset, Endpoint: endpoint, VulnClass: seed.cls,
					Priority: seed.priority, Reason: seed.reason,
				})
			}
			st.SetCoverage(cov.Cells())
		}
	}
	g.LoadSnapshot(st.Graph())
	var canonicalSink events.Sink
	if dir != "" {
		if sink, err := events.NewJSONLSink(filepath.Join(dir, "events.jsonl")); err == nil {
			canonicalSink = sink
		}
	}
	eng := &loop.Engine{
		Model:          execCli,
		Gateway:        gw,
		Sup:            &loop.DefaultSupervisor{BlockRepeats: true, Failures: failMem},
		Usage:          a.usage,
		Tools:          t,
		State:          st,
		Audit:          al,
		EventSink:      canonicalSink,
		Hooks:          a.cfg.Hooks,
		Intel:          a.intelMgr,
		Domain:         domain,
		FlagTarget:     flagTarget,
		CoverageMatrix: cov,
		Graph:          g,
		ContextBuilder: loop.PriorityContextBuilder{},
		OnVerified: func(claim, execInput, execArgs, execOutput string) {
			if home == "" {
				return
			}
			// Never persist a flag lesson from a self-authored/guessed flag;
			// only execution-derived values become reusable lessons.
			if evidence.Flags(claim) != nil && !evidence.VerifiedFlagProvenance(claim, execInput, execArgs, execOutput) {
				return
			}
			// Save reusable verified technique lessons from local execution only.
			// Lessons are keyed by technique and scrubbed of flag literals: a
			// stored flag would re-enter later sessions through lesson listings
			// and loads, and the evidence gate must never see an old flag as
			// proof of a new challenge.
			if lessons := filepath.Join(home, ".osm", "lessons"); lessons != "" {
				technique := tools.StripFlags(tools.FirstLine(execInput))
				if strings.TrimSpace(technique) == "" {
					technique = "local technique"
				}
				body := "Verified command: " + technique + "\nResult excerpt: " + tools.StripFlags(tools.FirstLine(execOutput)) + "\n"
				_, _ = tools.SaveLesson(lessons, "verified-technique-"+technique, "Verified technique (flag redacted)",
					"Use when a similar challenge needs: "+technique, body)
			}
		},
		Cfg: loop.Config{
			MaxSteps:    maxSteps,
			Attempts:    investigationAttempts(a.activeCTF),
			Ctx:         ctxTokens,
			Effort:      effort,
			Reply:       replyBudget,
			NoFlagCheck: !a.activeCTF,
			Delegate:    true,
			Reviewer:    loop.ReviewerConfig{Mode: loop.ReviewerModeAll},
			Log:         bus.LoopLogger(),
			Live:        bus.LiveToolFactory(),
			Inbox:       a.drainInbox,
		},
	}
	eng.Planner = &coveragePlanner{state: st, cov: cov, graph: g}
	eng.RestoreCoverage()
	eng.SyncGraph()
	eng.SetFailureMemory(failMem)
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
	// Both CTF and web runs may need a follow-up attempt when the first one
	// stops prematurely; Run() only retries web runs with open coverage.
	return 2
}
