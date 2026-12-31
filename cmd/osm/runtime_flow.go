package main

import (
	"caesar-osm/modules/intent"
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"
)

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
	a.StartInvestigationWithIntent(ctx, prompt, explicitScope, false)
}

// StartInvestigationWithIntent behaves like StartInvestigation, except that
// supersedes=true replaces the current objective instead of appending a task.
func (a *App) StartInvestigationWithIntent(ctx context.Context, prompt, explicitScope string, supersedes bool) {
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
		// File-mode: no network scope needed when the user pointed at a local
		// directory or invoked /ctf (which runs in the local CTF sandbox).
		a.mu.Lock()
		hasExtraDirs := len(a.extraDirs) > 0
		isCTF := a.activeCTF
		a.mu.Unlock()
		var assets []string
		if isCTF {
			// Never infer a network scope from CTF prompts or file listings:
			// filenames like f4p.bin look like domains to the target extractor.
			scopeStr, assets = "", nil
		} else {
			extractedScope, foundAssets := ExtractTargetsFromPrompt(prompt)
			if scopeStr == "" {
				scopeStr = extractedScope
			}
			if scopeStr == "" && !hasExtraDirs {
				a.ui.Warn("No target or scope found in your request. Specify a domain, IP, CIDR, or URL (e.g. \"Investigate example.com\") or use /scope <target>.")
				return
			}
			if scopeStr == "" {
				// Offline/file-only session: never promote filename-like words
				// in the description to network assets.
				assets = nil
			} else {
				assets = foundAssets
				if len(assets) == 0 {
					assets = strings.Split(scopeStr, ",")
				}
			}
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
		// Clear session-scoped failure memory so a fresh session starts clean (W5 fix).
		a.failureMemory = nil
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
		if supersedes {
			st.SetTask(prompt)
			st.SetTasks(nil)
		} else {
			st.AddTask(prompt)
		}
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
// Routing mirrors the interactive router: local CTF/challenge requests reach the
// file-mode CTF workflow, investigation prompts need a resolvable scope, and
// conversational prompts are answered in chat.
func (a *App) RunSingleShot(ctx context.Context, prompt, explicitScope string) int {
	cls := a.classifyInput(prompt)

	a.mu.Lock()
	hasSession := a.state != nil
	hasPendingScope := a.pendingScope != ""
	a.mu.Unlock()

	// CTF/challenge requests carry their own local file scope, never a network
	// target, so they must reach the autonomous CTF workflow instead of the
	// chat fallback that a missing scope would otherwise trigger.
	if cls.Kind == intent.KindCTF && explicitScope == "" && !hasSession && !hasPendingScope {
		a.handleCTF(ctx, prompt)
		return a.awaitSingleShot(ctx)
	}

	if explicitScope == "" && !hasSession && !hasPendingScope {
		extractedScope, _ := ExtractTargetsFromPrompt(prompt)
		a.mu.Lock()
		hasExtraDirs := len(a.extraDirs) > 0
		a.mu.Unlock()
		if extractedScope == "" && !hasExtraDirs {
			if cls.Kind == intent.KindInvestigation {
				// An investigation request without any parsable target must fail
				// loudly in one-shot mode instead of silently answering in chat.
				a.ui.Warn("No target or scope found in your request. Specify a domain, IP, CIDR, or URL (e.g. \"Investigate example.com\") or use -scope <target>.")
				return 2
			}
			a.StartChat(ctx, prompt)
			return 0
		}
	}

	a.StartInvestigation(ctx, prompt, explicitScope)
	return a.awaitSingleShot(ctx)
}

// awaitSingleShot blocks until the active run finishes and maps its outcome to
// the CLI exit code.
func (a *App) awaitSingleShot(ctx context.Context) int {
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
