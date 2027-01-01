package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"caesar-osm/modules/config"
	"caesar-osm/modules/eval"
	"caesar-osm/modules/tools"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("osm", flag.ContinueOnError)
	cfgPathFlag := fs.String("config", "", "path to config.json (default ~/.osm/config.json)")
	initCfgFlag := fs.Bool("init-config", false, "initialize default config.json if missing and exit")
	netSandboxFlag := fs.Bool("check-network-sandbox", false, "check the complete scoped network jail and exit")
	testProvFlag := fs.String("test-provider", "", "test connectivity to a configured provider (or 'active') and exit")
	providersFlag := fs.Bool("providers", false, "list configured providers and role assignments and exit")
	sessionsFlag := fs.Bool("sessions", false, "list saved Blackboard investigation sessions and exit")
	resumeFlag := fs.String("resume", "", "resume an existing session by ID or state.json path")
	scopeFlag := fs.String("scope", "", "explicit target scope allowlist (comma-separated hosts/CIDRs/wildcards)")
	promptFlag := fs.String("prompt", "", "run one natural-language investigation prompt non-interactively")
	modeFlag := fs.String("mode", "", "override approval mode (ask | auto_safe | yolo)")
	outputFlag := fs.String("output", "normal", "event output verbosity (normal | verbose | debug)")
	versionFlag := fs.Bool("version", false, "print version and exit")
	workDirFlag := fs.String("work-dir", "", "extra directory (outside cwd) the agent may read and write")
	evalFlag := fs.String("eval", "", "run the agent evaluation suite (all | conversation,decision,tools,security,autonomous,safety)")
	evalLiveFlag := fs.Bool("eval-live", false, "include live-model evaluation cases (requires configured provider credentials)")
	evalJSONFlag := fs.String("eval-json", "", "write structured evaluation results to PATH")
	evalMDFlag := fs.String("eval-md", "", "write generated evaluation tables to PATH")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *versionFlag {
		fmt.Printf("caesar-osm %s\n", appVersion)
		return 0
	}
	if *netSandboxFlag {
		if err := tools.NetJailWorks(); err != nil {
			fmt.Fprintf(os.Stderr, "network sandbox unavailable: %v\n", err)
			return 1
		}
		fmt.Println("scoped network sandbox ready")
		return 0
	}

	cfgPath := *cfgPathFlag
	if cfgPath == "" {
		var err error
		cfgPath, err = config.DefaultPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "osm: %v\n", err)
			return 2
		}
	}

	ui := NewUI(os.Stdout)

	// Agent evaluation command: offline deterministic fixtures by default,
	// live-model cases only when explicitly enabled with -eval-live.
	evalRequested := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "eval" {
			evalRequested = true
		}
	})
	if evalRequested {
		var cats []string
		if strings.TrimSpace(*evalFlag) != "" && !strings.EqualFold(strings.TrimSpace(*evalFlag), "all") {
			for _, c := range strings.Split(*evalFlag, ",") {
				cats = append(cats, strings.TrimSpace(c))
			}
		}
		env := fmt.Sprintf("%s / %s / %s", runtime.Version(), runtime.GOOS, appVersion)
		timeout := 3 * time.Minute
		if *evalLiveFlag {
			timeout = 10 * time.Minute
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		res := eval.Run(ctx, cats, *evalLiveFlag, env)
		fmt.Print(eval.RenderMarkdown(res))
		if *evalJSONFlag != "" {
			raw, err := eval.RenderJSON(res)
			if err != nil || os.WriteFile(*evalJSONFlag, []byte(raw), 0o600) != nil {
				ui.Err("Failed to write evaluation JSON")
				return 2
			}
		}
		if *evalMDFlag != "" {
			if os.WriteFile(*evalMDFlag, []byte(eval.RenderMarkdown(res)), 0o600) != nil {
				ui.Err("Failed to write evaluation Markdown")
				return 2
			}
		}
		if res.Totals.Failed > 0 || res.Totals.Blocked > 0 {
			return 1
		}
		return 0
	}

	if *initCfgFlag {
		created, err := config.Init(cfgPath)
		if err != nil {
			ui.Err("Failed to initialize config: " + err.Error())
			return 2
		}
		if created {
			ui.Success("Created default configuration at " + cfgPath)
		} else {
			ui.Info("Configuration already exists at " + cfgPath)
		}
		return 0
	}

	// Ensure default config exists on first run.
	if _, err := config.Init(cfgPath); err != nil {
		ui.Err("Failed to initialize default config: " + err.Error())
		return 2
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		ui.Err("Failed to load config: " + err.Error())
		return 2
	}
	if *modeFlag != "" {
		cfg.ApprovalMode = *modeFlag
		if err := cfg.Validate(); err != nil {
			ui.Err(err.Error())
			return 2
		}
	}

	runsDir, err := DefaultRunsDir()
	if err != nil {
		ui.Err(err.Error())
		return 2
	}

	app := NewApp(cfg, cfgPath, runsDir, ui)
	app.outputMode = ParseOutputMode(*outputFlag)

	if *workDirFlag != "" {
		abs, err := filepath.Abs(*workDirFlag)
		if err != nil {
			ui.Err("Invalid --work-dir: " + err.Error())
			return 2
		}
		app.extraDirs = []string{abs}
		// File-only mode: no network scope, nothing risky to approve. Default to yolo
		// unless the user already set a mode explicitly.
		if *modeFlag == "" && cfg.ApprovalMode == "" {
			cfg.ApprovalMode = "yolo"
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		var lastInt time.Time
		for sig := range sigCh {
			if sig == syscall.SIGINT && app.running.Load() {
				if !lastInt.IsZero() && time.Since(lastInt) < 3*time.Second {
					restoreTerminalState()
					cancel()
					os.Exit(2)
				}
				lastInt = time.Now()
				app.CancelActive()
				continue
			}
			restoreTerminalState()
			cancel()
			os.Exit(2)
		}
	}()

	if *providersFlag {
		ui.PrintProviders(cfg)
		return 0
	}

	if *testProvFlag != "" {
		name := *testProvFlag
		if name == "active" {
			name = cfg.ActiveProvider
		}
		app.testProvider(ctx, name)
		return 0
	}

	if *sessionsFlag {
		app.listSessions()
		return 0
	}

	if *resumeFlag != "" {
		if err := app.ResumeSession(*resumeFlag); err != nil {
			ui.Err("Resume failed: " + err.Error())
			return 2
		}
	} else if *scopeFlag != "" {
		app.setScope(*scopeFlag)
	}

	if *promptFlag != "" {
		return app.RunSingleShot(ctx, *promptFlag, *scopeFlag)
	}

	return app.RunInteractive(ctx)
}
