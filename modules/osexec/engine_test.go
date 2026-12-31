package osexec

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/scope"
)

func newTestEngine(t *testing.T, pol *scope.Policy) *Engine {
	t.Helper()
	work := t.TempDir()
	eng, err := New(Config{
		WorkDir:             work,
		AllowDirectFallback: true,
		DefaultTimeout:      5 * time.Second,
		MaxTimeout:          30 * time.Second,
		MaxStreamBytes:      256,
		Policy:              pol,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(eng.Close)
	return eng
}

func TestExecPipelineAndSeparateStreams(t *testing.T) {
	eng := newTestEngine(t, nil)
	res := eng.Exec(context.Background(), ExecRequest{
		Command: "echo out_line | tr a-z A-Z; echo err_line >&2; exit 7",
	})
	if res.ExitCode != 7 {
		t.Fatalf("expected exit code 7, got %d (err=%s)", res.ExitCode, res.Error)
	}
	if strings.TrimSpace(res.Stdout) != "OUT_LINE" {
		t.Fatalf("unexpected stdout: %q", res.Stdout)
	}
	if strings.TrimSpace(res.Stderr) != "err_line" {
		t.Fatalf("unexpected stderr: %q", res.Stderr)
	}
	if res.ExecID == "" || res.Cwd == "" || res.Isolation == "" {
		t.Fatalf("expected structured metadata, got %+v", res)
	}
}

func TestExecEnvArgsAndCwdContainment(t *testing.T) {
	eng := newTestEngine(t, nil)
	sub := filepath.Join(eng.cfg.WorkDir, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}

	res := eng.Exec(context.Background(), ExecRequest{
		Command: "pwd && echo $FOO",
		Cwd:     sub,
		Env:     map[string]string{"FOO": "bar_val"},
	})
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "bar_val") || !strings.Contains(res.Stdout, "sub") {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Direct binary + Args
	resArgs := eng.Exec(context.Background(), ExecRequest{
		Command: "printf",
		Args:    []string{"%s-%s", "hello", "world"},
	})
	if resArgs.ExitCode != 0 || resArgs.Stdout != "hello-world" {
		t.Fatalf("unexpected args result: %+v", resArgs)
	}

	// Cwd outside workspace must be blocked
	outside := eng.Exec(context.Background(), ExecRequest{
		Command: "pwd",
		Cwd:     "/etc",
	})
	if outside.Blocked == "" {
		t.Fatalf("expected /etc cwd to be blocked, got %+v", outside)
	}

	// Symlink escape must be blocked
	linkPath := filepath.Join(eng.cfg.WorkDir, "escape")
	if err := os.Symlink("/tmp", linkPath); err == nil {
		symRes := eng.Exec(context.Background(), ExecRequest{
			Command: "pwd",
			Cwd:     linkPath,
		})
		if symRes.Blocked == "" {
			t.Fatalf("expected symlink escape cwd to be blocked, got %+v", symRes)
		}
	}

	// Dangerous env var must be blocked
	badEnv := eng.Exec(context.Background(), ExecRequest{
		Command: "echo hi",
		Env:     map[string]string{"LD_PRELOAD": "/tmp/evil.so"},
	})
	if badEnv.Blocked == "" {
		t.Fatalf("expected LD_PRELOAD to be blocked, got %+v", badEnv)
	}

	// Dangerous command must be blocked
	badCmd := eng.Exec(context.Background(), ExecRequest{
		Command: "rm -rf /",
	})
	if badCmd.Blocked == "" {
		t.Fatalf("expected rm -rf / to be blocked, got %+v", badCmd)
	}
}

func TestExecScopeEnforcement(t *testing.T) {
	sc, err := scope.Parse("127.0.0.1,localhost")
	if err != nil {
		t.Fatal(err)
	}
	pol := scope.NewPolicy(sc, scope.SourceUnknown)
	eng := newTestEngine(t, pol)

	blocked := eng.Exec(context.Background(), ExecRequest{
		Command: "curl -s https://evil.example.com/",
	})
	if blocked.Blocked == "" {
		t.Fatalf("expected out-of-scope curl to be blocked, got %+v", blocked)
	}

	allowed := eng.Exec(context.Background(), ExecRequest{
		Command: "echo local_ok",
	})
	if allowed.Blocked != "" || allowed.ExitCode != 0 {
		t.Fatalf("expected local echo to succeed, got %+v", allowed)
	}
}

func TestNetworkExecutionRequiresScopedWrapper(t *testing.T) {
	_, err := New(Config{WorkDir: t.TempDir(), Net: true, AllowDirectFallback: false})
	if err == nil || !strings.Contains(err.Error(), "scoped network jail") {
		t.Fatalf("network-enabled os_exec must fail closed without a scoped wrapper, got err=%v", err)
	}
}

func TestExecTimeoutAndTruncationSpill(t *testing.T) {
	eng := newTestEngine(t, nil)

	// Timeout
	toRes := eng.Exec(context.Background(), ExecRequest{
		Command:        "sleep 5",
		TimeoutSeconds: 1,
	})
	if !toRes.TimedOut {
		t.Fatalf("expected timeout, got %+v", toRes)
	}

	// Truncation + spill
	bigRes := eng.Exec(context.Background(), ExecRequest{
		Command: "python3 -c 'print(\"A\"*1000)'",
	})
	if bigRes.ExitCode != 0 || !bigRes.StdoutTruncated || bigRes.StdoutSpill == "" {
		t.Fatalf("expected stdout truncation + spill, got %+v", bigRes)
	}
	data, err := os.ReadFile(bigRes.StdoutSpill)
	if err != nil || len(data) < 1000 {
		t.Fatalf("expected full spill file, err=%v len=%d", err, len(data))
	}
}

func TestRunScriptBashAndPython(t *testing.T) {
	eng := newTestEngine(t, nil)

	// Trivial one-liner should be nudged/blocked unless Force=true
	triv := eng.RunScript(context.Background(), ScriptRequest{
		Language: "bash",
		Content:  "ls -la",
	})
	if triv.Blocked == "" {
		t.Fatalf("expected trivial script to be blocked without Force, got %+v", triv)
	}

	// Multi-step bash script with args and env
	bashRes := eng.RunScript(context.Background(), ScriptRequest{
		Language: "bash",
		Name:     "greet",
		Content:  "#!/usr/bin/env bash\necho \"arg1=$1\"\necho \"env=$MY_VAR\"\n",
		Args:     []string{"alpha"},
		Env:      map[string]string{"MY_VAR": "beta"},
	})
	if bashRes.ExitCode != 0 || !strings.Contains(bashRes.Stdout, "arg1=alpha") || !strings.Contains(bashRes.Stdout, "env=beta") {
		t.Fatalf("unexpected bash script result: %+v", bashRes)
	}
	if !strings.HasPrefix(bashRes.ScriptPath, eng.cfg.ScriptsDir) {
		t.Fatalf("expected script in ScriptsDir %q, got %q", eng.cfg.ScriptsDir, bashRes.ScriptPath)
	}

	// Python script
	pyRes := eng.RunScript(context.Background(), ScriptRequest{
		Language: "python",
		Name:     "calc",
		Content:  "import sys\nprint('sum=' + str(int(sys.argv[1]) + int(sys.argv[2])))\n",
		Args:     []string{"19", "23"},
	})
	if pyRes.ExitCode != 0 || strings.TrimSpace(pyRes.Stdout) != "sum=42" {
		t.Fatalf("unexpected python script result: %+v", pyRes)
	}
}

func TestBackgroundProcessLifecycle(t *testing.T) {
	eng := newTestEngine(t, nil)

	bg := eng.Exec(context.Background(), ExecRequest{
		Command:    "echo started; sleep 30",
		Background: true,
	})
	if !bg.Background || bg.ProcID == "" || bg.PID <= 0 {
		t.Fatalf("expected background proc started, got %+v", bg)
	}

	list := eng.ManageProc(context.Background(), ProcRequest{Action: "list"})
	if len(list.Processes) != 1 || list.Processes[0].Status != "running" {
		t.Fatalf("expected 1 running process, got %+v", list)
	}

	// The sandboxed process may take arbitrarily long to start under heavy
	// parallel test load, so poll the stdout log with a bounded deadline
	// instead of relying on a fixed sleep.
	deadline := time.Now().Add(10 * time.Second)
	var out ProcResult
	for {
		out = eng.ManageProc(context.Background(), ProcRequest{Action: "output", ProcID: bg.ProcID})
		if strings.Contains(out.Stdout, "started") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 'started' in proc stdout, got %+v", out)
		}
		time.Sleep(50 * time.Millisecond)
	}

	killed := eng.ManageProc(context.Background(), ProcRequest{Action: "kill", ProcID: bg.ProcID})
	if killed.Process == nil || killed.Process.Status != "killed" {
		t.Fatalf("expected killed status, got %+v", killed)
	}
}

func TestDiscoverEnvironment(t *testing.T) {
	eng := newTestEngine(t, nil)
	info := eng.Discover(context.Background(), DiscoverRequest{
		Tools: []string{"bash", "nonexistent_tool_xyz_12345"},
	})
	if info.OS == "" || info.WorkDir == "" || len(info.Interpreters) == 0 || len(info.AvailableTools) == 0 {
		t.Fatalf("expected populated EnvInfo, got %+v", info)
	}
	if len(info.MissingTools) != 1 || info.MissingTools[0] != "nonexistent_tool_xyz_12345" {
		t.Fatalf("expected missing tool reported, got %+v", info.MissingTools)
	}
}

func TestExtraDirsVisibleAndAllowed(t *testing.T) {
	work := t.TempDir()
	extra := t.TempDir()
	if err := os.WriteFile(filepath.Join(extra, "flag.txt"), []byte("flag{test}"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Config{
		WorkDir:             work,
		ExtraDirs:           []string{extra},
		AllowDirectFallback: true,
		DefaultTimeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(eng.Close)

	res := eng.Exec(context.Background(), ExecRequest{
		Command: "cat flag.txt",
		Cwd:     extra,
	})
	if res.ExitCode != 0 || strings.TrimSpace(res.Stdout) != "flag{test}" {
		t.Fatalf("expected extra dir to be readable and usable as cwd, got %+v", res)
	}
	if eng.bwrapOK && res.Isolation != "bwrap" {
		t.Fatalf("expected bwrap isolation, got %q", res.Isolation)
	}
	info := eng.Discover(context.Background(), DiscoverRequest{})
	if len(info.ExtraDirs) != 1 || info.ExtraDirs[0] != extra {
		t.Fatalf("expected extra dir in EnvInfo, got %v", info.ExtraDirs)
	}
}
