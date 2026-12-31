package main

import (
	"bytes"
	"caesar-osm/modules/config"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestCTFResolveLocalPath verifies the path/archive resolution helper used by handleCTF.
func TestCTFResolveLocalPath(t *testing.T) {

	// Free-text and URL inputs should pass through unchanged.

	t.Run("empty arg", func(t *testing.T) {
		d, r := ctfResolveLocalPath("")
		if d != "" || r != "" {
			t.Fatalf("expected empty returns, got workDir=%q rest=%q", d, r)
		}
	})

	t.Run("URL passes through", func(t *testing.T) {
		d, r := ctfResolveLocalPath("https://example.com/ctf")
		if d != "" {
			t.Fatalf("expected no workDir for URL, got %q", d)
		}
		if r != "https://example.com/ctf" {
			t.Fatalf("expected rest=URL, got %q", r)
		}
	})

	t.Run("non-existent path treated as free text", func(t *testing.T) {
		d, r := ctfResolveLocalPath("/absolutely/does/not/exist/challenge.tar")
		if d != "" {
			t.Fatalf("expected no workDir for non-existent path, got %q", d)
		}
		if !strings.Contains(r, "challenge.tar") {
			t.Fatalf("expected rest to contain the original arg, got %q", r)
		}
	})

	// File found by searching parent directories of cwd.
	t.Run("file found in parent directory", func(t *testing.T) {
		parent := t.TempDir()
		child, err := os.MkdirTemp(parent, "sub")
		if err != nil {
			t.Fatal(err)
		}
		// Place a plain binary in the parent.
		bin := filepath.Join(parent, "challenge_parent")
		if err := os.WriteFile(bin, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Temporarily change cwd to the child.
		orig, _ := os.Getwd()
		if err := os.Chdir(child); err != nil {
			t.Skip("cannot chdir:", err)
		}
		defer func() { _ = os.Chdir(orig) }()

		d, _ := ctfResolveLocalPath("challenge_parent")
		if d != parent {
			t.Fatalf("expected parent dir %q, got %q", parent, d)
		}
	}) // Existing directory is returned as-is.

	t.Run("existing directory returned as-is", func(t *testing.T) {
		dir := t.TempDir()
		d, r := ctfResolveLocalPath(dir)
		abs, _ := filepath.Abs(dir)
		if d != abs {
			t.Fatalf("expected workDir=%q, got %q", abs, d)
		}
		if r != "" {
			t.Fatalf("expected no rest, got %q", r)
		}
	})

	t.Run("existing directory with trailing description", func(t *testing.T) {
		dir := t.TempDir()
		arg := dir + " exploit the binary"
		d, r := ctfResolveLocalPath(arg)
		abs, _ := filepath.Abs(dir)
		if d != abs {
			t.Fatalf("expected workDir=%q, got %q", abs, d)
		}
		if r != "exploit the binary" {
			t.Fatalf("expected rest=%q, got %q", "exploit the binary", r)
		}
	})

	// Tar archive extraction.

	t.Run("tar archive extracted", func(t *testing.T) {
		if _, err := exec.LookPath("tar"); err != nil {
			t.Skip("tar not available")
		}
		tmp := t.TempDir()
		contentFile := filepath.Join(tmp, "secret.txt")
		if err := os.WriteFile(contentFile, []byte("flag{test}"), 0o644); err != nil {
			t.Fatal(err)
		}
		tarPath := filepath.Join(tmp, "linux_chal.tar")
		if err := exec.Command("tar", "-cf", tarPath, "-C", tmp, "secret.txt").Run(); err != nil {
			t.Fatal("creating tar:", err)
		}

		d, r := ctfResolveLocalPath(tarPath)
		if d == "" {
			t.Fatal("expected a workDir after tar extraction, got empty string")
		}
		if r != "" {
			t.Fatalf("expected no rest text, got %q", r)
		}
		// The file extracted from the archive must be present in the destination.
		if _, err := os.Stat(filepath.Join(d, "secret.txt")); err != nil {
			t.Fatalf("expected extracted file at %s/secret.txt: %v", d, err)
		}
	})

	// A non-archive file exposes its parent directory.

	t.Run("binary file exposes parent directory", func(t *testing.T) {
		tmp := t.TempDir()
		bin := filepath.Join(tmp, "challenge")
		if err := os.WriteFile(bin, []byte("\x7fELF"), 0o755); err != nil {
			t.Fatal(err)
		}
		d, r := ctfResolveLocalPath(bin)
		abs, _ := filepath.Abs(tmp)
		if d != abs {
			t.Fatalf("expected parent dir %q, got %q", abs, d)
		}
		if r != "" {
			t.Fatalf("expected no rest, got %q", r)
		}
	})

	// Natural-language request where the archive name is not the first token.
	t.Run("archive named inside description", func(t *testing.T) {
		if _, err := exec.LookPath("tar"); err != nil {
			t.Skip("tar not available")
		}
		tmp := t.TempDir()
		sub := filepath.Join(tmp, "cat")
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sub, ".pass.txt"), []byte("1234"), 0o644); err != nil {
			t.Fatal(err)
		}
		tarPath := filepath.Join(tmp, "linux_chal.tar")
		if err := exec.Command("tar", "-cf", tarPath, "-C", tmp, "cat").Run(); err != nil {
			t.Fatal("creating tar:", err)
		}
		arg := fmt.Sprintf("solve this ctf %s and here the path %s", tarPath, tmp)
		d, r := ctfResolveLocalPath(arg)
		if d != filepath.Join(tmp, "linux_chal") {
			t.Fatalf("expected extracted dir, got %q", d)
		}
		if !strings.Contains(r, "solve this ctf") {
			t.Fatalf("expected description to be preserved, got %q", r)
		}
		if !fileExists(filepath.Join(d, "cat", ".pass.txt")) {
			t.Fatal("expected dotfile from archive to be extracted")
		}
		res := ctfResolvePaths(arg)
		if res.workDir != d {
			t.Fatalf("expected workDir %q, got %q", d, res.workDir)
		}
		if !slices.Contains(res.extraDirs, tmp) || !slices.Contains(res.extraDirs, d) {
			t.Fatalf("expected both parent and extracted dir in extraDirs, got %v", res.extraDirs)
		}
	})

	t.Run("missing first path falls through to later path", func(t *testing.T) {
		tmp := t.TempDir()
		if err := os.WriteFile(filepath.Join(tmp, "flag.txt"), []byte("flag{x}"), 0o644); err != nil {
			t.Fatal(err)
		}
		arg := filepath.Join(tmp, "missing.tar") + " and here the path " + tmp
		d, _ := ctfResolveLocalPath(arg)
		abs, _ := filepath.Abs(tmp)
		if d != abs {
			t.Fatalf("expected %q, got %q", abs, d)
		}
	})

	t.Run("prose words do not match unrelated directories", func(t *testing.T) {
		tmp := t.TempDir()
		// A directory named like an ordinary word from the prompt.
		if err := os.MkdirAll(filepath.Join(tmp, "here"), 0o755); err != nil {
			t.Fatal(err)
		}
		orig, _ := os.Getwd()
		if err := os.Chdir(tmp); err != nil {
			t.Skip("cannot chdir:", err)
		}
		defer func() { _ = os.Chdir(orig) }()
		d, _ := ctfResolveLocalPath("solve this ctf and put the flag here")
		if d != "" {
			t.Fatalf("expected no workDir for pure prose, got %q", d)
		}
	})
}

func TestCTFTaskPromptIncludesPlaybook(t *testing.T) {
	p := ctfTaskPrompt("/tmp/challenge", "solve this ctf linux_chal.tar")
	for _, want := range []string{
		"solve this ctf linux_chal.tar",
		"/tmp/challenge",
		"CRC-32",
		"background=true",
	} {
		if !strings.Contains(p, want) {
			t.Fatalf("expected prompt to contain %q, got:\n%s", want, p)
		}
	}
	p = ctfTaskPrompt("", "")
	if !strings.Contains(p, "current working directory") {
		t.Fatalf("expected default cwd prompt, got:\n%s", p)
	}
}

func TestCTFFileListingIncludesDotfiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".pass.txt"), []byte("1234"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "cat"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cat", "exec.zip"), []byte("PK"), 0o644); err != nil {
		t.Fatal(err)
	}
	list := ctfFileListing(dir)
	for _, want := range []string{".pass.txt (4 bytes)", "cat/", "cat/exec.zip (2 bytes)"} {
		if !strings.Contains(list, want) {
			t.Fatalf("expected listing to contain %q, got:\n%s", want, list)
		}
	}
	p := ctfTaskPrompt(dir, "solve this")
	if !strings.Contains(p, ".pass.txt") {
		t.Fatalf("expected prompt to include initial file listing, got:\n%s", p)
	}
}

func TestCTFStartsWithoutNetworkScope(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: "+string(mustJSON(map[string]any{
			"id": "1", "object": "chat.completion.chunk",
			"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "flag{test}"}}},
		}))+"\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.ActiveProvider = "local"
	cfg.MaxSteps = 3

	tmp := t.TempDir()
	challenge := filepath.Join(tmp, "challenge")
	if err := os.MkdirAll(challenge, 0o755); err != nil {
		t.Fatal(err)
	}
	// A filename that looks like a domain to the target extractor.
	if err := os.WriteFile(filepath.Join(challenge, "f4p.bin"), []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := NewApp(cfg, filepath.Join(tmp, "config.json"), filepath.Join(tmp, "runs"), NewUI(&out))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	app.HandleInput(ctx, "/ctf solve this ctf challenge and here the path "+tmp)

	if strings.Contains(out.String(), "No target or scope found") {
		t.Fatalf("unexpected scope warning:\n%s", out.String())
	}
	app.mu.Lock()
	st := app.state
	active := app.activeCTF
	app.mu.Unlock()
	if !active || st == nil {
		t.Fatalf("expected an active CTF investigation session, active=%v state=%v", active, st)
	}
	if st.Scope() != "" || len(st.Assets()) != 0 {
		t.Fatalf("expected empty network scope and assets for local CTF, got scope=%q assets=%v", st.Scope(), st.Assets())
	}
	if !strings.Contains(st.Task(), "CRC-32") || !strings.Contains(st.Task(), "f4p.bin") {
		t.Fatalf("expected CTF playbook and file listing in task, got %q", st.Task())
	}
	_ = app.CancelActive()
}

func TestNaturalLanguageCTFRequestStartsInvestigation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "data: "+string(mustJSON(map[string]any{
			"id": "1", "object": "chat.completion.chunk",
			"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "working"}}},
		}))+"\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.ActiveProvider = "local"
	cfg.MaxSteps = 2

	tmp := t.TempDir()
	var out bytes.Buffer
	app := NewApp(cfg, filepath.Join(tmp, "config.json"), filepath.Join(tmp, "runs"), NewUI(&out))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	app.HandleInput(ctx, "I want solve this ctf TeaserButton.exe in path "+tmp+" and give me the flag")
	if strings.Contains(out.String(), "don't have direct access") || strings.Contains(out.String(), "No target or scope found") {
		t.Fatalf("free-text CTF request was misrouted to chat:\n%s", out.String())
	}
	app.mu.Lock()
	st := app.state
	active := app.activeCTF
	mode := app.cfg.ApprovalMode
	app.mu.Unlock()
	if !active || st == nil {
		t.Fatalf("expected active CTF investigation, active=%v state=%v", active, st)
	}
	if st.Scope() != "" || mode != "yolo" {
		t.Fatalf("expected empty network scope and yolo approval, got scope=%q mode=%q", st.Scope(), mode)
	}
	if !strings.Contains(st.Task(), "ConfuserEx") {
		t.Fatalf("expected .NET/ConfuserEx playbook in task, got %q", st.Task())
	}
	_ = app.CancelActive()
}

// TestSingleShotCTFPromptRoutesToCTFWorkflow pins -prompt mode routing: a
// natural-language CTF request has no network target, so it must reach the CTF
// workflow instead of the chat fallback that a missing scope triggers.
func TestSingleShotCTFPromptRoutesToCTFWorkflow(t *testing.T) {
	srv := newSingleShotStreamServer(t, "working")
	defer srv.Close()

	cfg := config.DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.ActiveProvider = "local"
	cfg.MaxSteps = 2

	tmp := t.TempDir()
	challenge := filepath.Join(tmp, "challenge")
	if err := os.MkdirAll(challenge, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(challenge, "f4p.bin"), []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := NewApp(cfg, filepath.Join(tmp, "config.json"), filepath.Join(tmp, "runs"), NewUI(&out))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	code := app.RunSingleShot(ctx, "solve this ctf challenge in "+tmp+" and give me the flag", "")
	if code != 0 {
		t.Fatalf("expected exit code 0, got %d; output:\n%s", code, out.String())
	}
	app.mu.Lock()
	st := app.state
	active := app.activeCTF
	app.mu.Unlock()
	if !active || st == nil {
		t.Fatalf("expected CTF workflow from single-shot prompt, active=%v state=%v", active, st)
	}
	if st.Scope() != "" || len(st.Assets()) != 0 {
		t.Fatalf("expected empty network scope for local CTF, got scope=%q assets=%v", st.Scope(), st.Assets())
	}
	if !strings.Contains(st.Task(), "f4p.bin") {
		t.Fatalf("expected challenge file listing in CTF task, got %q", st.Task())
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
