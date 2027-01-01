package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/config"
	"caesar-osm/modules/tools"
)

// Live, provider-backed capability validation. Run with:
//
//	OSM_LIVE_E2E=1 PATH=/usr/local/libexec/osm-bwrap:$PATH go test ./cmd/osm -run TestLiveCapabilities -count=1 -v -timeout 10m
//
// Exercises the real configured LLM, bubblewrap/network jail, real tool manager
// installs, real web research, real skill selection and failure recovery.
func TestLiveCapabilities(t *testing.T) {
	if os.Getenv("OSM_LIVE_E2E") != "1" {
		t.Skip("set OSM_LIVE_E2E=1 to run live provider-backed capability validation")
	}
	path, err := config.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ApprovalMode = "yolo"
	cfg.MaxSteps = 12
	app := NewApp(cfg, "", t.TempDir(), NewUI(&strings.Builder{}))
	app.sessionDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(app.sessionDir, "jail-home"), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()

	bus := NewEventBus()
	eng, err := app.buildEngine(bus)
	if err != nil {
		t.Fatalf("buildEngine: %v", err)
	}
	tTools := eng.Tools
	if tTools == nil {
		t.Fatal("engine has no tools")
	}
	if tTools.Extra != nil {
		tTools.Extra.Skills = "/home/bilal/.osm/skills"
	}

	// 1. Skill discovery and deterministic selection from task text.
	task := "Reverse engineer this obfuscated PE32 .exe binary and recover the flag"
	guidance := tTools.Offer(ctx, task)
	if !strings.Contains(guidance, "ctf-reverse") || !strings.Contains(guidance, "Active playbook") {
		t.Fatalf("skill selection did not influence guidance: %.400s", guidance)
	}
	t.Logf("SKILL_SELECTION: active playbook=ctf-reverse guidance_chars=%d", len(guidance))

	// 2. Tool Manager: inspect available local tool.
	inspect := callReg(tTools, ctx, "tool_ensure", `{"action":"inspect","name":"file"}`)
	if !strings.Contains(inspect.Out, `"AVAILABLE"`) {
		t.Fatalf("expected file AVAILABLE, got %s", inspect.Out)
	}
	t.Logf("TOOL_INSPECT: %s", strings.ReplaceAll(inspect.Out, "\n", " "))

	// 3. Tool Manager: real isolated install of a missing tool via pipx.
	ensure := callReg(tTools, ctx, "tool_ensure", `{"action":"ensure","name":"sqlmap"}`)
	t.Logf("TOOL_ENSURE_SQLMAP: %s", strings.ReplaceAll(ensure.Out, "\n", " "))
	if !strings.Contains(ensure.Out, `"INSTALLED"`) && !strings.Contains(ensure.Out, `"AVAILABLE"`) {
		t.Fatalf("isolated install did not verify: %s", ensure.Out)
	}

	// 4. Failure recovery with real web research + missing-tool install + retry.
	rec := callReg(tTools, ctx, "failure_recover", `{"action":"recover","tool":"sqlmap","command":"sqlmap --version","exit_code":127,"stderr":"bash: sqlmap: command not found"}`)
	t.Logf("FAILURE_RECOVER: recovered=%v attempts=%d sources=%d reason=%q",
		strings.Contains(rec.Out, `"recovered": true`), strings.Count(rec.Out, `"failure":`),
		strings.Count(rec.Out, `"url":`), extractJSONString(rec.Out, "reason"))
	if !strings.Contains(rec.Out, `"recovered": true`) || !strings.Contains(rec.Out, `"sources"`) {
		t.Fatalf("failure recovery or research failed: %.600s", rec.Out)
	}

	// 5. Technique research on an unfamiliar CTF technique (untrusted hypotheses only).
	tech := callReg(tTools, ctx, "failure_recover", `{"action":"research_technique","technique":"ConfuserEx opaque switch state machine deobfuscation"}`)
	t.Logf("TECHNIQUE_RESEARCH: available=%v sources=%d first_url=%q",
		strings.Contains(tech.Out, `"available": true`), strings.Count(tech.Out, `"url":`), firstResearchURL(tech.Out))
	if !strings.Contains(tech.Out, `"available": true`) || !strings.Contains(tech.Out, "github.com") {
		t.Fatalf("technique research returned no real sources: %.600s", tech.Out)
	}

	// 6. Privileged install blocked with exact sudo command hint (never executed).
	tTools.Ask = func(ctx context.Context, tool, input string) bool {
		if strings.HasPrefix(input, "PRIVILEGED_INSTALL ") {
			return false
		}
		return true
	}
	priv := callReg(tTools, ctx, "tool_ensure", `{"action":"ensure","name":"monodis"}`)
	t.Logf("PRIVILEGED_BLOCKED: %s", strings.ReplaceAll(priv.Out, "\n", " "))
	if !strings.Contains(priv.Out, "user approval denied") || !strings.Contains(priv.Out, "sudo apt-get install") {
		t.Fatalf("expected BLOCKED with exact sudo hint: %s", priv.Out)
	}

	// 7. Verified lesson saved by recovery is now discoverable.
	if home, _ := os.UserHomeDir(); home != "" {
		lessons := tTools.SelectSkills("sqlmap command not found during local security task", 5)
		found := false
		for _, m := range lessons {
			if m.Source == "lesson" {
				found = true
			}
		}
		if !found {
			t.Fatalf("recovery lesson not discoverable: %+v", lessons)
		}
		b, _ := json.Marshal(lessons)
		t.Logf("LESSONS: %s", b)
	}
}

func callReg(t *tools.Tools, ctx context.Context, name, args string) tools.Result {
	res, _ := t.Registry().Execute(ctx, name, args)
	return res
}

func extractJSONString(raw, key string) string {
	var m map[string]any
	if json.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

func firstResearchURL(raw string) string {
	var m struct {
		Sources []struct{ URL string } `json:"sources"`
	}
	if json.Unmarshal([]byte(raw), &m) == nil && len(m.Sources) > 0 {
		return m.Sources[0].URL
	}
	return ""
}
