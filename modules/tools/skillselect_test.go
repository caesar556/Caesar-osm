package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/toolmanager"
)

func TestSelectSkillsMatchesChallengeCategory(t *testing.T) {
	dir := t.TempDir()
	lessons := t.TempDir()
	for _, name := range []string{"ctf-reverse", "ctf-crypto", "ctf-forensics", "ctf-pwn", "ctf-web", "solve-challenge"} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "---\nname: " + name + "\ndescription: " + name + " playbook for related challenges.\n---\n\n# " + name + "\n\nStep one: inspect evidence.\n"
		if err := os.WriteFile(filepath.Join(p, "SKILL.md"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tool := &Tools{Extra: &Extra{Skills: dir, Lessons: lessons}}
	cases := []struct {
		task string
		want string
	}{
		{"Reverse engineer this obfuscated PE32 .exe binary and find the flag", "ctf-reverse"},
		{"Decrypt RSA AES XOR ciphertext and recover the flag", "ctf-crypto"},
		{"Extract hidden data from a PNG image with zsteg and inspect archive", "ctf-forensics"},
		{"Exploit a buffer overflow ROP chain with pwntools and gdb", "ctf-pwn"},
		{"Solve this CTF web challenge with SQL injection and JWT cookie", "ctf-web"},
	}
	for _, tc := range cases {
		matches := tool.SelectSkills(tc.task, 3)
		if len(matches) == 0 || matches[0].Name != tc.want {
			t.Fatalf("task %q: want %s, got %+v", tc.task, tc.want, matches)
		}
	}
	guidance := tool.OfferSkills("Reverse engineer this obfuscated PE32 .exe binary")
	if !strings.Contains(guidance, "ctf-reverse") || !strings.Contains(guidance, "Step one: inspect evidence") {
		t.Fatalf("active playbook guidance missing instructions: %s", guidance)
	}
	a, ok := tool.ActiveSkill()
	if !ok || a.Name != "ctf-reverse" {
		t.Fatalf("active skill not recorded: %+v ok=%v", a, ok)
	}
	// Fuzzy load resolves partial names to the matching playbook.
	res := tool.load(context.Background(), "ctf-revers")
	if !strings.Contains(res.Out, "resolved") || !strings.Contains(res.Out, "Step one") {
		t.Fatalf("fuzzy skill load failed: %s", res.Out)
	}
}

func TestWebPlaybooksAreDiscoverableWithManySkills(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"api-key-leaks", "headless-browser", "idor", "cors-misconfiguration"} {
		addSkill(t, dir, name, "---\ndescription: "+name+" web playbook.\n---\nUse for web application checks.\n")
	}
	for i := 0; i < 40; i++ {
		addSkill(t, dir, fmt.Sprintf("extra-%02d", i), "---\ndescription: unrelated playbook.\n---\nMisc.\n")
	}
	tool := &Tools{Extra: &Extra{Skills: dir}}
	schema := string(tool.Schema())
	for _, name := range []string{"api-key-leaks", "headless-browser", "idor"} {
		if !strings.Contains(schema, name) {
			t.Errorf("load description hides domain playbook %q", name)
		}
	}
	matches := tool.SelectSkills("Investigate Firebase firestore rules, localStorage guards and exposed API keys in a SPA", 4)
	got := map[string]bool{}
	for _, m := range matches {
		got[m.Name] = true
	}
	for _, want := range []string{"api-key-leaks", "headless-browser", "idor"} {
		if !got[want] {
			t.Errorf("web/Firebase signals did not select %q (got %+v)", want, matches)
		}
	}
}

func TestSaveLessonIsDiscoverable(t *testing.T) {
	lessons := t.TempDir()
	_, err := SaveLesson(lessons, "Recover: missing binwalk", "Recover missing binwalk",
		"Use when binwalk is missing during forensics challenges",
		"Failure: binwalk not found\nFix: tool_ensure ensure binwalk\n")
	if err != nil {
		t.Fatal(err)
	}
	sk := Skills(lessons)
	if len(sk) != 1 || sk[0].Name != "recover-missing-binwalk" {
		t.Fatalf("lesson not discoverable: %+v", sk)
	}
	tool := &Tools{Extra: &Extra{Skills: t.TempDir(), Lessons: lessons}}
	matches := tool.SelectSkills("binwalk is missing during this forensics challenge", 3)
	if len(matches) == 0 || matches[0].Source != "lesson" {
		t.Fatalf("learned lesson not ranked: %+v", matches)
	}
}

func TestToolStrategyReportsLocalInventory(t *testing.T) {
	runner := &mockStrategyRunner{}
	mgr := toolmanager.NewManager(toolmanager.NewRegistry(), runner, nil)
	tool := &Tools{toolMgr: mgr}
	g := tool.OfferToolStrategy(context.Background(), "Reverse engineer this PE32 binary and find the flag")
	if !strings.Contains(g, "available=[") || !strings.Contains(g, "file") || !strings.Contains(g, "install_hint") {
		t.Fatalf("tool strategy incomplete: %s", g)
	}
}

func TestToolStrategyRecommendsIlspycmdForDotNet(t *testing.T) {
	runner := &mockStrategyRunner{}
	mgr := toolmanager.NewManager(toolmanager.NewRegistry(), runner, nil)
	tool := &Tools{toolMgr: mgr}
	g := tool.OfferToolStrategy(context.Background(), "Solve this .NET ConfuserEx PE32 challenge and find the flag")
	if !strings.Contains(g, "tool_ensure") || !strings.Contains(g, "ilspycmd") {
		t.Fatalf("dotnet strategy should recommend tool_ensure ensure ilspycmd: %s", g)
	}
}

type mockStrategyRunner struct{}

func (mockStrategyRunner) Run(ctx context.Context, argv []string) (string, string, int, error) {
	if len(argv) >= 2 && argv[1] == "--version" {
		return "tool 1.0", "", 0, nil
	}
	return "", "", 0, nil
}
