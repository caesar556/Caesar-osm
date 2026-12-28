package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/config"
)

func TestOutputParentFromPrompt(t *testing.T) {
	if got := outputParentFromPrompt(`Investigate example.com and save all results to "~/Desktop/OSM Results"`); got != "~/Desktop/OSM Results" {
		t.Fatalf("output parent = %q", got)
	}
	if got := outputParentFromPrompt("Investigate example.com"); got != "" {
		t.Fatalf("unexpected output parent = %q", got)
	}
}

func TestExportSessionCopiesCompleteRunUnderTargetFolder(t *testing.T) {
	source := t.TempDir()
	parent := t.TempDir()
	for rel, content := range map[string]string{
		"state.json":              "state",
		"example.com.md":          "recon map",
		"example.com.json":        "structured recon",
		"execution-journal.jsonl": "journal",
		"artifacts/page.txt":      "page evidence",
	} {
		path := filepath.Join(source, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	state := blackboard.New(filepath.Join(source, "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	app := NewApp(config.DefaultConfig(), "", t.TempDir(), NewUI(os.Stdout))
	app.sessionID, app.sessionDir, app.state = "session-1", source, state

	destination, err := app.exportSessionTo(parent)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(destination, filepath.Join("example.com", "session-1")) {
		t.Fatalf("destination = %q", destination)
	}
	for _, rel := range []string{
		"state.json", "example.com.md", "example.com.json",
		"execution-journal.jsonl", filepath.Join("artifacts", "page.txt"),
	} {
		if _, err := os.Stat(filepath.Join(destination, rel)); err != nil {
			t.Errorf("missing exported %s: %v", rel, err)
		}
	}
	if _, err := app.exportSessionTo(parent); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("repeat export error = %v", err)
	}
}
