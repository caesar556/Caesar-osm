package events

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEventNormalizeAndCriticality(t *testing.T) {
	ev := Event{
		Type:   TaskStarted,
		Source: "orchestrator",
	}
	ev.Normalize()
	if ev.ID == "" {
		t.Fatal("expected generated ID")
	}
	if ev.SchemaVersion != SchemaVersion {
		t.Fatalf("schema version = %d, want %d", ev.SchemaVersion, SchemaVersion)
	}
	if ev.Severity != SeverityInfo {
		t.Fatalf("severity = %q, want %q", ev.Severity, SeverityInfo)
	}
	if ev.Timestamp.IsZero() {
		t.Fatal("expected non-zero timestamp")
	}
	if !ev.IsCritical() {
		t.Fatal("expected task.started to be critical")
	}

	nonCrit := Event{Type: AnalysisUpdated, Severity: SeverityInfo}
	if nonCrit.IsCritical() {
		t.Fatal("expected analysis.updated (info) to be non-critical")
	}
	warn := Event{Type: AnalysisUpdated, Severity: SeverityWarn}
	if !warn.IsCritical() {
		t.Fatal("expected warn event to be critical")
	}
}

func TestHubFanOut(t *testing.T) {
	var gotA, gotB []Event
	hub := NewHub(
		SinkFunc(func(ev Event) { gotA = append(gotA, ev) }),
		SinkFunc(func(ev Event) { gotB = append(gotB, ev) }),
	)
	hub.Emit(Event{
		InvestigationID: "inv-1",
		TaskID:          "task-1",
		Type:            EvidenceAccepted,
		Source:          "evidence-gate",
		Message:         "accepted",
		Payload:         map[string]any{"exec_id": "exec-0001"},
	})
	if len(gotA) != 1 || len(gotB) != 1 {
		t.Fatalf("got %d and %d events, want 1 each", len(gotA), len(gotB))
	}
	if gotA[0].ID != gotB[0].ID {
		t.Fatalf("mismatched event IDs: %q vs %q", gotA[0].ID, gotB[0].ID)
	}
}

func TestJSONLSink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	sink, err := NewJSONLSink(path)
	if err != nil {
		t.Fatal(err)
	}
	sink.Emit(Event{Type: InvestigationStarted, Source: "app", InvestigationID: "inv-42"})
	sink.Emit(Event{Type: InvestigationCompleted, Source: "app", InvestigationID: "inv-42"})
	if err := sink.LastError(); err != nil {
		t.Fatalf("unexpected sink error: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines, want 2", len(lines))
	}
	var ev Event
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Type != InvestigationStarted || ev.InvestigationID != "inv-42" || ev.SchemaVersion != SchemaVersion {
		t.Fatalf("unexpected event: %+v", ev)
	}
}
