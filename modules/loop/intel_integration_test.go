package loop

import (
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/intel"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
)

func TestEngineIntelIntegration(t *testing.T) {
	base := t.TempDir()
	mgr, _, err := intel.NewManager(filepath.Join(base, "mem"), filepath.Join(base, "reports"))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := mgr.RecordFeedback(intel.UserFeedback{
		Section:  intel.SectionUserPreferences,
		TopicKey: "concise_reports",
		Title:    "Keep PoCs minimal",
		Content:  "Prefer minimal non-destructive PoCs first.",
	}); err != nil {
		t.Fatalf("RecordFeedback: %v", err)
	}

	st := blackboard.New(filepath.Join(base, "state.json"), "Assess example.com", "example.com", []string{"example.com"})
	sc, err := scope.Parse("example.com")
	if err != nil {
		t.Fatalf("scope.Parse: %v", err)
	}
	tl := &tools.Tools{}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUnknown))

	eng := &Engine{
		Tools:  tl,
		State:  st,
		Intel:  mgr,
		Domain: "example.com",
	}

	// Simulate a tool execution recorded via recordCall.
	eng.recordCall(
		tools.Call{Name: "http_request", Args: `{"method":"GET","url":"https://example.com"}`},
		tools.Result{Input: "GET https://example.com", Out: "HTTP/1.1 200 OK\nX-Powered-By: Express\nvulnerable=true", Ran: true},
		"HTTP/1.1 200 OK",
	)

	// Simulate a confirmed verdict and a rejected verdict.
	execs := st.Log()
	if len(execs) != 1 {
		t.Fatalf("expected 1 blackboard exec, got %d", len(execs))
	}
	eng.record(evidence.Verdict{Claim: "CVE-2024-0001", OK: true, ExecID: execs[0].ID})
	eng.record(evidence.Verdict{Claim: "SQL Injection", OK: false, Reason: "not found in output"})

	status, err := eng.finish("solved", "")
	if err != nil || status != "solved" {
		t.Fatalf("finish: status=%q err=%v", status, err)
	}

	// Verify domain workspace persisted confirmed finding, rejected hypothesis, and preserved tool output.
	ws, brief, _, err := mgr.ResumeEngagement("example.com")
	if err != nil {
		t.Fatalf("ResumeEngagement: %v", err)
	}
	ds := ws.State()
	if len(ds.ConfirmedFindings) != 1 || ds.ConfirmedFindings[0].VulnerabilityType != "CVE-2024-0001" {
		t.Fatalf("unexpected confirmed findings: %+v", ds.ConfirmedFindings)
	}
	if len(ds.Hypotheses) != 1 || ds.Hypotheses[0].Status != "rejected" {
		t.Fatalf("unexpected hypotheses: %+v", ds.Hypotheses)
	}
	if !strings.Contains(brief, "Keep PoCs minimal") || !strings.Contains(brief, "CVE-2024-0001") {
		t.Fatalf("resume brief missing expected memory/finding:\n%s", brief)
	}
}
