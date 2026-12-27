package loop

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/evidence"
)

func TestCoverageCompletionRequiresRecordedEvidence(t *testing.T) {
	st := blackboard.New("test", "test api.test", "api.test", []string{"api.test"})
	m := coverage.NewMatrix()
	cell := m.Upsert(coverage.CoverageCell{Asset: "api.test", Endpoint: "/users/2", VulnClass: "idor"})
	eng := &Engine{State: st, CoverageMatrix: m}
	eng.RecordCoverageUpdate(cell, coverage.StatusCompleted)
	if got, _ := m.Get(cell.ID); got.Status != coverage.StatusNotTested {
		t.Fatalf("unguarded completion stored: %+v", got)
	}

	ex := st.AddExecForTarget("http_request", "https://api.test/users/2", "GET https://api.test/users/2", "HTTP/1.1 403 Forbidden", true, "api.test")
	st.SetExecArgs(ex.ID, `{"method":"GET","url":"https://api.test/users/2"}`)
	st.SetExecRuntime(ex.ID, 22, 17*time.Millisecond, true)
	args, _ := json.Marshal(map[string]any{"cell_id": cell.ID, "status": "COMPLETED", "outcome": "NEGATIVE", "assessment": "The scoped request returned 403; the tested access path was denied.", "exec_ids": []string{ex.ID}})
	r := eng.assessCoverage(string(args))
	if r.Out == "" {
		t.Fatalf("assessment failed: %+v", r)
	}
	got, _ := m.Get(cell.ID)
	if got.Status != coverage.StatusCompleted || got.Outcome != "NEGATIVE" || len(got.Evidence) != 1 {
		t.Fatalf("negative test should complete with evidence: %+v", got)
	}
	if st.Execs()[0].ExitCode != 22 || !st.Execs()[0].ExitKnown || !st.Execs()[0].OutputCaptured {
		t.Fatalf("runtime evidence missing: %+v", st.Execs()[0])
	}
}

func TestCoverageCompletionRejectsMismatchedScopeAndUnverifiedFinding(t *testing.T) {
	st := blackboard.New("test", "test api.test", "api.test", []string{"api.test"})
	m := coverage.NewMatrix()
	cell := m.Upsert(coverage.CoverageCell{Asset: "api.test", Endpoint: "/users/2", VulnClass: "idor"})
	eng := &Engine{State: st, CoverageMatrix: m}
	ex := st.AddExecForTarget("http_request", "https://api.test/users/2", "GET https://api.test/users/2", "possible data", true, "other.test")
	st.SetExecArgs(ex.ID, `{"method":"GET","url":"https://api.test/users/2"}`)
	st.SetExecRuntime(ex.ID, 0, time.Millisecond, true)
	args, _ := json.Marshal(map[string]any{"cell_id": cell.ID, "status": "COMPLETED", "outcome": "FINDING", "assessment": "Possible data was observed.", "exec_ids": []string{ex.ID}})
	if r := eng.assessCoverage(string(args)); r.Out == "" {
		t.Fatal("expected scope mismatch rejection")
	}
	got, _ := m.Get(cell.ID)
	if got.Status != coverage.StatusNotTested {
		t.Fatalf("rejected evidence changed cell: %+v", got)
	}
	// Add a fresh in-scope execution: a finding completion still needs an accepted verdict.
	ex = st.AddExecForTarget("http_request", "https://api.test/users/2", "GET https://api.test/users/2", "possible data", true, "api.test")
	st.SetExecArgs(ex.ID, `{"method":"GET","url":"https://api.test/users/2"}`)
	st.SetExecRuntime(ex.ID, 0, time.Millisecond, true)
	args, _ = json.Marshal(map[string]any{"cell_id": cell.ID, "status": "COMPLETED", "outcome": "FINDING", "assessment": "Possible data was observed.", "exec_ids": []string{ex.ID}})
	if r := eng.assessCoverage(string(args)); r.Out == "" {
		t.Fatal("expected unverified finding rejection")
	}
	st.Find(evidence.Verdict{Claim: "IDOR", OK: true, ExecID: ex.ID})
	if r := eng.assessCoverage(string(args)); r.Out == "" {
		t.Fatal("accepted finding evidence should complete")
	}
}

func TestRestoreCoverageDowngradesUnverifiableSavedCompletion(t *testing.T) {
	st := blackboard.New("test", "test api.test", "api.test", []string{"api.test"})
	m := coverage.NewMatrix()
	cell := m.Upsert(coverage.CoverageCell{Asset: "api.test", Endpoint: "/users/2", VulnClass: "idor"})
	cell.Status, cell.Outcome, cell.Assessment = coverage.StatusCompleted, "NEGATIVE", "old completion claim"
	cell.Evidence = []coverage.EvidenceRef{{ExecID: "missing-execution"}}
	m.Record(cell, coverage.StatusCompleted)
	st.SetCoverage(m.Cells())
	eng := &Engine{State: st, CoverageMatrix: m}
	eng.RestoreCoverage()
	got, _ := m.Get(cell.ID)
	if got.Status != coverage.StatusNotTested || got.Outcome != "" || !strings.Contains(got.Reason, "reset") {
		t.Fatalf("unverifiable completion survived restore: %+v", got)
	}
	if st.Coverage()[0].Status != coverage.StatusNotTested {
		t.Fatalf("downgrade was not persisted: %+v", st.Coverage())
	}
}
