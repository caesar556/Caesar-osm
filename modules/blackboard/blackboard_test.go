package blackboard

import (
	"caesar-osm/modules/evidence"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNewState(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	if s == nil {
		t.Fatal("New returned nil")
	}
	if s.Task() != "task" {
		t.Errorf("want task='task', got %q", s.Task())
	}
	if s.Scope() != "scope" {
		t.Errorf("want scope='scope', got %q", s.Scope())
	}
	if len(s.Assets()) != 1 || s.Assets()[0] != "127.0.0.1" {
		t.Errorf("want assets=['127.0.0.1'], got %v", s.Assets())
	}
	if s.Attempt() != 1 {
		t.Errorf("want attempt=1, got %d", s.Attempt())
	}
	if s.Steps() != 0 {
		t.Errorf("want steps=0, got %d", s.Steps())
	}
	if s.Status() != "running" {
		t.Errorf("want status='running', got %q", s.Status())
	}
}

func TestNewStateWithPath(t *testing.T) {
	s := New("/path/to/state.json", "task", "scope", []string{"host1", "host2"})
	if s.Path() != "/path/to/state.json" {
		t.Errorf("want path='/path/to/state.json', got %q", s.Path())
	}
}

func TestStateVersion(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	ver1 := s.Version()
	s.Step()
	ver2 := s.Version()
	if ver2 <= ver1 {
		t.Errorf("want version to increase after Step(), got %d -> %d", ver1, ver2)
	}
}

func TestStateSetters(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})

	s.SetTask("new task")
	if s.Task() != "new task" {
		t.Errorf("want task='new task', got %q", s.Task())
	}

	s.SetScope("new scope")
	if s.Scope() != "new scope" {
		t.Errorf("want scope='new scope', got %q", s.Scope())
	}

	s.SetAssets([]string{"192.168.1.1"})
	if len(s.Assets()) != 1 || s.Assets()[0] != "192.168.1.1" {
		t.Errorf("want assets=['192.168.1.1'], got %v", s.Assets())
	}

	s.SetAttempt(5)
	if s.Attempt() != 5 {
		t.Errorf("want attempt=5, got %d", s.Attempt())
	}

	s.SetStatus("solved")
	if s.Status() != "solved" {
		t.Errorf("want status='solved', got %q", s.Status())
	}
}

func TestStateAddExec(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	e := s.AddExec("shell", "ls -la", "total 12\n-rw-r--r--", true, "127.0.0.1/80")
	if e.ID == "" {
		t.Errorf("want non-empty exec ID, got %q", e.ID)
	}
	if e.Tool != "shell" {
		t.Errorf("want tool='shell', got %q", e.Tool)
	}
	if e.Input != "ls -la" {
		t.Errorf("want input='ls -la', got %q", e.Input)
	}
	if e.Out != "total 12\n-rw-r--r--" {
		t.Errorf("want out='total 12\\n-rw-r--r--', got %q", e.Out)
	}
	if e.Ran != true {
		t.Errorf("want ran=true, got %v", e.Ran)
	}
	if e.Scope != "127.0.0.1/80" {
		t.Errorf("want scope='127.0.0.1/80', got %q", e.Scope)
	}
	if !s.SetExecExecutionID(e.ID, "exec-000001") {
		t.Fatal("worker execution ID was not attached")
	}
	if got := s.Execs()[0].ExecutionID; got != "exec-000001" {
		t.Fatalf("persisted worker execution ID = %q", got)
	}
}

func TestStateAddExecNil(t *testing.T) {
	var s *State = nil
	e := s.AddExec("shell", "cmd", "out", true, "scope")
	if e != (Exec{}) {
		t.Errorf("want empty Exec for nil state, got %+v", e)
	}
}

func TestStateBlock(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.Block("dangerous cmd", "out of scope")
	if len(s.Failed()) != 1 {
		t.Errorf("want 1 failed entry, got %d", len(s.Failed()))
	}
	if s.Failed()[0].Reason != "out of scope" {
		t.Errorf("want reason='out of scope', got %q", s.Failed()[0].Reason)
	}
}

func TestStateBlockNil(t *testing.T) {
	var s *State = nil
	s.Block("cmd", "reason")
	// Should not panic
}

func TestStateFind(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	v := evidence.Verdict{Claim: "test", OK: true, ExecID: "e1"}
	s.Find(v)
	if len(s.Findings()) != 1 {
		t.Errorf("want 1 finding, got %d", len(s.Findings()))
	}
	if s.Findings()[0].Claim != "test" {
		t.Errorf("want claim='test', got %q", s.Findings()[0].Claim)
	}
	if s.Findings()[0].OK != true {
		t.Errorf("want OK=true, got %v", s.Findings()[0].OK)
	}
}

func TestStateFindNil(t *testing.T) {
	var s *State = nil
	s.Find(evidence.Verdict{})
	// Should not panic
}

func TestStateProven(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	v := evidence.Verdict{Claim: "test", OK: true, ExecID: "e1"}
	s.Find(v)

	if !s.Proven("test") {
		t.Errorf("want Proven('test') to return true")
	}
	if s.Proven("other") {
		t.Errorf("want Proven('other') to return false")
	}
}

func TestStateProvenNil(t *testing.T) {
	var s *State = nil
	if s.Proven("test") {
		t.Errorf("want Proven('test') to return false for nil state")
	}
}

func TestStateCloneExecs(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.AddExec("shell", "cmd", "out", true, "scope")
	cloned := s.Execs()
	if len(cloned) != 1 {
		t.Errorf("want 1 exec in clone, got %d", len(cloned))
	}
	// Modify original should not affect clone
	s.AddExec("http", "get", "body", true, "scope")
	if len(cloned) != 1 {
		t.Errorf("want 1 exec in clone after add, got %d", len(cloned))
	}
}

func TestStateCloneFindings(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	v1 := evidence.Verdict{Claim: "test", OK: true, ExecID: "e1"}
	s.Find(v1)
	// Get a clone of findings
	cloned := s.Findings()
	if len(cloned) != 1 {
		t.Errorf("want 1 finding in clone, got %d", len(cloned))
	}
	// Add another finding to original
	v2 := evidence.Verdict{Claim: "test2", OK: false, ExecID: "e2"}
	s.Find(v2)
	// Original should now have 2 findings
	if len(s.Findings()) != 2 {
		t.Errorf("want original to have 2 findings after second add, got %d", len(s.Findings()))
	}
	// Clone should still have 1 (it was captured before the second add)
	// This tests that Findings() returns a copy, not a reference
	if len(cloned) != 1 {
		t.Errorf("want clone to still have 1 finding, got %d after original modified", len(cloned))
	}
}

func TestStateCloneFailed(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.Block("cmd1", "reason1")
	s.Block("cmd2", "reason2")
	cloned := s.Failed()
	if len(cloned) != 2 {
		t.Errorf("want 2 failed entries in clone, got %d", len(cloned))
	}
}

func TestStateSnapshot(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.AddExec("shell", "cmd", "out", true, "scope")
	v := evidence.Verdict{Claim: "test", OK: true, ExecID: "e1"}
	s.Find(v)

	snap := s.Snapshot()
	if snap.Task != "task" {
		t.Errorf("want snapshot task='task', got %q", snap.Task)
	}
	if snap.Scope != "scope" {
		t.Errorf("want snapshot scope='scope', got %q", snap.Scope)
	}
	if len(snap.Execs) != 1 {
		t.Errorf("want 1 exec in snapshot, got %d", len(snap.Execs))
	}
	if len(snap.Findings) != 1 {
		t.Errorf("want 1 finding in snapshot, got %d", len(snap.Findings))
	}
	if snap.Version != s.Version() {
		t.Errorf("want snapshot version=%d, got %d", s.Version(), snap.Version)
	}
}

func TestStateSnapshotForPlanner(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.AddExec("shell", "cmd", "out", true, "scope")
	v := evidence.Verdict{Claim: "test", OK: true, ExecID: "e1"}
	s.Find(v)

	snap := s.SnapshotForPlanner()
	if snap.Task != "task" {
		t.Errorf("want planner snapshot task='task', got %q", snap.Task)
	}
	if snap.Scope != "scope" {
		t.Errorf("want planner snapshot scope='scope', got %q", snap.Scope)
	}
}

func TestStateObs(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	e := s.AddExec("shell", "ls", "total 12", true, "127.0.0.1/80")
	obs := s.Obs()
	if len(obs) != 1 {
		t.Errorf("want 1 obs, got %d", len(obs))
	}
	if obs[0].ID != e.ID {
		t.Errorf("want obs ID=%s, got %s", e.ID, obs[0].ID)
	}
	if obs[0].Tool != "shell" {
		t.Errorf("want obs tool='shell', got %q", obs[0].Tool)
	}
	if obs[0].Input != "ls" {
		t.Errorf("want obs input='ls', got %q", obs[0].Input)
	}
	if obs[0].Out != "total 12" {
		t.Errorf("want obs out='total 12', got %q", obs[0].Out)
	}
	if obs[0].Scope != "127.0.0.1/80" {
		t.Errorf("want obs scope='127.0.0.1/80', got %q", obs[0].Scope)
	}
}

func TestStateObsNotRan(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.AddExec("shell", "cmd", "out", false, "127.0.0.1/80") // ran=false
	obs := s.Obs()
	if len(obs) != 1 {
		t.Errorf("want 1 obs, got %d", len(obs))
	}
	if obs[0].Out != "" {
		t.Errorf("want obs out='' for not-run exec, got %q", obs[0].Out)
	}
}

func TestStateSummary(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	// Add some executions
	s.AddExec("shell", "cmd1", "output1", true, "127.0.0.1/80")
	s.AddExec("http", "req1", "output2", true, "192.168.1.1/80")
	s.AddExec("shell", "cmd3", "output3", false, "10.0.0.1/80") // not ran

	// Add some blocked attempts
	s.Block("bad cmd1", "out of scope")
	s.Block("bad cmd2", "out of scope")

	// Add some rejected findings
	v1 := evidence.Verdict{Claim: "bad claim1", OK: false, Reason: "not found"}
	s.Find(v1)
	v2 := evidence.Verdict{Claim: "bad claim2", OK: false, Reason: "typed by model"}
	s.Find(v2)

	sum := s.Summary(500)
	if sum == "" {
		t.Errorf("want non-empty summary")
	}
	// Should contain some of the expected content
	if !containsStr(sum, "cmd1") && !containsStr(sum, "cmd3") {
		t.Errorf("want summary to contain exec info, got: %q", sum)
	}
}

func TestStateSummaryMaxBytes(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.Steps()
	sum := s.Summary(0)
	if sum != "" {
		t.Errorf("want empty summary for max=0, got %q", sum)
	}
	// max=1: the header is longer than 1 byte, so it returns ""
	sum = s.Summary(1)
	if sum != "" {
		t.Errorf("want empty summary for max=1, got %q", sum)
	}
	// max=50 should at least contain the header
	sum = s.Summary(50)
	if sum == "" {
		t.Errorf("want non-empty summary for max=50")
	}
}

func TestStateTaskList(t *testing.T) {
	s := New("/tmp/test.json", "task", "scope", []string{"127.0.0.1"})
	s.SetTasks([]Task{
		{Text: "task 1", Done: false},
		{Text: "task 2", Done: false},
	})
	if len(s.Tasks()) != 2 {
		t.Errorf("want 2 tasks, got %d", len(s.Tasks()))
	}
	if s.Tasks()[0].Text != "task 1" {
		t.Errorf("want task 1 text, got %q", s.Tasks()[0].Text)
	}
	if s.Tasks()[1].Text != "task 2" {
		t.Errorf("want task 2 text, got %q", s.Tasks()[1].Text)
	}
}

func containsStr(s, substr string) bool {
	if len(s) == 0 || len(substr) == 0 {
		return false
	}
	if len(substr) > len(s) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestUnifiedStateAndDestructiveResumeGate(t *testing.T) {
	path := t.TempDir() + "/state.json"
	s := New(path, "audit", "example.test", []string{"https://example.test"})
	s.UpsertHypothesis(HypothesisRecord{
		ID:            "h1",
		AssetRef:      "https://example.test/users",
		VulnClass:     "idor",
		Statement:     "IDOR on /users",
		RequiredProof: "cross-account data",
		Status:        "plausible",
	})
	s.AddResearch(ResearchRecord{
		Query:      "express idor",
		Source:     "nvd",
		URL:        "https://nvd.nist.gov",
		Claim:      "CWE-639",
		Confidence: 0.9,
	})
	s.SetPendingDestructive("exploit_attempt", "POST /reset", "https://example.test")
	if err := s.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(loaded.Hypotheses()) != 1 || loaded.Hypotheses()[0].ID != "h1" {
		t.Fatalf("expected persisted hypothesis, got %+v", loaded.Hypotheses())
	}
	if len(loaded.Research()) != 1 || loaded.Research()[0].Source != "nvd" {
		t.Fatalf("expected persisted research, got %+v", loaded.Research())
	}
	if loaded.PendingDestructive() == nil {
		t.Fatalf("expected pending destructive marker after reload")
	}

	// Denied confirmation keeps marker and returns false.
	if loaded.ConfirmResumedDestructive(func(PendingDestructive) bool { return false }) {
		t.Fatalf("expected false when confirmation denied")
	}
	if loaded.PendingDestructive() == nil {
		t.Fatalf("expected pending destructive marker to remain after denial")
	}

	// Explicit confirmation clears marker and returns true.
	if !loaded.ConfirmResumedDestructive(func(p PendingDestructive) bool { return p.Tool == "exploit_attempt" }) {
		t.Fatalf("expected true when confirmation granted")
	}
	if loaded.PendingDestructive() != nil {
		t.Fatalf("expected pending destructive marker cleared after confirmation")
	}
}

func TestStateIntegrityAndCorruptionQuarantine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := New(path, "task", "127.0.0.1", []string{"127.0.0.1"})
	if err := state.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var dto map[string]any
	if err := json.Unmarshal(data, &dto); err != nil {
		t.Fatal(err)
	}
	if dto["schema_version"] != float64(currentStateSchemaVersion) || dto["integrity_sha256"] == "" {
		t.Fatalf("saved state lacks schema/integrity metadata: %#v", dto)
	}
	dto["task"] = "modified without updating integrity"
	corrupt, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("Load error = %v, want quarantined integrity failure", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("corrupt state remains at resume path, stat error = %v", err)
	}
	matches, err := filepath.Glob(path + ".corrupt.*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("quarantine files = %v, err = %v", matches, err)
	}
}

func TestLoadRejectsFutureSchemaAndAcceptsLegacyState(t *testing.T) {
	dir := t.TempDir()
	futurePath := filepath.Join(dir, "future.json")
	if err := os.WriteFile(futurePath, []byte(`{"schema_version":99,"task":"future"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(futurePath); err == nil || !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("future schema Load error = %v", err)
	}
	if _, err := os.Stat(futurePath); err != nil {
		t.Fatalf("future schema should fail clearly without quarantine: %v", err)
	}

	legacyPath := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(legacyPath, []byte(`{"task":"legacy","scope":"127.0.0.1","assets":["127.0.0.1"],"attempt":1,"status":"running"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy, err := Load(legacyPath)
	if err != nil || legacy.Task() != "legacy" {
		t.Fatalf("legacy Load = %#v, %v", legacy, err)
	}
}

func TestLoadQuarantinesTruncatedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"task":"truncated"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("Load error = %v, want quarantine", err)
	}
}

func TestLoadQuarantinesNonObjectState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`null`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "quarantined") {
		t.Fatalf("Load error = %v, want quarantine", err)
	}
}

func TestExecPersistenceRedactsCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	state := New(path, "task", "127.0.0.1", []string{"127.0.0.1"})
	exec := state.AddExec("http_request", `GET /?access_token=query-secret`, "Authorization: Bearer output-secret", true, "127.0.0.1")
	state.SetExecArgs(exec.ID, `{"password":"args-secret"}`)
	state.UpsertHypothesis(HypothesisRecord{ID: "candidate-secret", Statement: `token="hypothesis-secret"`, Reason: "credential denied"})
	if err := state.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, exposed := range []string{"query-secret", "output-secret", "args-secret", "hypothesis-secret"} {
		if strings.Contains(string(data), exposed) {
			t.Errorf("persisted state contains %q", exposed)
		}
	}
}

func TestLoadRedactsCredentialsFromLegacyState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.json")
	legacy := `{"task":"task","scope":"127.0.0.1","assets":["127.0.0.1"],"attempt":1,"status":"running","execs":[{"id":"e1","tool":"fixture","input":"password=input-secret","out":"Authorization: Bearer output-secret","sha256":"legacy-hash","ran":true}]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	execs := state.Log()
	if len(execs) != 1 || strings.Contains(execs[0].Input, "input-secret") || strings.Contains(execs[0].Out, "output-secret") {
		t.Fatalf("legacy state was not redacted on load: %+v", execs)
	}
	if err := state.ValidateExecHashes(); err != nil {
		t.Fatalf("redacted legacy output hash was not updated: %v", err)
	}
}
