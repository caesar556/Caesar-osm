package report

import (
	"encoding/json"
	"strings"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/evidence"
)

func TestFromGroupsAndVerifiesFindings(t *testing.T) {
	st := blackboard.New("", "audit", "example.test", []string{"https://example.test"})
	e1 := st.AddExecForTarget(
		"http",
		"https://example.test",
		"GET https://example.test/api/users/2",
		"PROVEN: IDOR: alice can read bob's private data at GET https://example.test/api/users/2\n{\"email\":\"bob@example.test\"}\n[osm] ok",
		true,
		"example.test",
	)
	e2 := st.AddExecForTarget(
		"http",
		"https://example.test",
		"GET https://example.test/api/users/3",
		"PROVEN: IDOR: alice can read carol's private data at GET https://example.test/api/users/3\n{\"email\":\"carol@example.test\"}\n",
		true,
		"example.test",
	)
	// Blocked exec must never produce a finding even if a Verdict references it.
	eBlocked := st.AddExecForTarget(
		"http",
		"https://evil.test",
		"GET https://evil.test/admin",
		"blocked",
		false,
		"example.test",
	)
	st.Find(evidence.Verdict{
		Claim:         "IDOR: alice can read bob's private data at GET https://example.test/api/users/2",
		OK:            true,
		ExecID:        e1.ID,
		CorrelationID: "candidate-fixture-1",
	})
	st.Find(evidence.Verdict{
		Claim:  "IDOR: alice can read carol's private data at GET https://example.test/api/users/3",
		OK:     true,
		ExecID: e2.ID,
	})
	st.Find(evidence.Verdict{
		Claim:  "Missing login check: anyone can read admin's private data at GET https://evil.test/admin",
		OK:     true,
		ExecID: eBlocked.ID,
	})

	fs := From(st)
	if len(fs) != 1 {
		t.Fatalf("expected 1 grouped finding (blocked excluded), got %d: %+v", len(fs), fs)
	}
	if fs[0].Kind != "idor-read" || fs[0].Where != "GET /api/users/{id}" {
		t.Fatalf("unexpected finding: %+v", fs[0])
	}
	if len(fs[0].URLs) != 2 {
		t.Fatalf("expected 2 grouped URLs, got %v", fs[0].URLs)
	}
	if fs[0].Proof != e1.ID {
		t.Fatalf("expected proof %s, got %q", e1.ID, fs[0].Proof)
	}
	if fs[0].CorrelationID != "candidate-fixture-1" {
		t.Fatalf("correlation ID was not carried from persisted verdict: %+v", fs[0])
	}
}

func TestFromClaimsRejectsUnverifiedAndBuildsReport(t *testing.T) {
	obs := []evidence.Obs{
		{ID: "e1", Input: "curl -i https://example.test/search?q=test", Out: "HTTP/1.1 200 OK\nhello {{osm}}", Ran: true},
	}
	claims := []evidence.Claim{
		{
			Kind:      "xss-reflected",
			Statement: "XSS: victim opens GET https://example.test/search?q={{osm}}",
			Fields:    map[string]string{"method": "GET", "url": "https://example.test/search?q={{osm}}"},
			ExecIDs:   []string{"e1"},
		},
		{
			Kind:      "idor-read",
			Statement: "IDOR: alice can read bob's private data at GET https://example.test/users/2",
			Fields:    map[string]string{"method": "GET"}, // missing who, whose, url
			ExecIDs:   []string{"e1"},
		},
	}

	fs, verdicts := FromClaims(claims, obs)
	if len(fs) != 1 || len(verdicts) != 2 || !verdicts[0].OK || verdicts[1].OK {
		t.Fatalf("unexpected FromClaims result: fs=%+v verdicts=%+v", fs, verdicts)
	}

	st := blackboard.New("", "audit", "example.test", []string{"https://example.test"})
	st.SetStatus("cap-reached")
	st.UpsertHypothesis(blackboard.HypothesisRecord{ID: "candidate-review", CorrelationID: "candidate-review", Status: "needs_human_review"})
	rep := BuildReport(st, ReportOptions{
		Endpoints:   3,
		Limitations: []string{"2 coverage cells untested"},
		ExploitationResults: []ExploitationResult{{Finding: "fixture IDOR", Path: "Metasploit", Status: "NOT_APPLICABLE", Reason: "no suitable module"},
			{Finding: "fixture IDOR", Path: "agent-written PoC", Status: "SUCCESS", Command: "python3 poc.py", Source: "print('verified')", Output: "verified\nAuthorization: Bearer report-secret", Effect: "cross-account marker returned"}},
	})
	if rep.StateSchemaVersion != 1 {
		t.Fatalf("report state schema version = %d, want 1", rep.StateSchemaVersion)
	}
	if rep.Limitations == "" || !strings.Contains(rep.Limitations, "cap-reached") || !strings.Contains(rep.Limitations, "need human review") {
		t.Fatalf("expected limitations to include cap-reached, got %q", rep.Limitations)
	}

	md, err := WriteReport("out.md", rep, "2.0.0")
	if err != nil || !strings.Contains(string(md), "State schema version: 1") || !strings.Contains(string(md), "## Limitations") || !strings.Contains(string(md), "need human review") || !strings.Contains(string(md), "## Exploitation Results") ||
		!strings.Contains(string(md), "NOT_APPLICABLE") || !strings.Contains(string(md), "cross-account marker returned") || !strings.Contains(string(md), "print('verified')") {
		t.Fatalf("WriteReport md failed: err=%v out=%s", err, string(md))
	}
	if strings.Contains(string(md), "report-secret") {
		t.Fatalf("Markdown report exposed credential: %s", md)
	}
	jsonReport, err := WriteReport("out.json", rep, "2.0.0")
	if err != nil || strings.Contains(string(jsonReport), "report-secret") {
		t.Fatalf("JSON report exposed credential or failed: err=%v out=%s", err, jsonReport)
	}

	sarifBytes, err := Write("out.sarif", fs, "2.0.0")
	if err != nil {
		t.Fatalf("Write sarif failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid sarif json: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
	}
}

func TestFromRCEAndOpenPortFindings(t *testing.T) {
	st := blackboard.New("", "audit", "10.0.0.1", []string{"10.0.0.1"})
	e1 := st.AddExecForTarget("shell", "10.0.0.1", "nmap -p 21,22 10.0.0.1", "port 21 open vsftpd 2.3.4 backdoor\nport 22 open OpenSSH", true, "10.0.0.1")
	e2 := st.AddExecForTarget("shell", "10.0.0.1", "curl http://10.0.0.1/source", "open source project", true, "10.0.0.1")
	st.Find(evidence.Verdict{Claim: "vsftpd 2.3.4 backdoor", OK: true, ExecID: e1.ID})
	st.Find(evidence.Verdict{Claim: "port 21 open", OK: true, ExecID: e1.ID})
	st.Find(evidence.Verdict{Claim: "port 22 open", OK: true, ExecID: e1.ID})
	st.Find(evidence.Verdict{Claim: "open source project", OK: true, ExecID: e2.ID})

	fs := From(st)
	if len(fs) != 3 {
		t.Fatalf("want 3 findings (rce + 2 ports), got %d: %+v", len(fs), fs)
	}
	ports := map[string]bool{}
	for _, f := range fs {
		if len(f.URLs) != 1 || f.URLs[0] == "" {
			t.Errorf("finding %+v has empty/invalid URLs", f)
		}
		if f.Kind == "open-port" {
			ports[f.Where] = true
		}
		if f.Kind == "rce" && !strings.Contains(f.Title, "vsftpd 2.3.4 backdoor") {
			t.Errorf("unexpected RCE title: %q", f.Title)
		}
	}
	if !ports["port 21"] || !ports["port 22"] {
		t.Fatalf("distinct ports were collapsed: %v", ports)
	}
}
