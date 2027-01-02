package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

func httpToolCall(args string) string {
	b, _ := json.Marshal(map[string]any{
		"role": "assistant", "content": "",
		"tool_calls": []any{map[string]any{
			"id": "c1", "type": "function",
			"function": map[string]any{"name": "http_request", "arguments": args},
		}},
	})
	return string(b)
}

// A web session that used http_request (not recon_* or request_as/prove_*) must
// not terminate as unsolved on the first text-only reply while coverage remains.
func TestWebSessionPushesBackBeforePrematureStop(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html><script src=\"/app.js\"></script></html>")
	}))
	defer site.Close()

	r := newRig(t,
		httpToolCall(fmt.Sprintf(`{"method":"GET","url":%q,"body":""}`, site.URL+"/")),
		httpToolCall(fmt.Sprintf(`{"method":"GET","url":%q,"body":""}`, site.URL+"/app.js")),
		answer("No further action is required."),
		answer("Checked the remaining coverage; no vulnerability was proven."),
	)
	r.eng.Tools.Box.Net = true
	r.eng.Cfg.NoFlagCheck = true
	cov := coverage.NewMatrix()
	cov.Upsert(coverage.CoverageCell{
		Asset: "127.0.0.1", Endpoint: "/", VulnClass: "js-secrets",
		Priority: 0.9, Reason: "Extract and analyze inline and linked JS.",
	})
	r.eng.CoverageMatrix = cov

	_, ans, _, err := r.eng.Turn(context.Background(), []model.Msg{{Role: "user", Content: "Investigate 127.0.0.1"}})
	if err != nil {
		t.Fatalf("Turn error: %v\n%s", err, r.log.String())
	}
	if len(r.fake.reqs) < 4 {
		t.Fatalf("engine stopped after %d model calls without push-back; answer=%q\n%s", len(r.fake.reqs), ans, r.log.String())
	}
	last := r.fake.reqs[len(r.fake.reqs)-1]["messages"].([]any)
	chat, _ := json.Marshal(last)
	if !strings.Contains(string(chat), "coverage cells are still open") {
		t.Fatalf("no coverage push-back in the follow-up prompt:\n%s", chat)
	}
	if ans != "Checked the remaining coverage; no vulnerability was proven." {
		t.Fatalf("unexpected final answer %q", ans)
	}
	if len(r.state.Findings()) != 0 {
		t.Fatalf("unexpected findings: %+v", r.state.Findings())
	}
	for _, x := range r.state.Log() {
		if x.Tool != "http_request" || !x.Ran {
			t.Errorf("expected a ran http_request exec, got %+v", x)
		}
	}
}

func TestExploitToolsVisibleWhenRequestedOrHypothesesOpen(t *testing.T) {
	mk := func(name string) string {
		return fmt.Sprintf(`{"type":"function","function":{"name":%q,"description":"x"}}`, name)
	}
	raw := json.RawMessage("[" + strings.Join([]string{mk("run_shell"), mk("exploit_attempt"), mk("nuclei"), mk("msf_exec"), mk("recon_lookup")}, ",") + "]")
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Recon example.com", "example.com", []string{"example.com"})
	eng := &Engine{Tools: &tools.Tools{}, State: st, Cfg: Config{}}

	filtered := string(eng.filterSchema(raw, eng.phaseDrop()))
	for _, name := range []string{"exploit_attempt", "nuclei", "msf_exec"} {
		if strings.Contains(filtered, name) {
			t.Fatalf("recon phase should withhold %q", name)
		}
	}

	// Exploitation/verification request ends the recon phase.
	st.SetTask("Verify and exploit the exposed admin endpoint on example.com")
	if eng.phaseDrop() != nil {
		t.Fatal("exploit request should surface exploitation tools")
	}
	visible := string(eng.filterSchema(raw, eng.phaseDrop()))
	for _, name := range []string{"exploit_attempt", "nuclei", "msf_exec"} {
		if !strings.Contains(visible, name) {
			t.Errorf("requested task should advertise %q", name)
		}
	}

	// An open hypothesis also ends the recon phase.
	st.SetTask("Recon example.com")
	st.UpsertHypothesis(blackboard.HypothesisRecord{
		ID: "h1", Statement: "Firestore collection may allow anonymous reads", Status: "proposed",
	})
	if eng.phaseDrop() != nil {
		t.Fatal("open hypothesis should surface exploitation/verification tools")
	}

	// A confirmed hypothesis is terminal and must not keep hasOpenHypothesis true.
	st.UpsertHypothesis(blackboard.HypothesisRecord{
		ID: "h1", Statement: "Firestore collection may allow anonymous reads", Status: blackboard.HypothesisConfirmed,
	})
	if eng.hasOpenHypothesis() {
		t.Fatal("confirmed hypothesis should not be treated as open")
	}
}

func TestExtractTechnicalClaimsCoversWebFindings(t *testing.T) {
	answer := "Firestore security rules are misconfigured with open write access; the client exposes an API key leak, client-side filtering bypass, localStorage flag tampering, and IDOR on user records."
	claims := extractTechnicalClaims(answer, "")
	for _, want := range []string{
		"firestore security rules", "open write access", "api key leak",
		"client-side filtering bypass", "localstorage", "idor",
	} {
		found := false
		for _, c := range claims {
			if strings.Contains(c, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("claim %q not extracted from %q (got %v)", want, answer, claims)
		}
	}
	st := blackboard.New(filepath.Join(t.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	st.AddExec("http_request", "GET https://example.com/app.js", "HTTP/1.1 200 OK\n\n"+answer, true, "")
	eng := &Engine{State: st, Cfg: Config{NoFlagCheck: true}}
	eng.Gate(answer, "")
	if len(st.Findings()) < len(claims) {
		t.Fatalf("expected a verdict per extracted claim: got %d findings for %d claims", len(st.Findings()), len(claims))
	}
	ok := 0
	for _, v := range st.Findings() {
		if v.OK {
			ok++
		}
	}
	if ok != len(claims) {
		t.Fatalf("expected every claim to be corroborated by tool output: %d/%d accepted", ok, len(claims))
	}
}
