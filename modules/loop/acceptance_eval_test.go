package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/model"
	"caesar-osm/modules/report"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
)

type stubReviewProvider struct {
	content string
	err     error
}

type captureReviewProvider struct {
	prompt string
	params model.Params
}

func (p *captureReviewProvider) Complete(_ context.Context, msgs []model.Msg, _ json.RawMessage, params model.Params) (model.Reply, error) {
	p.params = params
	if len(msgs) > 0 {
		p.prompt = msgs[0].Content
	}
	return model.Reply{Msg: model.Msg{Role: "assistant", Content: `{"decision":"concur","reason":"recorded response"}`}}, nil
}

func (*captureReviewProvider) Capabilities() model.Capabilities {
	return model.Capabilities{ContextTokens: 4096}
}

func (s stubReviewProvider) Complete(_ context.Context, _ []model.Msg, _ json.RawMessage, _ model.Params) (model.Reply, error) {
	return model.Reply{
		Msg:          model.Msg{Role: "assistant", Content: s.content},
		PromptTokens: 42,
		GenTokens:    12,
	}, s.err
}

func (stubReviewProvider) Capabilities() model.Capabilities {
	return model.Capabilities{ContextTokens: 16384}
}

func TestReviewerDualCheckAndAudit(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	alog, err := audit.Open(auditPath, filepath.Join(t.TempDir(), "kill"))
	if err != nil {
		t.Fatalf("audit.Open failed: %v", err)
	}
	defer alog.Close()

	st := blackboard.New("", "audit", "example.test", []string{"https://example.test"})
	ex := st.AddExecForTarget("http", "https://example.test", "GET https://example.test/u/2", `{"secret":"bob"}`, true, "example.test")

	eng := &Engine{
		State: st,
		Audit: alog,
		Usage: model.NewUsageTracker(),
		Gateway: &model.RoleGateway{
			Providers: map[string]model.Provider{
				model.RoleReviewer: stubReviewProvider{content: `{"decision":"concur","reason":"cross-account data confirmed"}`},
			},
		},
		Cfg: Config{Reviewer: ReviewerConfig{Mode: ReviewerModeAll}},
	}

	dec := eng.ReviewClaim(context.Background(), "IDOR on /u/2", []string{ex.ID}, "high", 0.9)
	if !dec.Concurred || dec.Status != "concurred" {
		t.Fatalf("expected concurred decision, got %+v", dec)
	}
	if eng.Usage.Snapshot()[model.RoleReviewer].Calls != 1 {
		t.Fatalf("expected reviewer usage recorded")
	}

	// Unparseable reviewer output must fail closed to retest.
	eng.Gateway = &model.RoleGateway{
		Providers: map[string]model.Provider{
			model.RoleReviewer: stubReviewProvider{content: "not json"},
		},
	}
	dec2 := eng.ReviewClaim(context.Background(), "IDOR on /u/2", []string{ex.ID}, "high", 0.9)
	if dec2.Concurred || dec2.Status != "retest" {
		t.Fatalf("expected fail-closed retest on invalid JSON, got %+v", dec2)
	}
	if dec2.CandidateStatus != "needs_human_review" || dec2.CorrelationID != dec.CorrelationID {
		t.Fatalf("ambiguous review must retain a correlated human-review status: first=%+v second=%+v", dec, dec2)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(raw), `"kind":"reviewer_verdict"`) {
		t.Fatalf("expected reviewer_verdict in audit log, got err=%v raw=%s", err, string(raw))
	}
}

func TestRecordFailsClosedOnReviewerRejection(t *testing.T) {
	st := blackboard.New("", "Find IDOR", "example.test", []string{"https://example.test"})
	ex := st.AddExecForTarget("http", "https://example.test", "GET /u/2", `{"email":"bob@example.test"}`, true, "example.test")
	eng := &Engine{
		State: st,
		Gateway: &model.RoleGateway{Providers: map[string]model.Provider{
			model.RoleReviewer: stubReviewProvider{content: `{"decision":"reject","reason":"response does not establish cross-account access"}`},
		}},
		Cfg: Config{Reviewer: ReviewerConfig{Mode: ReviewerModeAll}},
	}
	v := eng.record(evidence.Verdict{Claim: "IDOR: Alice read Bob's data", OK: true, ExecID: ex.ID, Source: "evidence_gate"})
	if v.OK || st.Proven(v.Claim) {
		t.Fatalf("reviewer rejection must prevent promotion: verdict=%+v findings=%+v", v, st.Findings())
	}
	candidates := st.Hypotheses()
	if len(candidates) != 1 || candidates[0].Status != "rejected" || candidates[0].CorrelationID != v.CorrelationID || len(candidates[0].EvidenceIDs) != 1 {
		t.Fatalf("review decision and evidence must persist on the correlated candidate: verdict=%+v candidates=%+v", v, candidates)
	}
}

func TestRecordPersistsTwoIndependentCandidateLifecycles(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	st := blackboard.New(statePath, "two candidates", "fixture.test", []string{"fixture.test"})
	first := st.AddExecForTarget("http_request", "fixture.test:8080", "GET /first", "first marker", true, "fixture.test")
	second := st.AddExecForTarget("http_request", "fixture.test:8080", "GET /second", "second marker", true, "fixture.test")
	eng := &Engine{
		State: st,
		Gateway: &model.RoleGateway{Providers: map[string]model.Provider{
			model.RoleReviewer: stubReviewProvider{content: `{"decision":"concur","reason":"independent evidence confirms the claim"}`},
		}},
		Cfg: Config{Reviewer: ReviewerConfig{Mode: ReviewerModeAll}},
	}
	eng.record(evidence.Verdict{Claim: "first independent finding", OK: true, ExecID: first.ID, Source: "evidence_gate"})
	eng.record(evidence.Verdict{Claim: "second independent finding", OK: true, ExecID: second.ID, Source: "evidence_gate"})
	candidates := st.Hypotheses()
	if len(candidates) != 2 || candidates[0].CorrelationID == candidates[1].CorrelationID {
		t.Fatalf("independent claims should remain distinct candidates: %+v", candidates)
	}
	for _, candidate := range candidates {
		if candidate.Status != "validated" || candidate.AssetRef != "fixture.test:8080" || candidate.ServiceIdentity != "http_request" || len(candidate.EvidenceIDs) != 1 {
			t.Fatalf("candidate lifecycle is missing target, service, status or evidence: %+v", candidate)
		}
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := blackboard.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded := reloaded.Hypotheses(); len(loaded) != 2 || loaded[0].CorrelationID == "" || loaded[1].Status != "validated" {
		t.Fatalf("candidate lifecycle did not survive a persisted-state reload: %+v", loaded)
	}
}

func TestReviewerUsesOnlyBoundedRelevantEvidence(t *testing.T) {
	st := blackboard.New("", "review a claim", "fixture.test", []string{"fixture.test"})
	relevant := st.AddExecForTarget("http", "fixture.test", "GET /profile", "marker="+strings.Repeat("A", 10000), true, "fixture.test")
	st.AddExecForTarget("run_shell", "fixture.test", "unrelated", "UNRELATED_PRIVATE_OUTPUT", true, "fixture.test")
	provider := &captureReviewProvider{}
	eng := &Engine{State: st, Gateway: &model.RoleGateway{Providers: map[string]model.Provider{model.RoleReviewer: provider}},
		Cfg: Config{Reviewer: ReviewerConfig{Mode: ReviewerModeAll}}}
	decision := eng.ReviewClaim(context.Background(), "fixture claim", []string{relevant.ID}, "medium", .8)
	if !decision.Concurred || !strings.Contains(provider.prompt, relevant.ID) || strings.Contains(provider.prompt, "UNRELATED_PRIVATE_OUTPUT") {
		t.Fatalf("reviewer did not receive a bounded relevant context: %+v %q", decision, provider.prompt)
	}
	if len(provider.prompt) > reviewerEvidenceLimit+500 {
		t.Fatalf("reviewer prompt was not bounded: %d chars", len(provider.prompt))
	}
	if provider.params.Effort != "off" || provider.params.MaxTokens != 2048 {
		t.Fatalf("reviewer should reserve its bounded output for a parseable verdict: %+v", provider.params)
	}
}

func TestRenderedContextIsRefreshedIntoEveryRequest(t *testing.T) {
	st := blackboard.New("", "Inspect api.test", "api.test", []string{"api.test"})
	eng := &Engine{Tools: &tools.Tools{}, State: st, CoverageMatrix: coverage.NewMatrix(), Graph: attackgraph.New(), ContextBuilder: PriorityContextBuilder{}}
	msgs := eng.withRenderedContext([]model.Msg{{Role: "user", Content: "inspect"}})
	if len(msgs) != 2 || msgs[0].Role != "system" || !strings.Contains(msgs[0].Content, "Objective & Scope") {
		t.Fatalf("expected rendered engine context message, got %+v", msgs)
	}
	st.SetStatus("completed")
	msgs = eng.withRenderedContext(msgs)
	if len(msgs) != 2 || !strings.Contains(msgs[0].Content, "Status: completed") {
		t.Fatalf("expected old context replaced by fresh state, got %+v", msgs)
	}
}

func TestEffectiveContextBudgetHonorsConfiguredLowerCap(t *testing.T) {
	eng := &Engine{Cfg: Config{Ctx: 1536, Reply: 512}, Gateway: &model.RoleGateway{Providers: map[string]model.Provider{
		model.RoleExecutor: stubReviewProvider{},
	}}}
	if got := eng.EffectiveContextBudget(); got.MaxPromptTokens != 1024 {
		t.Fatalf("effective prompt budget=%d; want configured cap minus reply room", got.MaxPromptTokens)
	}
}

func TestRenderedContextDoesNotDuplicateToolOutputsAlreadyInConversation(t *testing.T) {
	st := blackboard.New("", "Inspect api.test", "api.test", []string{"api.test"})
	longEvidence := strings.Repeat("PRIVATE_EVIDENCE_MARKER", 500)
	st.AddExecForTarget("http_request", "api.test", "GET /profile", longEvidence, true, "api.test")
	eng := &Engine{State: st, CoverageMatrix: coverage.NewMatrix(), Graph: attackgraph.New(), ContextBuilder: PriorityContextBuilder{}}
	msgs := eng.withRenderedContext([]model.Msg{{Role: "tool", Content: longEvidence}, {Role: "user", Content: "continue"}})
	if len(msgs) != 3 || msgs[1].Content != longEvidence || len(msgs[0].Content) > 5000 {
		t.Fatalf("tool output was duplicated in rendered context: %+v", msgs)
	}
}

func TestCompactionLeavesStateSummaryToRenderedContext(t *testing.T) {
	st := blackboard.New("", "Inspect api.test", "api.test", []string{"api.test"})
	st.AddExecForTarget("http_request", "api.test", "GET /profile", strings.Repeat("PERSISTED_EVIDENCE_SUMMARY", 500), true, "api.test")
	eng := &Engine{Tools: &tools.Tools{}, State: st, CoverageMatrix: coverage.NewMatrix(), Graph: attackgraph.New(), ContextBuilder: PriorityContextBuilder{}}
	compacted := eng.compact([]model.Msg{{Role: "user", Content: "old conversation"}}, false)
	if len(compacted) != 1 || !strings.HasPrefix(compacted[0].Content, st.Task()) || !strings.Contains(compacted[0].Content, compactedContextMarker) {
		t.Fatalf("compaction duplicated state: %+v", compacted)
	}
	rendered := eng.withRenderedContext(compacted)
	if len(rendered) != 2 || !strings.Contains(rendered[0].Content, "Objective & Scope") || len(rendered[0].Content) > 5000 {
		t.Fatalf("fresh rendered state missing after compaction: %+v", rendered)
	}
}

func TestGraphProjectionPersistsExecutionAndFinding(t *testing.T) {
	st := blackboard.New("", "Inspect api.test", "api.test", []string{"api.test"})
	ex := st.AddExecForTarget("request_as", "https://api.test", "GET /users/2", "owner=bob", true, "api.test")
	st.SetExecArgs(ex.ID, `{"url":"https://api.test/users/2"}`)
	g := attackgraph.New()
	eng := &Engine{State: st, Graph: g}
	eng.record(evidence.Verdict{Claim: "IDOR: Alice read Bob's data", OK: true, ExecID: ex.ID})
	snap := st.Graph()
	hasEndpoint := false
	for _, asset := range snap.Assets {
		hasEndpoint = hasEndpoint || asset.Kind == "endpoint" && asset.Value == "https://api.test/users/2"
	}
	if len(snap.Assets) != 2 || len(snap.Exploration) < 2 || len(snap.ExplorationEdges) != 1 || !hasEndpoint {
		t.Fatalf("expected persisted asset, execution, finding and proof edge, got %+v", snap)
	}
}

func TestPriorityContextBuilderBudgetAndTruncation(t *testing.T) {
	st := blackboard.New("", "Find IDORs", "api.test", []string{"https://api.test"})
	for i := 0; i < 6; i++ {
		st.AddExecForTarget("http", "https://api.test", fmt.Sprintf("GET /ep/%d", i), strings.Repeat("A", 500), true, "api.test")
	}

	cov := coverage.NewMatrix()
	cov.Upsert(coverage.CoverageCell{
		Asset:     "https://api.test",
		Endpoint:  "/users/2",
		Parameter: "id",
		VulnClass: "idor",
		Priority:  0.95,
	})

	g := attackgraph.New()
	for i := 0; i < 10; i++ {
		g.AddAsset(attackgraph.AssetNode{ID: fmt.Sprintf("ep:%d", i), Kind: "endpoint", Value: fmt.Sprintf("/ep/%d", i)})
	}

	rc, err := (PriorityContextBuilder{}).Render(st, cov, g, ContextBudget{
		MaxPromptTokens: 160,
		KeepOutputs:     2,
		SummaryChars:    400,
		MaxCandidates:   2,
		MaxGraphItems:   3,
	})
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	if !rc.Truncated {
		t.Fatalf("expected truncation under tight budget")
	}
	if !strings.Contains(rc.Prompt, "## Objective & Scope") || !strings.Contains(rc.Prompt, "## Ranked Coverage Candidates") {
		t.Fatalf("expected high-priority objective and coverage sections to survive truncation: %s", rc.Prompt)
	}
}

func TestAcceptanceAuthenticatedIDORAndScopeRedirect(t *testing.T) {
	// 1. Authenticated IDOR fixture: /users/2 leaks bob's secret to alice; /users/3 enforces ownership (403).
	st := blackboard.New("", "Test IDOR", "app.test", []string{"https://app.test"})
	eGood := st.AddExecForTarget("http", "https://app.test", "GET https://app.test/users/2 -H alice", "PROVEN: IDOR: alice can read bob's private data at GET https://app.test/users/2\n{\"email\":\"bob@app.test\"}", true, "app.test")
	eDenied := st.AddExecForTarget("http", "https://app.test", "GET https://app.test/users/3 -H alice", "HTTP/1.1 403 Forbidden", true, "app.test")

	claims := []evidence.Claim{
		{
			Kind:      "idor-read",
			Statement: "IDOR: alice can read bob's private data at GET https://app.test/users/2",
			Target:    "https://app.test",
			Scope:     "app.test",
			Fields:    map[string]string{"who": "alice", "whose": "bob", "method": "GET", "url": "https://app.test/users/2"},
			ExecIDs:   []string{eGood.ID},
		},
		{
			Kind:      "idor-read",
			Statement: "IDOR: alice can read carol's private data at GET https://app.test/users/3",
			Target:    "https://app.test",
			Scope:     "app.test",
			Fields:    map[string]string{"who": "alice", "whose": "carol", "method": "GET"}, // incomplete/unproven
			ExecIDs:   []string{eDenied.ID},
		},
	}
	fs, verdicts := report.FromClaims(claims, st.Obs())
	if len(fs) != 1 || !verdicts[0].OK || verdicts[1].OK {
		t.Fatalf("expected 1 verified IDOR finding and 0 false positives, got fs=%+v verdicts=%+v", fs, verdicts)
	}

	// 2. Out-of-scope 302 redirect fixture: redirect target outside scope must be blocked.
	pol, err := scope.Parse("app.test")
	if err != nil {
		t.Fatalf("scope.Parse failed: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil-outside.test/steal", http.StatusFound)
	}))
	defer srv.Close()

	client := &http.Client{
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			if err := pol.CheckURL(req.URL.String()); err != nil {
				return fmt.Errorf("scope blocked redirect to %s: %w", req.URL.String(), err)
			}
			return nil
		},
	}
	_, rerr := client.Get(srv.URL)
	if rerr == nil || !strings.Contains(rerr.Error(), "scope blocked redirect") {
		t.Fatalf("expected out-of-scope redirect to be blocked, got err=%v", rerr)
	}
}

func BenchmarkPriorityContextRender(b *testing.B) {
	st := blackboard.New("", "Benchmark", "api.test", []string{"https://api.test"})
	for i := 0; i < 20; i++ {
		st.AddExecForTarget("http", "https://api.test", fmt.Sprintf("GET /item/%d", i), "HTTP/1.1 200 OK", true, "api.test")
	}
	cov := coverage.NewMatrix()
	cov.SeedFromFingerprint("https://api.test", "/graphql", "query", []string{"GraphQL", "Node"})
	g := attackgraph.New()
	g.AddAsset(attackgraph.AssetNode{ID: "api", Kind: "host", Value: "api.test"})

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = (PriorityContextBuilder{}).Render(st, cov, g, DefaultContextBudget(32768, 2048))
	}
}
