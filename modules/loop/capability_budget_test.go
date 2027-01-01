package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

// capProvider is a minimal model.Provider that records the MaxTokens it was called with.
type capProvider struct {
	caps    model.Capabilities
	mu      sync.Mutex
	budgets []int
	reply   string
}

func (p *capProvider) Complete(_ context.Context, _ []model.Msg, _ json.RawMessage, params model.Params) (model.Reply, error) {
	p.mu.Lock()
	p.budgets = append(p.budgets, params.MaxTokens)
	p.mu.Unlock()
	return model.Reply{Msg: model.Msg{Role: "assistant", Content: p.reply}, PromptTokens: 500, GenTokens: 10}, nil
}

func (p *capProvider) Capabilities() model.Capabilities { return p.caps }

func capEngine(t *testing.T, prov model.Provider, ctxTokens, cfgReply int) *Engine {
	t.Helper()
	st := blackboard.New(filepath.Join(t.TempDir(), "s.json"), "investigate x", "x.test", []string{"x.test"})
	gw := &model.RoleGateway{
		Default: prov,
		Providers: map[string]model.Provider{
			model.RoleExecutor: prov,
			model.RolePlanner:  prov,
			model.RoleReviewer: prov,
		},
	}
	return &Engine{
		Gateway: gw,
		Tools:   &tools.Tools{},
		State:   st,
		Cfg: Config{
			MaxSteps:    1,
			Attempts:    1,
			Ctx:         ctxTokens,
			Reply:       cfgReply,
			Effort:      "high",
			NoFlagCheck: true,
		},
	}
}

// The engine must use MaxOutputTokens from the provider, not exceed it.
func TestParamsRespectsProviderMaxOutput(t *testing.T) {
	prov := &capProvider{
		caps:  model.Capabilities{ContextTokens: 128_000, MaxOutputTokens: 4096},
		reply: "done.",
	}
	eng := capEngine(t, prov, 128_000, 16384 /* cfg says 16384, model only allows 4096 */)
	p := eng.params()
	if p.MaxTokens > 4096 {
		t.Errorf("params().MaxTokens = %d, want ≤ 4096 (provider max output)", p.MaxTokens)
	}
}

// When Cfg.Reply is set smaller than MaxOutputTokens, Cfg.Reply wins (user override).
func TestParamsCfgReplyWinsOverLargerProviderCap(t *testing.T) {
	prov := &capProvider{
		caps:  model.Capabilities{ContextTokens: 128_000, MaxOutputTokens: 16384},
		reply: "done.",
	}
	eng := capEngine(t, prov, 128_000, 1024 /* user configured a small budget */)
	p := eng.params()
	if p.MaxTokens > 1024 {
		t.Errorf("params().MaxTokens = %d, want ≤ 1024 (cfg.Reply)", p.MaxTokens)
	}
}

// With an unknown model (MaxOutputTokens=0), fall back to Cfg.Reply.
func TestParamsFallsBackToCfgReplyWhenNoCap(t *testing.T) {
	prov := &capProvider{
		caps:  model.Capabilities{ContextTokens: 32768, MaxOutputTokens: 0 /* unknown */},
		reply: "done.",
	}
	eng := capEngine(t, prov, 32768, 2048)
	p := eng.params()
	if p.MaxTokens != 2048 {
		t.Errorf("params().MaxTokens = %d, want 2048 (cfg fallback)", p.MaxTokens)
	}
}

// EffectiveContextBudget must respect the executor's context window.
func TestEffectiveContextBudgetUsesProviderCaps(t *testing.T) {
	prov := &capProvider{
		caps:  model.Capabilities{ContextTokens: 16384, MaxOutputTokens: 4096},
		reply: "done.",
	}
	eng := capEngine(t, prov, 0 /* Cfg.Ctx not set */, 4096)
	budget := eng.EffectiveContextBudget()
	if budget.MaxPromptTokens <= 0 || budget.MaxPromptTokens > 16384 {
		t.Errorf("MaxPromptTokens = %d, want within provider context (16384)", budget.MaxPromptTokens)
	}
}

// When both Cfg.Ctx and provider caps are set, the smaller wins.
func TestEffectiveContextBudgetSmallerWins(t *testing.T) {
	prov := &capProvider{
		caps:  model.Capabilities{ContextTokens: 128_000, MaxOutputTokens: 16384},
		reply: "done.",
	}
	eng := capEngine(t, prov, 32768 /* Cfg.Ctx < provider */, 2048)
	budget := eng.EffectiveContextBudget()
	if budget.MaxPromptTokens > 32768 {
		t.Errorf("MaxPromptTokens = %d, should be bounded by Cfg.Ctx=32768", budget.MaxPromptTokens)
	}
}

// A large prompt close to the context window should still get a usable reply budget.
func TestTurnSendsCorrectBudgetForLargePrompt(t *testing.T) {
	var mu sync.Mutex
	var sentMax []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		if v, ok := body["max_completion_tokens"].(float64); ok {
			sentMax = append(sentMax, int(v))
		}
		mu.Unlock()
		_, _ = fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done."}}],"usage":{"prompt_tokens":7000,"completion_tokens":100}}`)
	}))
	defer srv.Close()

	st := blackboard.New(filepath.Join(t.TempDir(), "s.json"), "investigate x", "x.test", []string{"x.test"})
	cli := &model.Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "gpt-4o"}
	prov := &model.ClientProvider{Client: cli, Caps: model.Capabilities{ContextTokens: 8192, MaxOutputTokens: 2048}}
	gw := &model.RoleGateway{
		Default:   prov,
		Providers: map[string]model.Provider{model.RoleExecutor: prov},
	}
	eng := &Engine{
		Model:   cli,
		Gateway: gw,
		Tools:   &tools.Tools{},
		State:   st,
		Cfg: Config{
			MaxSteps:    1,
			Attempts:    1,
			Ctx:         8192,
			Reply:       4096, // cfg says 4096, but model only allows 2048
			Effort:      "high",
			NoFlagCheck: true,
		},
	}
	// Build a large-ish prompt that takes ~6000 tokens.
	bigMsg := model.Msg{Role: "user", Content: strings.Repeat("investigate host h", 1500)}
	_, _, _, err := eng.Turn(context.Background(), []model.Msg{bigMsg})
	if err != nil {
		t.Fatalf("Turn: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sentMax) == 0 {
		t.Fatal("no request was sent")
	}
	for _, max := range sentMax {
		if max > 2048 {
			t.Errorf("sent max_completion_tokens=%d, want ≤ 2048 (provider MaxOutputTokens)", max)
		}
	}
}

// Cross-provider fallback: FallbackProvider.Capabilities() returns primary's
// caps before failure; after primary fails, secondary completes successfully.
// This test validates the capability contract directly without going through
// the Engine (which requires a *model.Client, not a Provider interface).
func TestFallbackProviderCapabilitiesGovernBudget(t *testing.T) {
	primaryCaps := model.Capabilities{ContextTokens: 128_000, MaxOutputTokens: 16384, Source: "catalog"}
	fallbackCaps := model.Capabilities{ContextTokens: 4096, MaxOutputTokens: 512, Source: "catalog"}

	primary := &capProvider{caps: primaryCaps, reply: "primary"}
	fallback := &capProvider{caps: fallbackCaps, reply: "fallback"}
	fp := &model.FallbackProvider{Primary: primary, Secondary: fallback}

	// Before any failure: FallbackProvider.Capabilities() exposes primary's caps.
	got := fp.Capabilities()
	if got.ContextTokens != 128_000 {
		t.Errorf("FallbackProvider.Capabilities().ContextTokens = %d, want 128000 (primary)", got.ContextTokens)
	}

	// When primary succeeds, its reply is returned.
	rep, err := fp.Complete(context.Background(), nil, nil, model.Params{MaxTokens: 100})
	if err != nil || rep.Msg.Content != "primary" {
		t.Errorf("FallbackProvider should use primary when it works: %q %v", rep.Msg.Content, err)
	}

	// Replace primary with one that always fails; verify fallback is used.
	fp.Primary = &alwaysFailProvider{}
	rep, err = fp.Complete(context.Background(), nil, nil, model.Params{MaxTokens: 100})
	if err != nil || rep.Msg.Content != "fallback" {
		t.Errorf("FallbackProvider should fall back to secondary: %q %v", rep.Msg.Content, err)
	}

	// Capability resolution for a small-context fallback provider must work.
	_, promptTooLarge := model.SafeReplyBudget(fallbackCaps, 3000, 256, 256)
	if promptTooLarge {
		t.Error("3000-token prompt should fit in 4096-token fallback context")
	}
	_, tooLarge := model.SafeReplyBudget(fallbackCaps, 4000, 256, 512)
	if !tooLarge {
		t.Error("4000-token prompt + 256 margin should not fit in 4096-token context with 512 minCompletion")
	}
}

type alwaysFailProvider struct{}

func (p *alwaysFailProvider) Complete(_ context.Context, _ []model.Msg, _ json.RawMessage, _ model.Params) (model.Reply, error) {
	return model.Reply{}, fmt.Errorf("primary intentionally failed")
}
func (p *alwaysFailProvider) Capabilities() model.Capabilities {
	return model.Capabilities{ContextTokens: 128_000, MaxOutputTokens: 16384}
}
