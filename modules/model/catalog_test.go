package model

import (
	"testing"
)

// ---------------------------------------------------------------------------
// LookupModel
// ---------------------------------------------------------------------------

func TestLookupModelKnownModels(t *testing.T) {
	cases := []struct {
		id      string
		wantCtx int
		wantOut int
	}{
		// Gemini family
		{"models/gemini-omni-1.2-flash", 1_000_000, 8192},
		{"gemini-flash", 1_000_000, 8192},
		{"gemini-pro", 2_000_000, 8192},
		{"gemini-2.5-flash", 1_000_000, 65536},
		// OpenAI
		{"gpt-4o", 128_000, 16384},
		{"gpt-4o-mini", 128_000, 16384},
		{"o3-mini", 200_000, 100000},
		{"gpt-4", 8192, 4096},
		{"gpt-3.5-turbo-16k", 16384, 4096},
		// Anthropic
		{"claude-3-5-sonnet-20241022", 200_000, 8192},
		{"claude-3-5-haiku-20241022", 200_000, 8192},
		{"claude-3-opus-20240229", 200_000, 4096},
		{"claude-sonnet-4-20250514", 200_000, 16000},
		{"claude-3-7-sonnet-20250219", 200_000, 128000},
		// Meta / Llama
		{"llama-3.3-70b-versatile", 128_000, 32768},
		{"llama-3.1-8b-instant", 128_000, 8192},
		// Qwen
		{"qwen/qwen3.8-27b", 128_000, 8192},
		{"qwen2.5-72b-instruct", 128_000, 8192},
		// DeepSeek
		{"deepseek-r1-distill-llama-70b", 64_000, 8192},
		{"deepseek-v3", 65_536, 8192},
		// Mistral
		{"mistral-large-2411", 128_000, 8192},
		{"mistral-small-2409", 128_000, 8192},
		// OpenRouter auto
		{"openrouter/auto", 200_000, 16384},
	}
	for _, c := range cases {
		spec, ok := LookupModel(c.id)
		if !ok {
			t.Errorf("LookupModel(%q): not found, want ctx=%d out=%d", c.id, c.wantCtx, c.wantOut)
			continue
		}
		if spec.ContextTokens != c.wantCtx {
			t.Errorf("LookupModel(%q).ContextTokens = %d, want %d", c.id, spec.ContextTokens, c.wantCtx)
		}
		if spec.MaxOutputTokens != c.wantOut {
			t.Errorf("LookupModel(%q).MaxOutputTokens = %d, want %d", c.id, spec.MaxOutputTokens, c.wantOut)
		}
	}
}

func TestLookupModelUnknownReturnsConservativeDefault(t *testing.T) {
	spec, ok := LookupModel("completely-unknown-model-xyz-v9")
	if ok {
		t.Fatal("unknown model should return ok=false")
	}
	// Safe defaults must be conservative and non-zero.
	if spec.ContextTokens <= 0 || spec.ContextTokens > 32768 {
		t.Errorf("unknown model context = %d, want conservative (1..32768)", spec.ContextTokens)
	}
	if spec.MaxOutputTokens <= 0 || spec.MaxOutputTokens > 8192 {
		t.Errorf("unknown model output = %d, want conservative (1..8192)", spec.MaxOutputTokens)
	}
}

func TestLookupModelOpenRouterPassthrough(t *testing.T) {
	// "openai/gpt-4o" should resolve through the slash-segment fallback.
	spec, ok := LookupModel("openai/gpt-4o")
	if !ok {
		t.Fatal("openai/gpt-4o not matched as OpenRouter passthrough")
	}
	if spec.ContextTokens != 128_000 {
		t.Errorf("openai/gpt-4o context = %d, want 128000", spec.ContextTokens)
	}

	// "anthropic/claude-3-5-sonnet-20241022" likewise.
	spec, ok = LookupModel("anthropic/claude-3-5-sonnet-20241022")
	if !ok {
		t.Fatal("anthropic/claude-3-5-sonnet not matched as OpenRouter passthrough")
	}
	if spec.ContextTokens != 200_000 {
		t.Errorf("anthropic/claude-3-5-sonnet context = %d, want 200000", spec.ContextTokens)
	}
}

func TestLookupModelCaseInsensitive(t *testing.T) {
	_, ok1 := LookupModel("GPT-4O")
	_, ok2 := LookupModel("gpt-4o")
	if !ok1 || !ok2 {
		t.Errorf("case sensitivity: upper=%v lower=%v, both should match", ok1, ok2)
	}
}

// ---------------------------------------------------------------------------
// ResolveCapabilities — priority order
// ---------------------------------------------------------------------------

func TestResolveCapabilitiesUserOverridesAll(t *testing.T) {
	// A user who sets both ContextTokens and MaxTokens explicitly must get
	// exactly those values, regardless of the catalog or provider data.
	caps := ResolveCapabilities(
		999,   // userCtx — explicit
		777,   // userOut — explicit
		50000, // providerCtx (would override catalog)
		"gpt-4o",
		BoolCapabilities{NativeToolCalling: true},
	)
	if caps.ContextTokens != 999 {
		t.Errorf("ContextTokens = %d, want 999 (user override)", caps.ContextTokens)
	}
	if caps.MaxOutputTokens != 777 {
		t.Errorf("MaxOutputTokens = %d, want 777 (user override)", caps.MaxOutputTokens)
	}
	if caps.Source != "user" {
		t.Errorf("Source = %q, want \"user\"", caps.Source)
	}
}

func TestResolveCapabilitiesProviderDataOverridesCatalog(t *testing.T) {
	// Provider-reported context_length beats the catalog value.
	caps := ResolveCapabilities(
		0,       // no user ctx
		0,       // no user out
		256_000, // provider says 256k
		"gpt-4o",
		BoolCapabilities{NativeToolCalling: true},
	)
	if caps.ContextTokens != 256_000 {
		t.Errorf("ContextTokens = %d, want 256000 (provider data)", caps.ContextTokens)
	}
	if caps.Source != "provider" {
		t.Errorf("Source = %q, want \"provider\"", caps.Source)
	}
}

func TestResolveCapabilitiesCatalogFallback(t *testing.T) {
	caps := ResolveCapabilities(0, 0, 0, "claude-3-5-sonnet-20241022", BoolCapabilities{})
	if caps.ContextTokens != 200_000 {
		t.Errorf("ContextTokens = %d, want 200000 (catalog)", caps.ContextTokens)
	}
	if caps.MaxOutputTokens != 8192 {
		t.Errorf("MaxOutputTokens = %d, want 8192 (catalog)", caps.MaxOutputTokens)
	}
	if caps.Source != "catalog" {
		t.Errorf("Source = %q, want \"catalog\"", caps.Source)
	}
}

func TestResolveCapabilitiesSafeDefaultForUnknownModel(t *testing.T) {
	caps := ResolveCapabilities(0, 0, 0, "mystery-model-v42", BoolCapabilities{})
	// Must use safe defaults, not invented or generous values.
	if caps.ContextTokens <= 0 || caps.ContextTokens > 32768 {
		t.Errorf("unknown model ContextTokens = %d, want conservative", caps.ContextTokens)
	}
	if caps.MaxOutputTokens <= 0 || caps.MaxOutputTokens > 8192 {
		t.Errorf("unknown model MaxOutputTokens = %d, want conservative", caps.MaxOutputTokens)
	}
	if caps.Source != "default" {
		t.Errorf("Source = %q, want \"default\"", caps.Source)
	}
}

func TestResolveCapabilitiesOutputNeverExceedsContext(t *testing.T) {
	// A user who accidentally sets max_tokens > context_tokens gets it clamped.
	caps := ResolveCapabilities(4096, 99999, 0, "gpt-4", BoolCapabilities{})
	if caps.MaxOutputTokens > caps.ContextTokens {
		t.Errorf("MaxOutputTokens %d > ContextTokens %d", caps.MaxOutputTokens, caps.ContextTokens)
	}
}

func TestResolveCapabilitiesPartialUserOverride(t *testing.T) {
	// User sets only context window; output comes from catalog.
	caps := ResolveCapabilities(
		16384, // userCtx
		0,     // no user out → catalog/default
		0,
		"gpt-4o",
		BoolCapabilities{},
	)
	if caps.ContextTokens != 16384 {
		t.Errorf("ContextTokens = %d, want 16384", caps.ContextTokens)
	}
	// Output should come from gpt-4o catalog (16384).
	if caps.MaxOutputTokens != 16384 {
		t.Errorf("MaxOutputTokens = %d, want 16384 (catalog gpt-4o)", caps.MaxOutputTokens)
	}
}

// ---------------------------------------------------------------------------
// SafeReplyBudget
// ---------------------------------------------------------------------------

func TestSafeReplyBudgetNormal(t *testing.T) {
	caps := Capabilities{ContextTokens: 128_000, MaxOutputTokens: 16384}
	budget, tooLarge := SafeReplyBudget(caps, 1000, 256, 256)
	if tooLarge {
		t.Fatal("prompt should fit: promptTooLarge=true unexpected")
	}
	if budget > 16384 {
		t.Errorf("budget %d exceeds MaxOutputTokens 16384", budget)
	}
	if budget < 256 {
		t.Errorf("budget %d below minCompletion 256", budget)
	}
}

func TestSafeReplyBudgetLargePrompt(t *testing.T) {
	caps := Capabilities{ContextTokens: 8192, MaxOutputTokens: 2048}
	// Prompt uses 7000 tokens; with 256 margin only 936 tokens remain.
	budget, tooLarge := SafeReplyBudget(caps, 7000, 256, 256)
	if tooLarge {
		t.Error("7000-token prompt should fit in 8192-token window")
	}
	if budget > 2048 {
		t.Errorf("budget %d exceeds MaxOutputTokens 2048", budget)
	}
	want := min(2048, 8192-7000-256) // remaining = 936
	if budget != want {
		t.Errorf("budget = %d, want %d", budget, want)
	}
}

func TestSafeReplyBudgetPromptTooLarge(t *testing.T) {
	caps := Capabilities{ContextTokens: 8192, MaxOutputTokens: 2048}
	// Prompt fills the window; not enough room for minCompletion.
	budget, tooLarge := SafeReplyBudget(caps, 8000, 256, 512)
	if !tooLarge {
		t.Error("prompt should be flagged too large")
	}
	// Even when too large, budget must equal minCompletion so the caller can
	// reduce the prompt and retry with a known minimum.
	if budget != 512 {
		t.Errorf("budget = %d, want minCompletion 512 when too large", budget)
	}
}

func TestSafeReplyBudgetSmallContext(t *testing.T) {
	// A model with only 4096 tokens of context window.
	caps := Capabilities{ContextTokens: 4096, MaxOutputTokens: 2048}
	budget, tooLarge := SafeReplyBudget(caps, 500, 256, 256)
	if tooLarge {
		t.Error("small prompt should fit in 4096-token window")
	}
	if budget > 2048 {
		t.Errorf("budget %d exceeds MaxOutputTokens", budget)
	}
}

func TestSafeReplyBudgetUnknownCaps(t *testing.T) {
	// Zero capabilities → safe defaults apply internally.
	caps := Capabilities{}
	budget, _ := SafeReplyBudget(caps, 100, 256, 256)
	if budget <= 0 {
		t.Errorf("budget %d should be positive even with zero caps", budget)
	}
}

// ---------------------------------------------------------------------------
// Capabilities source tracking
// ---------------------------------------------------------------------------

func TestCapabilitiesSourceTracked(t *testing.T) {
	for _, c := range []struct {
		userCtx  int
		userOut  int
		provCtx  int
		model    string
		wantSrc  string
	}{
		{100, 50, 0, "gpt-4o", "user"},
		{0, 0, 200_000, "gpt-4o", "provider"},
		{0, 0, 0, "gpt-4o", "catalog"},
		{0, 0, 0, "unknown-xyz", "default"},
	} {
		caps := ResolveCapabilities(c.userCtx, c.userOut, c.provCtx, c.model, BoolCapabilities{})
		if caps.Source != c.wantSrc {
			t.Errorf("model=%q userCtx=%d userOut=%d provCtx=%d: Source=%q, want %q",
				c.model, c.userCtx, c.userOut, c.provCtx, caps.Source, c.wantSrc)
		}
	}
}
