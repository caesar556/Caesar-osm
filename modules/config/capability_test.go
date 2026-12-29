package config

import (
	"testing"

	"caesar-osm/modules/model"
)

func boolPtr(b bool) *bool { return &b }

// ---------------------------------------------------------------------------
// ProviderConfig.Capabilities() — resolution priority
// ---------------------------------------------------------------------------

func TestProviderConfigCapabilitiesUserOverride(t *testing.T) {
	p := ProviderConfig{
		Model:         "gpt-4o",
		ContextTokens: 9999,
		MaxTokens:     888,
	}
	caps := p.Capabilities()
	if caps.ContextTokens != 9999 {
		t.Errorf("ContextTokens = %d, want 9999 (user override)", caps.ContextTokens)
	}
	if caps.MaxOutputTokens != 888 {
		t.Errorf("MaxOutputTokens = %d, want 888 (user override)", caps.MaxOutputTokens)
	}
	if caps.Source != "user" {
		t.Errorf("Source = %q, want \"user\"", caps.Source)
	}
}

func TestProviderConfigCapabilitiesCatalogFallback(t *testing.T) {
	p := ProviderConfig{Model: "claude-3-5-sonnet-20241022"}
	caps := p.Capabilities()
	if caps.ContextTokens != 200_000 {
		t.Errorf("ContextTokens = %d, want 200000", caps.ContextTokens)
	}
	if caps.MaxOutputTokens != 8192 {
		t.Errorf("MaxOutputTokens = %d, want 8192", caps.MaxOutputTokens)
	}
	if caps.Source != "catalog" {
		t.Errorf("Source = %q, want \"catalog\"", caps.Source)
	}
}

func TestProviderConfigCapabilitiesUnknownModel(t *testing.T) {
	p := ProviderConfig{Model: "mystery-model-99-turbo"}
	caps := p.Capabilities()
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

func TestProviderConfigCapabilitiesBoolFlags(t *testing.T) {
	f := false
	p := ProviderConfig{
		Model:             "gpt-4o",
		NativeToolCalling: boolPtr(false),
		Streaming:         boolPtr(true),
		SupportsReasoning: &f,
	}
	caps := p.Capabilities()
	if caps.NativeToolCalling {
		t.Error("NativeToolCalling should be false")
	}
	if !caps.Streaming {
		t.Error("Streaming should be true")
	}
	if caps.SupportsReasoning {
		t.Error("SupportsReasoning should be false")
	}
}

func TestProviderConfigCapabilitiesNilBoolsDefaultTrue(t *testing.T) {
	p := ProviderConfig{Model: "gpt-4o"}
	caps := p.Capabilities()
	if !caps.NativeToolCalling {
		t.Error("nil NativeToolCalling should default to true")
	}
	if !caps.Streaming {
		t.Error("nil Streaming should default to true")
	}
}

// ---------------------------------------------------------------------------
// BuildGateway — per-role capability independence
// ---------------------------------------------------------------------------

func buildTestConfig(execModel, planModel, revModel string) Config {
	t := true
	return Config{
		Version:        1,
		ActiveProvider: "exec",
		Providers: map[string]ProviderConfig{
			"exec": {
				Name:              "exec",
				Type:              "openai-compatible",
				BaseURL:           "http://exec.test/v1",
				Model:             execModel,
				NativeToolCalling: &t,
				Streaming:         &t,
				SupportsReasoning: &t,
			},
			"plan": {
				Name:              "plan",
				Type:              "openai-compatible",
				BaseURL:           "http://plan.test/v1",
				Model:             planModel,
				NativeToolCalling: &t,
			},
			"rev": {
				Name:              "rev",
				Type:              "openai-compatible",
				BaseURL:           "http://rev.test/v1",
				Model:             revModel,
				NativeToolCalling: &t,
			},
		},
		Roles: RolesConfig{
			Executor: RoleAssignment{Primary: "exec"},
			Planner:  RoleAssignment{Primary: "plan"},
			Reviewer: RoleAssignment{Primary: "rev"},
		},
	}
}

func TestBuildGatewayRoleCapabilitiesAreIndependent(t *testing.T) {
	cfg := buildTestConfig("gpt-4o", "claude-3-5-sonnet-20241022", "gpt-4")
	gw, _, execCfg, err := cfg.BuildGateway(func(bool, string) {}, func(string) {})
	if err != nil {
		t.Fatalf("BuildGateway: %v", err)
	}
	_ = execCfg

	execCaps := gw.For(model.RoleExecutor).Capabilities()
	planCaps := gw.For(model.RolePlanner).Capabilities()
	revCaps := gw.For(model.RoleReviewer).Capabilities()

	if execCaps.ContextTokens != 128_000 {
		t.Errorf("executor (gpt-4o) context = %d, want 128000", execCaps.ContextTokens)
	}
	if planCaps.ContextTokens != 200_000 {
		t.Errorf("planner (claude-3-5-sonnet) context = %d, want 200000", planCaps.ContextTokens)
	}
	if revCaps.ContextTokens != 8192 {
		t.Errorf("reviewer (gpt-4) context = %d, want 8192", revCaps.ContextTokens)
	}
	// Confirm they are truly independent (not sharing the executor's value).
	if execCaps.ContextTokens == planCaps.ContextTokens {
		t.Error("executor and planner have same context tokens; they should differ for these models")
	}
}

func TestBuildGatewayFallbackResolvesSeparately(t *testing.T) {
	t2 := true
	cfg := Config{
		Version:        1,
		ActiveProvider: "primary",
		Providers: map[string]ProviderConfig{
			"primary": {
				Name: "primary", Type: "openai-compatible",
				BaseURL: "http://primary.test/v1",
				Model:   "gpt-4o", NativeToolCalling: &t2,
			},
			"fallback": {
				Name: "fallback", Type: "openai-compatible",
				BaseURL: "http://fallback.test/v1",
				Model:   "gpt-4", NativeToolCalling: &t2,
			},
		},
		Roles: RolesConfig{
			Executor: RoleAssignment{Primary: "primary", Fallback: "fallback"},
			Planner:  RoleAssignment{Primary: "primary"},
			Reviewer: RoleAssignment{Primary: "primary"},
		},
	}
	gw, _, _, err := cfg.BuildGateway(func(bool, string) {}, func(string) {})
	if err != nil {
		t.Fatalf("BuildGateway: %v", err)
	}

	execCaps := gw.For(model.RoleExecutor).Capabilities()
	// FallbackProvider.Capabilities() returns Primary's capabilities.
	if execCaps.ContextTokens != 128_000 {
		t.Errorf("FallbackProvider.Capabilities primary context = %d, want 128000", execCaps.ContextTokens)
	}
}

func TestBuildGatewayWithProviderDataOverridesCatalog(t *testing.T) {
	cfg := buildTestConfig("gpt-4o", "gpt-4o", "gpt-4o")
	// Simulate a provider that reported a 500k context window for gpt-4o.
	providerCtxMap := map[string]int{"exec/gpt-4o": 500_000}
	gw, _, _, err := cfg.BuildGatewayWithProviderData(func(bool, string) {}, func(string) {}, providerCtxMap)
	if err != nil {
		t.Fatalf("BuildGatewayWithProviderData: %v", err)
	}
	execCaps := gw.For(model.RoleExecutor).Capabilities()
	if execCaps.ContextTokens != 500_000 {
		t.Errorf("executor context = %d, want 500000 (provider-reported)", execCaps.ContextTokens)
	}
	if execCaps.Source != "provider" {
		t.Errorf("Source = %q, want \"provider\"", execCaps.Source)
	}
}

func TestBuildGatewayUserOverrideTrumpsProviderData(t *testing.T) {
	cfg := buildTestConfig("gpt-4o", "gpt-4o", "gpt-4o")
	cfg.Providers["exec"] = ProviderConfig{
		Name:          "exec",
		Type:          "openai-compatible",
		BaseURL:       "http://exec.test/v1",
		Model:         "gpt-4o",
		ContextTokens: 32_000, // explicit user value
	}
	// Provider reports 500k — user's 32k should still win.
	providerCtxMap := map[string]int{"exec/gpt-4o": 500_000}
	gw, _, _, err := cfg.BuildGatewayWithProviderData(func(bool, string) {}, func(string) {}, providerCtxMap)
	if err != nil {
		t.Fatalf("BuildGatewayWithProviderData: %v", err)
	}
	execCaps := gw.For(model.RoleExecutor).Capabilities()
	if execCaps.ContextTokens != 32_000 {
		t.Errorf("executor context = %d, want 32000 (user override)", execCaps.ContextTokens)
	}
	if execCaps.Source != "user" {
		t.Errorf("Source = %q, want \"user\"", execCaps.Source)
	}
}

// ---------------------------------------------------------------------------
// OpenRouter model routing
// ---------------------------------------------------------------------------

func TestBuildGatewayOpenRouterModelResolution(t *testing.T) {
	t2 := true
	cfg := Config{
		Version:        1,
		ActiveProvider: "or",
		Providers: map[string]ProviderConfig{
			"or": {
				Name:              "or",
				Type:              "openai-compatible",
				BaseURL:           "https://openrouter.ai/api/v1",
				Model:             "anthropic/claude-3-5-sonnet-20241022",
				NativeToolCalling: &t2,
			},
		},
		Roles: RolesConfig{
			Executor: RoleAssignment{Primary: "or"},
			Planner:  RoleAssignment{Primary: "or"},
			Reviewer: RoleAssignment{Primary: "or"},
		},
	}
	gw, _, _, err := cfg.BuildGateway(func(bool, string) {}, func(string) {})
	if err != nil {
		t.Fatalf("BuildGateway: %v", err)
	}
	caps := gw.For(model.RoleExecutor).Capabilities()
	// anthropic/claude-3-5-sonnet should resolve via OpenRouter passthrough.
	if caps.ContextTokens != 200_000 {
		t.Errorf("OpenRouter passthrough context = %d, want 200000", caps.ContextTokens)
	}
}
