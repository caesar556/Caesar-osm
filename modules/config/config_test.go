package config

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/model"
)

func TestInitLoadSaveAndValidate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	created, err := Init(path)
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if !created {
		t.Fatal("expected Init to create new config file")
	}

	created2, err := Init(path)
	if err != nil {
		t.Fatalf("second Init failed: %v", err)
	}
	if created2 {
		t.Fatal("expected second Init not to overwrite existing file")
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ActiveProvider != "local" {
		t.Fatalf("expected active_provider local, got %q", cfg.ActiveProvider)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config file missing: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}
}

func TestValidationRejectsBrokenConfig(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ActiveProvider = "missing"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for missing active_provider")
	}

	cfg = DefaultConfig()
	cfg.Roles.Reviewer = RoleAssignment{Primary: "local", Fallback: "nonexistent"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for missing fallback provider")
	}

	cfg = DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = "ftp://bad"
	cfg.Providers["local"] = p
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected validation error for invalid base_url")
	}
}

func TestAPIKeyResolutionAndMasking(t *testing.T) {
	t.Setenv("TEST_OSM_KEY", "sk-secret-value-123456789")
	p := ProviderConfig{
		Name:      "test",
		Type:      "openai-compatible",
		BaseURL:   "https://api.example.com/v1",
		APIKeyEnv: "TEST_OSM_KEY",
	}
	if got := p.ResolveAPIKey(); got != "sk-secret-value-123456789" {
		t.Fatalf("unexpected resolved key: %q", got)
	}
	summary := p.MaskedKeySummary()
	if strings.Contains(summary, "123456789") {
		t.Fatalf("MaskedKeySummary leaked secret: %q", summary)
	}
	if !strings.Contains(summary, "TEST_OSM_KEY") {
		t.Fatalf("expected env var name in summary, got %q", summary)
	}

	pLit := ProviderConfig{
		Name:    "lit",
		BaseURL: "https://api.example.com/v1",
		APIKey:  "sk-abcdef1234567890",
	}
	if sum := pLit.MaskedKeySummary(); strings.Contains(sum, "1234567890") {
		t.Fatalf("MaskedKeySummary leaked literal secret: %q", sum)
	}
}

func TestBuildGatewayAndConnectivity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	cfg.Roles.Reviewer = RoleAssignment{Primary: "local", Fallback: "openai"}

	gw, cli, _, err := cfg.BuildGateway(nil, nil)
	if err != nil {
		t.Fatalf("BuildGateway failed: %v", err)
	}
	if cli == nil || cli.URL != srv.URL+"/v1" {
		t.Fatalf("unexpected client URL: %+v", cli)
	}
	if gw.For(model.RoleExecutor) == nil || gw.For(model.RolePlanner) == nil || gw.For(model.RoleReviewer) == nil {
		t.Fatal("expected all role providers to be populated")
	}

	status, _, err := cfg.TestConnectivity(context.Background(), "local")
	if err != nil {
		t.Fatalf("TestConnectivity failed: %v", err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("expected 200 status, got %q", status)
	}
}

func TestConnectivityFallsBackToChatEndpointWhenModelsListingIsAbsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/models":
			http.NotFound(w, r)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/chat/completions":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"Missing or invalid Authorization header."}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	status, _, err := cfg.TestConnectivity(context.Background(), "local")
	if err != nil {
		t.Fatalf("TestConnectivity should treat a present chat route as reachable: %v", err)
	}
	if !strings.Contains(status, "chat endpoint reachable") {
		t.Fatalf("expected chat-endpoint fallback status, got %q", status)
	}
}

func TestConnectivityFailsWhenNeitherModelsNorChatEndpointAnswers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	cfg := DefaultConfig()
	p := cfg.Providers["local"]
	p.BaseURL = srv.URL + "/v1"
	cfg.Providers["local"] = p
	if _, _, err := cfg.TestConnectivity(context.Background(), "local"); err == nil {
		t.Fatal("expected connectivity failure when no provider route answers")
	}
}

func TestLegacyConfigMigrationAndEnvBraces(t *testing.T) {
	t.Setenv("LEGACY_KEY", "sk-legacy-1234567890")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	legacyJSON := `{
  "model": "openrouter/qwen3",
  "mode": "auto_safe",
  "steps": 50,
  "provider": {
    "openrouter": {
      "name": "openrouter",
      "options": {
        "baseURL": "https://openrouter.ai/api/v1",
        "apiKey": "{env:LEGACY_KEY}"
      },
      "models": { "qwen3": {} }
    }
  }
}`
	if err := os.WriteFile(path, []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if cfg.ActiveProvider != "openrouter" {
		t.Fatalf("expected active_provider openrouter, got %q", cfg.ActiveProvider)
	}
	p := cfg.Providers["openrouter"]
	if p.Model != "qwen3" || p.ResolveAPIKey() != "sk-legacy-1234567890" {
		t.Fatalf("unexpected migrated provider: %+v", p)
	}
	if sum := p.MaskedKeySummary(); strings.Contains(sum, "1234567890") || !strings.Contains(sum, "LEGACY_KEY") {
		t.Fatalf("unexpected masked summary: %q", sum)
	}
}
