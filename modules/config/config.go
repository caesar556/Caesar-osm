// Package config manages persistent, validated configuration for OSM's LLM providers,
// role assignments (planner/executor/reviewer), fallbacks, and engagement defaults.
package config

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"caesar-osm/modules/hooks"
	"caesar-osm/modules/mcp"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

const (
	DefaultConfigDir  = ".osm"
	DefaultConfigFile = "config.json"
)

// ProviderConfig defines one named LLM provider endpoint and its capabilities/parameters.
type ProviderConfig struct {
	Name              string  `json:"name"`
	Type              string  `json:"type"` // e.g. "openai-compatible", "llama-server", "openai", "openrouter", "anthropic"
	BaseURL           string  `json:"base_url"`
	APIKey            string  `json:"api_key,omitempty"`     // literal key or env ref like "$OSM_API_KEY" / "env:OSM_API_KEY"
	APIKeyEnv         string  `json:"api_key_env,omitempty"` // explicit env var name, e.g. "OSM_API_KEY"
	Model             string  `json:"model"`
	Temperature       float64 `json:"temperature,omitempty"`
	TopP              float64 `json:"top_p,omitempty"`
	TopK              int     `json:"top_k,omitempty"`
	MaxTokens         int     `json:"max_tokens,omitempty"`
	Effort            string  `json:"effort,omitempty"` // off|low|medium|high|xhigh
	ContextTokens     int     `json:"context_tokens,omitempty"`
	NativeToolCalling *bool   `json:"native_tool_calling,omitempty"`
	Streaming         *bool   `json:"streaming,omitempty"`
	SupportsReasoning *bool   `json:"supports_reasoning,omitempty"`
}

// RoleAssignment maps a reasoning role to a primary provider and optional fallback provider.
type RoleAssignment struct {
	Primary  string `json:"primary"`
	Fallback string `json:"fallback,omitempty"`
}

// RolesConfig defines provider assignments per reasoning role.
type RolesConfig struct {
	Planner  RoleAssignment `json:"planner,omitempty"`
	Executor RoleAssignment `json:"executor,omitempty"`
	Reviewer RoleAssignment `json:"reviewer,omitempty"`
}

// CaidoConfig stores the user's Caido proxy connection details.
type CaidoConfig struct {
	URL     string `json:"url,omitempty"`
	Refresh string `json:"refresh,omitempty"`
	Token   string `json:"token,omitempty"`
}

// RulesConfig stores program rules (headers, rate limit, onebug, callback, notes).
type RulesConfig struct {
	Headers  map[string]string `json:"headers,omitempty"`
	Rate     int               `json:"rate,omitempty"`
	Note     string            `json:"note,omitempty"`
	OneBug   bool              `json:"one_bug,omitempty"`
	Callback string            `json:"callback,omitempty"`
	Done     map[string]string `json:"done,omitempty"`
}

// WebResearchConfig stores optional API keys/endpoints for public research.
type WebResearchConfig struct {
	GoogleAPIKey    string `json:"google_api_key,omitempty"`
	GoogleCSEID     string `json:"google_cse_id,omitempty"`
	NVDAPIKey       string `json:"nvd_api_key,omitempty"`
	GitHubToken     string `json:"github_token,omitempty"`
	SearxNGEndpoint string `json:"searxng_endpoint,omitempty"`
	MaxResults      int    `json:"max_results,omitempty"`
	TimeoutSeconds  int    `json:"timeout_seconds,omitempty"`
}

// WorkspaceConfig stores per-target scope, rules, and test accounts.
type WorkspaceConfig struct {
	Name      string                   `json:"name"`
	Scope     string                   `json:"scope,omitempty"`
	Rules     RulesConfig              `json:"rules,omitempty"`
	Accounts  map[string]tools.Account `json:"accounts,omitempty"`
	UpdatedAt string                   `json:"updated_at,omitempty"`
}

// Config is the persistent OSM configuration stored in ~/.osm/config.json (0600).
type Config struct {
	Version         int                        `json:"version"`
	ActiveProvider  string                     `json:"active_provider"`
	ApprovalMode    string                     `json:"approval_mode,omitempty"` // ask | auto_safe | yolo
	MaxSteps        int                        `json:"max_steps,omitempty"`
	Scope           string                     `json:"scope,omitempty"`
	ActiveWorkspace string                     `json:"active_workspace,omitempty"`
	Workspaces      map[string]WorkspaceConfig `json:"workspaces,omitempty"`
	Providers       map[string]ProviderConfig  `json:"providers"`
	Roles           RolesConfig                `json:"roles,omitempty"`
	Accounts        map[string]tools.Account   `json:"accounts,omitempty"`
	Rules           RulesConfig                `json:"rules,omitempty"`
	Caido           CaidoConfig                `json:"caido,omitempty"`
	MCP             map[string]mcp.Server      `json:"mcp,omitempty"`
	Hooks           hooks.Hooks                `json:"hooks,omitempty"`
	WebResearch     WebResearchConfig          `json:"web_research,omitempty"`
}

// DefaultPath returns the default config path (~/.osm/config.json).
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, DefaultConfigDir, DefaultConfigFile), nil
}

// DefaultConfig returns a valid starter configuration using local llama-server or $OSM_API_KEY.
func DefaultConfig() Config {
	t := true
	return Config{
		Version:        1,
		ActiveProvider: "local",
		ApprovalMode:   "auto_safe",
		MaxSteps:       40,
		Providers: map[string]ProviderConfig{
			"local": {
				Name:              "local",
				Type:              "llama-server",
				BaseURL:           "http://127.0.0.1:8090/v1",
				Model:             "local-model",
				MaxTokens:         2048,
				Effort:            "high",
				ContextTokens:     32768,
				NativeToolCalling: &t,
				Streaming:         &t,
				SupportsReasoning: &t,
			},
			"openai": {
				Name:              "openai",
				Type:              "openai-compatible",
				BaseURL:           "https://api.openai.com/v1",
				APIKeyEnv:         "OSM_API_KEY",
				Model:             "gpt-4o",
				MaxTokens:         4096,
				Effort:            "high",
				ContextTokens:     128000,
				NativeToolCalling: &t,
				Streaming:         &t,
				SupportsReasoning: &t,
			},
		},
		Roles: RolesConfig{
			Planner:  RoleAssignment{Primary: "local"},
			Executor: RoleAssignment{Primary: "local"},
			Reviewer: RoleAssignment{Primary: "local"},
		},
	}
}

// Init creates a default config file at path if it does not already exist.
// Returns true if a new file was created.
func Init(path string) (bool, error) {
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	cfg := DefaultConfig()
	if err := Save(path, cfg); err != nil {
		return false, err
	}
	return true, nil
}

// Load reads and validates a config file from path, migrating legacy OSM config formats if needed.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(cfg.Providers) == 0 {
		cfg = migrateLegacyConfig(data, cfg)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("validate config %s: %w", path, err)
	}
	return cfg, nil
}

type legacyConfig struct {
	Provider map[string]struct {
		Name    string `json:"name"`
		Options struct {
			BaseURL string `json:"baseURL"`
			BaseUrl string `json:"base_url"`
			APIKey  string `json:"apiKey"`
			ApiKey  string `json:"api_key"`
		} `json:"options"`
		Models map[string]any `json:"models"`
	} `json:"provider"`
	Model string `json:"model"`
	Mode  string `json:"mode"`
	Steps int    `json:"steps"`
}

func migrateLegacyConfig(data []byte, cfg Config) Config {
	var leg legacyConfig
	_ = json.Unmarshal(data, &leg)

	if cfg.Providers == nil {
		cfg.Providers = make(map[string]ProviderConfig)
	}
	activeProv, activeModel, _ := strings.Cut(strings.TrimSpace(leg.Model), "/")
	t := true
	for name, lp := range leg.Provider {
		baseURL := strings.TrimSpace(lp.Options.BaseURL)
		if baseURL == "" {
			baseURL = strings.TrimSpace(lp.Options.BaseUrl)
		}
		if baseURL == "" {
			continue
		}
		apiKey := strings.TrimSpace(lp.Options.APIKey)
		if apiKey == "" {
			apiKey = strings.TrimSpace(lp.Options.ApiKey)
		}
		modelName := ""
		if name == activeProv && activeModel != "" {
			modelName = activeModel
		} else {
			for m := range lp.Models {
				modelName = m
				break
			}
		}
		if modelName == "" {
			modelName = "default"
		}
		pType := "openai-compatible"
		if strings.Contains(baseURL, "127.0.0.1") || strings.Contains(baseURL, "localhost") {
			pType = "llama-server"
		}
		cfg.Providers[name] = ProviderConfig{
			Name:              name,
			Type:              pType,
			BaseURL:           baseURL,
			APIKey:            apiKey,
			Model:             modelName,
			MaxTokens:         2048,
			Effort:            "high",
			ContextTokens:     32768,
			NativeToolCalling: &t,
			Streaming:         &t,
			SupportsReasoning: &t,
		}
	}
	if len(cfg.Providers) == 0 {
		def := DefaultConfig()
		cfg.Providers = def.Providers
		cfg.ActiveProvider = def.ActiveProvider
		if cfg.Roles == (RolesConfig{}) {
			cfg.Roles = def.Roles
		}
	} else if cfg.ActiveProvider == "" {
		if _, ok := cfg.Providers[activeProv]; ok {
			cfg.ActiveProvider = activeProv
		} else {
			for name := range cfg.Providers {
				cfg.ActiveProvider = name
				break
			}
		}
	}
	if cfg.ApprovalMode == "" && leg.Mode != "" {
		cfg.ApprovalMode = leg.Mode
	}
	if cfg.MaxSteps == 0 && leg.Steps > 0 {
		cfg.MaxSteps = leg.Steps
	}
	return cfg
}

// Save writes cfg atomically to path with 0600 permissions.
func Save(path string, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Validate checks structural and semantic validity of the configuration.
func (c Config) Validate() error {
	if len(c.Providers) == 0 {
		return errors.New("at least one provider must be configured")
	}
	if strings.TrimSpace(c.ActiveProvider) == "" {
		return errors.New("active_provider must be set")
	}
	if _, ok := c.Providers[c.ActiveProvider]; !ok {
		return fmt.Errorf("active_provider %q not found in providers", c.ActiveProvider)
	}
	switch strings.ToLower(strings.TrimSpace(c.ApprovalMode)) {
	case "", "ask", "auto_safe", "yolo":
	default:
		return fmt.Errorf("invalid approval_mode %q (expected ask, auto_safe, or yolo)", c.ApprovalMode)
	}
	for name, p := range c.Providers {
		if strings.TrimSpace(p.BaseURL) == "" {
			return fmt.Errorf("provider %q: base_url is required", name)
		}
		if !strings.HasPrefix(p.BaseURL, "http://") && !strings.HasPrefix(p.BaseURL, "https://") {
			return fmt.Errorf("provider %q: base_url must start with http:// or https://", name)
		}
		if p.Effort != "" {
			if _, ok := model.NormalizeEffort(p.Effort); !ok {
				return fmt.Errorf("provider %q: invalid effort %q", name, p.Effort)
			}
		}
		if p.MaxTokens < 0 {
			return fmt.Errorf("provider %q: max_tokens cannot be negative", name)
		}
		if p.ContextTokens < 0 {
			return fmt.Errorf("provider %q: context_tokens cannot be negative", name)
		}
	}
	checkRole := func(role string, ra RoleAssignment) error {
		if ra.Primary != "" {
			if _, ok := c.Providers[ra.Primary]; !ok {
				return fmt.Errorf("role %s primary provider %q not found", role, ra.Primary)
			}
		}
		if ra.Fallback != "" {
			if _, ok := c.Providers[ra.Fallback]; !ok {
				return fmt.Errorf("role %s fallback provider %q not found", role, ra.Fallback)
			}
		}
		return nil
	}
	if err := checkRole(model.RolePlanner, c.Roles.Planner); err != nil {
		return err
	}
	if err := checkRole(model.RoleExecutor, c.Roles.Executor); err != nil {
		return err
	}
	if err := checkRole(model.RoleReviewer, c.Roles.Reviewer); err != nil {
		return err
	}
	return nil
}

// ResolveAPIKey resolves a provider's API key from APIKeyEnv or APIKey ($VAR / env:VAR / {env:VAR} / literal).
// Never returns an error if no key is configured (local endpoints may not need a key).
func (p ProviderConfig) ResolveAPIKey() string {
	if env := strings.TrimSpace(p.APIKeyEnv); env != "" {
		if v := os.Getenv(env); v != "" {
			return v
		}
	}
	raw := strings.TrimSpace(p.APIKey)
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "{env:") && strings.HasSuffix(raw, "}") {
		return os.Getenv(strings.TrimSpace(raw[5 : len(raw)-1]))
	}
	if strings.HasPrefix(raw, "env:") {
		return os.Getenv(strings.TrimSpace(strings.TrimPrefix(raw, "env:")))
	}
	if strings.HasPrefix(raw, "$") && len(raw) > 1 {
		return os.Getenv(strings.TrimSpace(raw[1:]))
	}
	return raw
}

// MaskedKeySummary returns a safe, non-secret description of the key source for UI display.
func (p ProviderConfig) MaskedKeySummary() string {
	if env := strings.TrimSpace(p.APIKeyEnv); env != "" {
		if os.Getenv(env) != "" {
			return fmt.Sprintf("env:%s (set)", env)
		}
		return fmt.Sprintf("env:%s (unset)", env)
	}
	raw := strings.TrimSpace(p.APIKey)
	if raw == "" {
		return "none (local/unauthenticated)"
	}
	if (strings.HasPrefix(raw, "{env:") && strings.HasSuffix(raw, "}")) || strings.HasPrefix(raw, "env:") || strings.HasPrefix(raw, "$") {
		name := strings.TrimPrefix(strings.TrimPrefix(raw, "env:"), "$")
		if strings.HasPrefix(raw, "{env:") && strings.HasSuffix(raw, "}") {
			name = strings.TrimSpace(raw[5 : len(raw)-1])
		}
		if os.Getenv(name) != "" {
			return fmt.Sprintf("env:%s (set)", name)
		}
		return fmt.Sprintf("env:%s (unset)", name)
	}
	if len(raw) <= 8 {
		return "configured (****)"
	}
	return "configured (" + raw[:3] + "..." + raw[len(raw)-3:] + ")"
}

// Capabilities returns the model.Capabilities for this provider, using the
// resolution priority: user config > static catalog > safe default.
// Provider-reported data (from /models) is not available here; it is applied
// in BuildGateway when the caller supplies it.
func (p ProviderConfig) Capabilities() model.Capabilities {
	boolVal := func(b *bool, def bool) bool {
		if b == nil {
			return def
		}
		return *b
	}
	return model.ResolveCapabilities(
		p.ContextTokens, // user-set context window (0 = not set)
		p.MaxTokens,     // user-set output budget (0 = not set)
		0,               // no /models data available here
		p.Model,
		model.BoolCapabilities{
			NativeToolCalling: boolVal(p.NativeToolCalling, true),
			Streaming:         boolVal(p.Streaming, true),
			SupportsReasoning: boolVal(p.SupportsReasoning, true),
		},
	)
}

// AllKeys returns all resolved non-empty API keys for masking in model requests.
func (c Config) AllKeys() []string {
	var keys []string
	for _, p := range c.Providers {
		if k := p.ResolveAPIKey(); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}

// NewClient constructs a *model.Client for the named provider.
func (c Config) NewClient(name string, stream func(think bool, text string), busy func(why string)) (*model.Client, ProviderConfig, error) {
	p, ok := c.Providers[name]
	if !ok {
		return nil, ProviderConfig{}, fmt.Errorf("provider %q not found", name)
	}
	cli := &model.Client{
		URL:    strings.TrimRight(p.BaseURL, "/"),
		Key:    p.ResolveAPIKey(),
		Model:  p.Model,
		HTTP:   &http.Client{Timeout: 5 * time.Minute},
		Stream: stream,
		Busy:   busy,
		Mask:   c.AllKeys(),
	}
	return cli, p, nil
}

// BuildGateway constructs a *model.RoleGateway and the primary executor *model.Client.
// It resolves model capabilities for each role independently using the full
// priority order: user config > provider /models data (if available from
// providerContextMap) > static catalog > safe defaults.
// providerContextMap maps "providerName/modelID" to the context_length the
// /models endpoint reported; pass nil when that data is unavailable.
func (c Config) BuildGateway(stream func(think bool, text string), busy func(why string)) (*model.RoleGateway, *model.Client, ProviderConfig, error) {
	return c.buildGatewayWithProviderData(stream, busy, nil)
}

// BuildGatewayWithProviderData is like BuildGateway but lets the caller inject
// provider-reported context_length values (key: "providerName/modelID", value:
// context_length from /models). This keeps model capabilities separate from
// account rate limits.
func (c Config) BuildGatewayWithProviderData(stream func(think bool, text string), busy func(why string), providerCtxMap map[string]int) (*model.RoleGateway, *model.Client, ProviderConfig, error) {
	return c.buildGatewayWithProviderData(stream, busy, providerCtxMap)
}

func (c Config) buildGatewayWithProviderData(stream func(think bool, text string), busy func(why string), providerCtxMap map[string]int) (*model.RoleGateway, *model.Client, ProviderConfig, error) {
	execName := c.Roles.Executor.Primary
	if execName == "" {
		execName = c.ActiveProvider
	}
	execClient, execCfg, err := c.NewClient(execName, stream, busy)
	if err != nil {
		return nil, nil, ProviderConfig{}, err
	}

	boolVal := func(b *bool, def bool) bool {
		if b == nil {
			return def
		}
		return *b
	}

	// capForProvider resolves the full Capabilities for a named provider,
	// applying user > provider-reported > catalog > default priority.
	capForProvider := func(name string, pc ProviderConfig) model.Capabilities {
		providerCtx := 0
		if providerCtxMap != nil {
			providerCtx = providerCtxMap[name+"/"+pc.Model]
		}
		return model.ResolveCapabilities(
			pc.ContextTokens,
			pc.MaxTokens,
			providerCtx,
			pc.Model,
			model.BoolCapabilities{
				NativeToolCalling: boolVal(pc.NativeToolCalling, true),
				Streaming:         boolVal(pc.Streaming, true),
				SupportsReasoning: boolVal(pc.SupportsReasoning, true),
			},
		)
	}

	buildRole := func(ra RoleAssignment, fallbackDefault string, allowStream bool) (model.Provider, error) {
		primName := ra.Primary
		if primName == "" {
			primName = fallbackDefault
		}
		var st func(bool, string)
		if allowStream {
			st = stream
		}
		pCli, pCfg, err := c.NewClient(primName, st, busy)
		if err != nil {
			return nil, err
		}
		primCaps := capForProvider(primName, pCfg)
		prim := &model.ClientProvider{Client: pCli, Caps: primCaps}
		if ra.Fallback != "" {
			sCli, sCfg, err := c.NewClient(ra.Fallback, st, busy)
			if err != nil {
				return nil, err
			}
			secCaps := capForProvider(ra.Fallback, sCfg)
			sec := &model.ClientProvider{Client: sCli, Caps: secCaps}
			return &model.FallbackProvider{Primary: prim, Secondary: sec}, nil
		}
		return prim, nil
	}

	execProv, err := buildRole(c.Roles.Executor, c.ActiveProvider, true)
	if err != nil {
		return nil, nil, ProviderConfig{}, err
	}
	planProv, err := buildRole(c.Roles.Planner, execName, false)
	if err != nil {
		return nil, nil, ProviderConfig{}, err
	}
	revProv, err := buildRole(c.Roles.Reviewer, execName, false)
	if err != nil {
		return nil, nil, ProviderConfig{}, err
	}

	gw := &model.RoleGateway{
		Default: execProv,
		Providers: map[string]model.Provider{
			model.RolePlanner:  planProv,
			model.RoleExecutor: execProv,
			model.RoleReviewer: revProv,
		},
	}
	return gw, execClient, execCfg, nil
}

// chatProbe asks the provider's chat endpoint for a route-level answer: a body-bearing 4xx
// (auth, validation) still proves the endpoint exists and the server is up, unlike 404/405.
func (c Config) chatProbe(ctx context.Context, hc *http.Client, p ProviderConfig, path string) (status int, latency time.Duration, err error) {
	url := strings.TrimRight(p.BaseURL, "/") + path
	body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"ping"}],"max_completion_tokens":1}`, cmp.Or(p.Model, "ping"))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if key := p.ResolveAPIKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	start := time.Now()
	resp, err := hc.Do(req)
	latency = time.Since(start)
	if err != nil {
		return 0, latency, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	return resp.StatusCode, latency, nil
}

// TestConnectivity checks whether the named provider endpoint is reachable. GET /models is the
// primary probe; providers that expose no model listing (Gemini's OpenAI-compatible layer) are
// probed through POST /chat/completions instead, where any response other than 404/405 means the
// chat route exists and the server answered.
func (c Config) TestConnectivity(ctx context.Context, name string) (status string, latency time.Duration, err error) {
	p, ok := c.Providers[name]
	if !ok {
		return "", 0, fmt.Errorf("provider %q not found", name)
	}
	hc := &http.Client{Timeout: 8 * time.Second}
	url := strings.TrimRight(p.BaseURL, "/") + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	if key := p.ResolveAPIKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	start := time.Now()
	resp, err := hc.Do(req)
	latency = time.Since(start)
	if err != nil {
		return "", latency, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return fmt.Sprintf("HTTP %d OK", resp.StatusCode), latency, nil
	}
	if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
		return fmt.Sprintf("HTTP %d", resp.StatusCode), latency, fmt.Errorf("provider returned status %d", resp.StatusCode)
	}
	code, chatLatency, perr := c.chatProbe(ctx, hc, p, "/chat/completions")
	if code == http.StatusNotFound || code == http.StatusMethodNotAllowed || code == 0 {
		reason := fmt.Sprintf("no /models listing and chat endpoint unreachable")
		if perr != nil {
			reason = perr.Error()
		}
		return "", chatLatency, fmt.Errorf("provider %q: %s", name, reason)
	}
	return fmt.Sprintf("chat endpoint reachable (HTTP %d; no /models listing)", code), chatLatency, nil
}
