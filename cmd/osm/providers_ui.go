package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"caesar-osm/modules/config"
	"caesar-osm/modules/model"
)

type providerPreset struct {
	Name    string
	Type    string
	BaseURL string
	KeyEnv  string
	Default string
	Note    string
}

var providerPresets = []providerPreset{
	{
		Name:    "openrouter",
		Type:    "openai-compatible",
		BaseURL: "https://openrouter.ai/api/v1",
		KeyEnv:  "OPENROUTER_API_KEY",
		Default: "openrouter/auto",
		Note:    "hosted · many free & paid models",
	},
	{
		Name:    "groq",
		Type:    "openai-compatible",
		BaseURL: "https://api.groq.com/openai/v1",
		KeyEnv:  "GROQ_API_KEY",
		Default: "llama-3.3-70b-versatile",
		Note:    "hosted · fast inference",
	},
	{
		Name:    "openai",
		Type:    "openai",
		BaseURL: "https://api.openai.com/v1",
		KeyEnv:  "OPENAI_API_KEY",
		Default: "gpt-4o",
		Note:    "hosted · OpenAI",
	},
	{
		Name:    "anthropic",
		Type:    "anthropic",
		BaseURL: "https://api.anthropic.com/v1",
		KeyEnv:  "ANTHROPIC_API_KEY",
		Default: "claude-sonnet-4-20250514",
		Note:    "hosted · Anthropic",
	},
	{
		Name:    "gemini",
		Type:    "openai-compatible",
		BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai",
		KeyEnv:  "GEMINI_API_KEY",
		Default: "gemini-2.0-flash",
		Note:    "hosted · Google Gemini",
	},
	{
		Name:    "ollama",
		Type:    "openai-compatible",
		BaseURL: "http://127.0.0.1:11434/v1",
		Default: "qwen2.5:14b",
		Note:    "local · Ollama",
	},
	{
		Name:    "local",
		Type:    "llama-server",
		BaseURL: "http://127.0.0.1:8090/v1",
		Default: "default",
		Note:    "local · llama-server / vLLM",
	},
}

type discoveredModel struct {
	Provider string
	ModelID  string
	Context  int
	Offline  string
}

// discoverProviderModels queries /models on configured providers concurrently, falling back to
// each provider's configured model when offline or when a server does not list models.
func discoverProviderModels(ctx context.Context, cfg config.Config, onlyProvider string) []discoveredModel {
	names := make([]string, 0, len(cfg.Providers))
	for name := range cfg.Providers {
		if onlyProvider != "" && name != onlyProvider {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	type result struct {
		name   string
		models []discoveredModel
	}
	ch := make(chan result, len(names))
	var wg sync.WaitGroup
	for _, name := range names {
		p := cfg.Providers[name]
		wg.Add(1)
		go func(provName string, pc config.ProviderConfig) {
			defer wg.Done()
			ids, ctxMap, err := fetchRemoteModels(ctx, pc)
			var out []discoveredModel
			seen := map[string]bool{}
			for _, id := range ids {
				if id == "" || seen[id] {
					continue
				}
				seen[id] = true
				out = append(out, discoveredModel{Provider: provName, ModelID: id, Context: ctxMap[id]})
			}
			if pc.Model != "" && !seen[pc.Model] {
				off := ""
				if err != nil {
					off = err.Error()
				}
				out = append([]discoveredModel{{
					Provider: provName, ModelID: pc.Model,
					Context: pc.ContextTokens, Offline: off,
				}}, out...)
			} else if len(out) == 0 {
				off := "no models listed"
				if err != nil {
					off = err.Error()
				}
				out = append(out, discoveredModel{Provider: provName, ModelID: cmp.Or(pc.Model, "default"), Offline: off})
			}
			ch <- result{name: provName, models: out}
		}(name, p)
	}
	wg.Wait()
	close(ch)

	byProv := map[string][]discoveredModel{}
	for r := range ch {
		byProv[r.name] = r.models
	}
	var all []discoveredModel
	for _, name := range names {
		all = append(all, byProv[name]...)
	}
	return all
}

func fetchRemoteModels(ctx context.Context, p config.ProviderConfig) ([]string, map[string]int, error) {
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return nil, nil, fmt.Errorf("missing base_url")
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, base+"/models", nil)
	if err != nil {
		return nil, nil, err
	}
	if key := p.ResolveAPIKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, nil, err
	}
	var env struct {
		Data []struct {
			ID            string `json:"id"`
			ContextLength int    `json:"context_length"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, nil, err
	}
	ids := make([]string, 0, len(env.Data))
	ctxMap := make(map[string]int, len(env.Data))
	for _, d := range env.Data {
		if d.ID != "" {
			ids = append(ids, d.ID)
			if d.ContextLength > 0 {
				ctxMap[d.ID] = d.ContextLength
			}
		}
	}
	sort.Strings(ids)
	return ids, ctxMap, nil
}

func (a *App) handleModels(arg string) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			a.pickModelInteractive("")
			return
		}
		a.ui.PrintProviders(a.cfg)
		a.ui.Info("Tip: use `/models <provider>` or `/models <provider>/<model>` to switch, or `/connect` to add a provider.")
		return
	}

	// Support `/models <provider>` or `/models <provider>/<model>`.
	if _, ok := a.cfg.Providers[arg]; ok {
		a.activateProviderModel(arg, "", 0)
		return
	}
	if prov, modelID, hasSlash := strings.Cut(arg, "/"); hasSlash {
		if _, ok := a.cfg.Providers[prov]; ok && modelID != "" {
			a.activateProviderModel(prov, modelID, 0)
			return
		}
	}

	a.ui.Err(fmt.Sprintf("Unknown provider %q. Run `/models` to pick or `/connect` to add one.", arg))
}

func (a *App) pickModelInteractive(onlyProvider string) {
	a.ui.Note("Querying configured providers for available models...")
	entries := discoverProviderModels(context.Background(), a.cfg, onlyProvider)
	if len(entries) == 0 {
		a.ui.Warn("No providers configured. Run `/connect` to add one.")
		return
	}

	items := make([]PickerItem, 0, len(entries))
	ctxByVal := map[string]int{}
	for _, e := range entries {
		p := a.cfg.Providers[e.Provider]
		active := e.Provider == a.cfg.ActiveProvider && e.ModelID == p.Model
		var det []string
		det = append(det, e.Provider)
		if e.Context > 0 {
			det = append(det, fmt.Sprintf("%dk ctx", e.Context/1000))
		}
		if e.Offline != "" {
			det = append(det, "offline: "+e.Offline)
		}
		val := e.Provider + "\x00" + e.ModelID
		ctxByVal[val] = e.Context
		items = append(items, PickerItem{
			Label:  e.Provider + " / " + e.ModelID,
			Detail: strings.Join(det, " · "),
			Value:  val,
			Active: active,
		})
	}

	picked, ok := pickFromList(os.Stdin, "Select model", items)
	if !ok {
		a.ui.Note("Kept " + a.cfg.ActiveProvider + " / " + a.cfg.Providers[a.cfg.ActiveProvider].Model)
		return
	}
	prov, modelID, _ := strings.Cut(picked.Value, "\x00")
	a.activateProviderModel(prov, modelID, ctxByVal[picked.Value])
}

func (a *App) activateProviderModel(prov, modelID string, ctxTokens int) {
	p, ok := a.cfg.Providers[prov]
	if !ok {
		a.ui.Err(fmt.Sprintf("Unknown provider %q.", prov))
		return
	}
	if modelID != "" {
		p.Model = modelID
	}
	if ctxTokens > 0 && p.ContextTokens == 0 {
		p.ContextTokens = ctxTokens
	}
	// When the user picks a model interactively and has not set MaxTokens/ContextTokens
	// explicitly, seed from the catalog so investigations start with correct budgets.
	spec, known := model.LookupModel(p.Model)
	if known {
		if p.ContextTokens <= 0 {
			p.ContextTokens = spec.ContextTokens
		}
		if p.MaxTokens <= 0 && spec.MaxOutputTokens > 0 {
			p.MaxTokens = spec.MaxOutputTokens
		}
	}
	a.cfg.Providers[prov] = p
	a.cfg.ActiveProvider = prov
	a.cfg.Roles.Planner.Primary = prov
	a.cfg.Roles.Executor.Primary = prov
	a.cfg.Roles.Reviewer.Primary = prov
	if a.cfgPath != "" {
		if err := config.Save(a.cfgPath, a.cfg); err != nil {
			a.ui.Err("Failed to save config: " + err.Error())
			return
		}
	}
	a.refreshChatContext()
	a.ui.Success(fmt.Sprintf("Switched active provider to %q (%s)", prov, p.Model))
}

func (a *App) handleConnect(arg string) {
	fields := strings.Fields(arg)
	if len(fields) >= 3 {
		a.saveConnectedProvider(fields[0], "openai-compatible", fields[1], fields[2], "", func() string {
			if len(fields) >= 4 {
				return fields[3]
			}
			return ""
		}())
		return
	}

	if !term.IsTerminal(int(os.Stdin.Fd())) {
		a.ui.Warn("Usage: /connect <name> <base_url> <model> [api_key_env]")
		return
	}

	name := strings.TrimSpace(arg)
	if name == "" {
		items := make([]PickerItem, 0, len(providerPresets)+1)
		for _, pre := range providerPresets {
			det := pre.Note
			if have, ok := a.cfg.Providers[pre.Name]; ok && (pre.KeyEnv == "" || have.ResolveAPIKey() != "") {
				det += " · connected"
			} else if pre.KeyEnv != "" && os.Getenv(pre.KeyEnv) != "" {
				det += " · $" + pre.KeyEnv + " set"
			}
			items = append(items, PickerItem{
				Label:  pre.Name,
				Detail: det,
				Value:  pre.Name,
				Active: pre.Name == a.cfg.ActiveProvider,
			})
		}
		items = append(items, PickerItem{
			Label:  "other",
			Detail: "custom OpenAI-compatible server",
			Value:  "other",
		})
		picked, ok := pickFromList(os.Stdin, "Connect a provider", items)
		if !ok {
			return
		}
		name = picked.Value
	}

	var pre providerPreset
	if idx := slices.IndexFunc(providerPresets, func(p providerPreset) bool { return p.Name == name }); idx >= 0 {
		pre = providerPresets[idx]
	} else if name != "other" {
		a.ui.Err(fmt.Sprintf("Unknown preset %q. Run `/connect` to pick one, or `/connect <name> <url> <model> [key_env]`.", name))
		return
	}

	if name == "other" {
		cname, ok := readPromptValue(os.Stdin, "Provider name (e.g. lab): ", "", false)
		if !ok || cname == "" {
			return
		}
		curl, ok := readPromptValue(os.Stdin, "Base URL (e.g. https://api.example.com/v1): ", "", false)
		if !ok || curl == "" {
			return
		}
		ckey, ok := readPromptValue(os.Stdin, "API key (optional, Enter for none): ", "", true)
		if !ok {
			return
		}
		a.saveConnectedProvider(cname, "openai-compatible", curl, "default", ckey, "")
		a.pickModelInteractive(cname)
		return
	}

	baseURL := pre.BaseURL
	apiKey := ""
	keyEnv := pre.KeyEnv
	if pre.KeyEnv != "" {
		hint := fmt.Sprintf("API key for %s (Enter to use $%s or keep saved): ", pre.Name, pre.KeyEnv)
		val, ok := readPromptValue(os.Stdin, hint, "", true)
		if !ok {
			return
		}
		if val != "" {
			apiKey = val
			keyEnv = ""
		} else if existing, ok := a.cfg.Providers[pre.Name]; ok && existing.APIKey != "" {
			apiKey = existing.APIKey
			keyEnv = existing.APIKeyEnv
		}
	} else {
		val, ok := readPromptValue(os.Stdin, fmt.Sprintf("Base URL for %s: ", pre.Name), pre.BaseURL, false)
		if !ok || val == "" {
			return
		}
		baseURL = val
	}

	modelName := pre.Default
	if existing, ok := a.cfg.Providers[pre.Name]; ok && existing.Model != "" {
		modelName = existing.Model
	}
	a.saveConnectedProvider(pre.Name, pre.Type, baseURL, modelName, apiKey, keyEnv)
	a.pickModelInteractive(pre.Name)
}

func (a *App) saveConnectedProvider(name, ptype, baseURL, modelName, apiKey, keyEnv string) {
	t := true
	modelID := cmp.Or(modelName, "default")
	// Seed ContextTokens and MaxTokens from the catalog so new providers start
	// with realistic values. User can always override in config.json.
	spec, _ := model.LookupModel(modelID)
	ctxTokens := spec.ContextTokens
	maxTokens := spec.MaxOutputTokens
	if ctxTokens <= 0 {
		ctxTokens = 65536 // conservative default for unknown hosted models
	}
	if maxTokens <= 0 {
		maxTokens = 4096 // conservative default for unknown hosted models
	}
	p := config.ProviderConfig{
		Name:              name,
		Type:              cmp.Or(ptype, "openai-compatible"),
		BaseURL:           strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:            apiKey,
		APIKeyEnv:         keyEnv,
		Model:             modelID,
		MaxTokens:         maxTokens,
		Effort:            "high",
		ContextTokens:     ctxTokens,
		NativeToolCalling: &t,
		Streaming:         &t,
		SupportsReasoning: &t,
	}
	if a.cfg.Providers == nil {
		a.cfg.Providers = map[string]config.ProviderConfig{}
	}
	a.cfg.Providers[name] = p
	a.cfg.ActiveProvider = name
	a.cfg.Roles.Planner.Primary = name
	a.cfg.Roles.Executor.Primary = name
	a.cfg.Roles.Reviewer.Primary = name
	if err := a.cfg.Validate(); err != nil {
		a.ui.Err("Invalid provider config: " + err.Error())
		return
	}
	if a.cfgPath != "" {
		if err := config.Save(a.cfgPath, a.cfg); err != nil {
			a.ui.Err("Failed to save config: " + err.Error())
			return
		}
	}
	a.refreshChatContext()
	a.ui.Success(fmt.Sprintf("Configured and activated provider %q (%s @ %s)", name, p.Model, p.BaseURL))
}
