package model

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
)

// Standard reasoning roles (04-LLM-REASONING-ENGINE.md, 17-LLM-PROVIDER-ABSTRACTION.md).
const (
	RolePlanner  = "planner"
	RoleExecutor = "executor"
	RoleReviewer = "reviewer"
)

// Capabilities describes a provider's model/transport capabilities.
type Capabilities struct {
	ContextTokens     int  `json:"context_tokens"`
	MaxOutputTokens   int  `json:"max_output_tokens"`   // 0 = unknown / same as context
	NativeToolCalling bool `json:"native_tool_calling"`
	Streaming         bool `json:"streaming"`
	SupportsReasoning bool `json:"supports_reasoning"`

	// Source records where the values came from, for diagnostics and
	// distinguishing automatic discovery from manual configuration.
	// Values: "user", "provider", "catalog", "default".
	Source string `json:"source,omitempty"`
}

// Provider abstracts an LLM backend behind a single completion contract.
type Provider interface {
	Complete(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error)
	Capabilities() Capabilities
}

// Gateway routes each reasoning role to its configured Provider.
type Gateway interface {
	For(role string) Provider
}

// ClientProvider adapts *Client to Provider.
type ClientProvider struct {
	Client *Client
	Caps   Capabilities
}

func (c *ClientProvider) Complete(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error) {
	if c == nil || c.Client == nil {
		return Reply{}, errors.New("model: nil client provider")
	}
	if !c.Caps.NativeToolCalling {
		tools = nil
	}
	return c.Client.Chat(ctx, msgs, tools, p)
}

func (c *ClientProvider) Capabilities() Capabilities {
	if c == nil {
		return Capabilities{}
	}
	caps := c.Caps
	if caps.ContextTokens <= 0 {
		caps.ContextTokens = 32768
		if caps.Source == "user" || caps.Source == "catalog" {
			// user/catalog already set their own floor; only the default fallback gets the hardcoded value
		}
	}
	return caps
}

// FallbackProvider tries Primary and falls back to Secondary if Primary returns an error.
type FallbackProvider struct {
	Primary   Provider
	Secondary Provider
}

func (f *FallbackProvider) Complete(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error) {
	if f == nil || f.Primary == nil {
		if f != nil && f.Secondary != nil {
			return f.Secondary.Complete(ctx, msgs, tools, p)
		}
		return Reply{}, errors.New("model: no provider configured")
	}
	rep, err := f.Primary.Complete(ctx, msgs, tools, p)
	if err == nil {
		return rep, nil
	}
	if f.Secondary != nil && ctx.Err() == nil {
		return f.Secondary.Complete(ctx, msgs, tools, p)
	}
	return rep, err
}

func (f *FallbackProvider) Capabilities() Capabilities {
	if f != nil && f.Primary != nil {
		return f.Primary.Capabilities()
	}
	if f != nil && f.Secondary != nil {
		return f.Secondary.Capabilities()
	}
	return Capabilities{}
}

// RoleUsage aggregates token and request counts per reasoning role.
type RoleUsage struct {
	Calls        int `json:"calls"`
	PromptTokens int `json:"prompt_tokens"`
	GenTokens    int `json:"gen_tokens"`
}

// UsageTracker records token usage per role in a thread-safe map.
type UsageTracker struct {
	mu    sync.Mutex
	roles map[string]RoleUsage
}

func NewUsageTracker() *UsageTracker {
	return &UsageTracker{roles: make(map[string]RoleUsage)}
}

func (u *UsageTracker) Record(role string, rep Reply) {
	if u == nil {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	cur := u.roles[role]
	cur.Calls++
	cur.PromptTokens += rep.PromptTokens
	cur.GenTokens += rep.GenTokens
	u.roles[role] = cur
}

func (u *UsageTracker) Snapshot() map[string]RoleUsage {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make(map[string]RoleUsage, len(u.roles))
	for k, v := range u.roles {
		out[k] = v
	}
	return out
}

// RoleGateway maps planner, executor, and reviewer roles to Providers with optional default fallback.
type RoleGateway struct {
	Default   Provider
	Providers map[string]Provider
}

func (g *RoleGateway) For(role string) Provider {
	if g == nil {
		return nil
	}
	if p, ok := g.Providers[role]; ok && p != nil {
		return p
	}
	return g.Default
}
