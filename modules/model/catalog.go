// Package model — static known-model catalog and capability resolution.
//
// Resolution priority (highest to lowest):
//  1. User override  — explicit values set in config (MaxTokens/ContextTokens > 0)
//  2. Provider data  — values reported by the provider's /models endpoint
//  3. Static catalog — well-known model capabilities by pattern match
//  4. Safe default   — conservative values that work on any OpenAI-compatible endpoint
//
// Model capabilities (context window, max output) are intentionally separate
// from account rate limits (TPM/RPM/RPD), which are discovered at request time.
package model

import (
	"regexp"
	"strings"
)

// ModelSpec records the known capability ceiling for a family of models.
// Zero means unknown / use a safe default.
type ModelSpec struct {
	ContextTokens   int
	MaxOutputTokens int
}

// safeDefault is the conservative fallback for unknown models: a small context
// window and output budget that any OpenAI-compatible endpoint should handle.
var safeDefault = ModelSpec{
	ContextTokens:   8192,
	MaxOutputTokens: 2048,
}

// catalogEntry is one rule in the static catalog: a compiled pattern that
// matches a model ID (case-insensitive) and the spec it carries.
type catalogEntry struct {
	re   *regexp.Regexp
	spec ModelSpec
}

// knownModels is the static catalog, ordered from most specific to least.
// Each entry is matched against the model identifier the provider returns
// (or the user configured), after lower-casing.  The first match wins.
//
// Key properties tracked:
//   - ContextTokens:   the model's context window (prompt + output together).
//   - MaxOutputTokens: the model's max single-reply output.
//     Zero means "same as context" (e.g. some local models have no separate cap).
//
// Update this table when a provider publishes new model specs. The table is
// intentionally simple: a regexp + two integers. No network calls needed.
var knownModels []catalogEntry

func init() {
	add := func(pattern string, ctx, out int) {
		knownModels = append(knownModels, catalogEntry{
			re:   regexp.MustCompile(`(?i)` + pattern),
			spec: ModelSpec{ContextTokens: ctx, MaxOutputTokens: out},
		})
	}

	// ── Gemini ────────────────────────────────────────────────────────────
	add(`gemini-2\.5`, 1_000_000, 65536)
	add(`gemini-2\.0`, 1_000_000, 8192)
	add(`gemini-flash-lite`, 1_000_000, 8192)
	add(`gemini-flash`, 1_000_000, 8192)
	add(`gemini-pro`, 2_000_000, 8192)
	add(`gemini`, 1_000_000, 8192) // catch-all for future Gemini variants

	// ── Anthropic / Claude ────────────────────────────────────────────────
	add(`claude-opus-4`, 200_000, 32000)
	add(`claude-sonnet-4|claude-4`, 200_000, 16000)
	add(`claude-3-7-sonnet`, 200_000, 128000)
	add(`claude-3-5-sonnet`, 200_000, 8192)
	add(`claude-3-5-haiku`, 200_000, 8192)
	add(`claude-3-opus`, 200_000, 4096)
	add(`claude-3-haiku`, 200_000, 4096)
	add(`claude-3-sonnet`, 200_000, 4096)
	add(`claude`, 100_000, 4096) // conservative fallback for unknown claude variants

	// ── OpenAI ────────────────────────────────────────────────────────────
	add(`gpt-4o-mini`, 128_000, 16384)
	add(`gpt-4o`, 128_000, 16384)
	add(`o4-mini`, 200_000, 100000)
	add(`o3-mini`, 200_000, 100000)
	add(`o3`, 200_000, 100000)
	add(`o1-mini`, 128_000, 65536)
	add(`o1-preview|o1`, 128_000, 32768)
	add(`gpt-4-turbo|gpt-4-1106|gpt-4-0125`, 128_000, 4096)
	add(`gpt-4`, 8192, 4096)
	add(`gpt-3\.5-turbo-16k`, 16384, 4096)
	add(`gpt-3\.5`, 4096, 4096)

	// ── Meta / Llama ──────────────────────────────────────────────────────
	// deepseek-r1-distill variants use Llama as the base; list them here so
	// the more-general llama rules don't swallow them.
	add(`deepseek-r1-distill`, 64_000, 8192)
	add(`llama-3\.3-70b`, 128_000, 32768)
	add(`llama-3\.1-405b|llama-3\.1-70b`, 128_000, 32768)
	add(`llama-3\.1-8b`, 128_000, 8192)
	add(`llama-3\.3|llama-3\.2|llama-3\.1|llama-3`, 128_000, 8192)
	add(`llama-2`, 4096, 4096)
	add(`llama`, 32768, 4096)

	// ── Qwen ──────────────────────────────────────────────────────────────
	add(`qwen3\.8-27b|qwen2\.5-72b`, 128_000, 8192)
	add(`qwen3`, 32_000, 8192)
	add(`qwen2\.5`, 128_000, 8192)
	add(`qwen2|qwen1\.5`, 32_000, 4096)
	add(`qwen`, 32_000, 4096)

	// ── Groq-served models ────────────────────────────────────────────────
	add(`mixtral-8x7b`, 32_000, 32768)
	add(`mistral-7b`, 32_000, 8192)
	add(`gemma2-9b|gemma-7b`, 8192, 8192)

	// ── DeepSeek ──────────────────────────────────────────────────────────
	add(`deepseek-r2|deepseek-prover-v2`, 65_536, 8192)
	add(`deepseek-v3`, 65_536, 8192)
	// deepseek-r1-distill is also handled in the Llama section (above) since
	// those model ids contain "llama"; keep this rule as well for ids without it.
	add(`deepseek-r1`, 64_000, 8192)
	add(`deepseek`, 32_000, 4096)

	// ── Mistral ───────────────────────────────────────────────────────────
	add(`mistral-large|mistral-medium`, 128_000, 8192)
	add(`mistral-small|mistral-nemo`, 128_000, 8192)
	add(`mistral`, 32_000, 4096)

	// ── OpenRouter passthrough models  ───────────────────────────────────
	// OpenRouter uses "provider/model" ids; we match by the model segment.
	// E.g. "openai/gpt-4o", "anthropic/claude-3-5-sonnet-20241022".
	// The patterns above already match the second segment; this catch-all
	// handles provider segments we might not recognise yet.
	add(`openrouter/auto`, 200_000, 16384) // route-to-best; use large conservative budget
}

// LookupModel returns the catalog spec for a model identifier. If no entry
// matches, it returns the safe default and ok=false so callers can distinguish
// "known" from "unknown".
func LookupModel(modelID string) (ModelSpec, bool) {
	id := strings.TrimSpace(modelID)
	// OpenRouter model IDs are "provider/model"; match against the whole id
	// first (for exact rules like openrouter/auto), then against the model part.
	for _, e := range knownModels {
		if e.re.MatchString(id) {
			return e.spec, true
		}
	}
	// Try just the model part after a slash (OpenRouter passthrough).
	if _, after, ok := strings.Cut(id, "/"); ok {
		for _, e := range knownModels {
			if e.re.MatchString(after) {
				return e.spec, true
			}
		}
	}
	return safeDefault, false
}

// ResolveCapabilities builds a Capabilities value using the priority order:
// user config > provider data > catalog > safe defaults.
//
// Parameters:
//   - userCtx      explicit ContextTokens from config (0 = not set by user)
//   - userOut      explicit MaxTokens from config     (0 = not set by user)
//   - providerCtx  value from /models response        (0 = not reported)
//   - modelID      the model identifier used to query the catalog
//   - boolCaps     transport flags carried in from config
//
// The returned Capabilities.Source is set to the winning tier.
func ResolveCapabilities(
	userCtx, userOut int,
	providerCtx int,
	modelID string,
	boolCaps BoolCapabilities,
) Capabilities {
	spec, known := LookupModel(modelID)
	source := "catalog"
	if !known {
		source = "default"
	}

	// Context window resolution.
	ctxTokens := spec.ContextTokens
	if providerCtx > 0 {
		ctxTokens = providerCtx
		source = "provider"
	}
	if userCtx > 0 {
		ctxTokens = userCtx
		source = "user"
	}

	// Max output resolution.
	maxOut := spec.MaxOutputTokens
	if maxOut <= 0 {
		maxOut = safeDefault.MaxOutputTokens
	}
	if userOut > 0 {
		maxOut = userOut
		source = "user"
	}

	// Never claim an output budget larger than the context window.
	if ctxTokens > 0 && maxOut > ctxTokens {
		maxOut = ctxTokens
	}

	return Capabilities{
		ContextTokens:     ctxTokens,
		MaxOutputTokens:   maxOut,
		NativeToolCalling: boolCaps.NativeToolCalling,
		Streaming:         boolCaps.Streaming,
		SupportsReasoning: boolCaps.SupportsReasoning,
		Source:            source,
	}
}

// BoolCapabilities groups the flag capabilities so callers do not need to pass
// every bool individually.
type BoolCapabilities struct {
	NativeToolCalling bool
	Streaming         bool
	SupportsReasoning bool
}

// SafeReplyBudget calculates a safe per-request reply budget given the model's
// capabilities and the current prompt size.
//
// Rules (in priority order):
//  1. Never exceed the model's MaxOutputTokens.
//  2. Never let prompt + reply exceed the context window (minus safetyMargin).
//  3. Never return a budget below minCompletion.
//  4. If even minCompletion cannot fit, return minCompletion and signal that
//     the caller should reduce the prompt.
//
// All parameters are in tokens. safetyMargin reserves headroom for the model's
// system prompt, schema, and measurement error. A margin of 256 is enough for
// most providers; use 512 for conservative operation.
func SafeReplyBudget(caps Capabilities, promptTokens, safetyMargin, minCompletion int) (budget int, promptTooLarge bool) {
	ctx := caps.ContextTokens
	if ctx <= 0 {
		ctx = safeDefault.ContextTokens
	}
	out := caps.MaxOutputTokens
	if out <= 0 {
		out = safeDefault.MaxOutputTokens
	}
	if safetyMargin <= 0 {
		safetyMargin = 256
	}
	if minCompletion <= 0 {
		minCompletion = 256
	}

	// Room the model has after the prompt and safety margin.
	remaining := ctx - promptTokens - safetyMargin
	budget = min(out, remaining)
	if budget < minCompletion {
		// Not enough room even for the minimum; signal prompt reduction needed.
		return minCompletion, true
	}
	return budget, false
}
