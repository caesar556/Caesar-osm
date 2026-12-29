package model

import (
	"encoding/json"
	"net/http"
	"time"
)

type Msg struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	Reasoning  string     `json:"reasoning_content,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

type ToolCall struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"` // a JSON object as a string (OpenAI format)
	} `json:"function"`
	// ExtraContent carries provider-specific opaque metadata that must be
	// round-tripped verbatim. Gemini thinking mode stores a thought_signature
	// here (extra_content.google.thought_signature); omitting it on replay
	// causes HTTP 400. Stored as raw JSON so no provider-specific types leak
	// into this package.
	ExtraContent map[string]json.RawMessage `json:"extra_content,omitempty"`
}

type Params struct {
	Temperature, TopP float64
	TopK, MaxTokens   int
	Effort            string // off|low|medium|high|xhigh; "" = high
	Operation         string // optional label for token observability (e.g. "chat_research")
}

type Reply struct {
	Msg                     Msg
	PromptTokens, GenTokens int
	TPS                     float64 // generation speed, tokens/s: llama-server's own timing, else tokens / reply time
	Cut                     bool    // stopped at the token limit (finish_reason "length"): the reply is incomplete
}

type Client struct {
	URL   string // base URL incl. /v1, e.g. http://127.0.0.1:8090/v1 or https://api.anthropic.com/v1
	Key   string // API key (Bearer); "" = local server
	Model string // model name; local llama-server ignores it
	HTTP  *http.Client
	// Stream, when set, gets the reply while it is generated (think: reasoning text, else answer text) and the
	// request asks for server-sent events; Chat still returns the whole reply.
	Stream func(think bool, text string)
	Busy   func(why string) // a busy server is asked again later: tells the user why nothing moves; nil = silent
	Mask   []string         // secrets (the configured API keys) masked out of what a hosted API is sent
	// MaxRetries bounds busy/rate-limit retries per request (0 = DefaultMaxRetries).
	MaxRetries int
	// OnUsage, when set, receives one sanitized record per provider request attempt.
	OnUsage func(UsageRecord)
}

// UsageRecord records one provider request attempt without credentials or prompt contents.
type UsageRecord struct {
	Model          string
	Operation      string
	PromptTokens   int
	GenTokens      int
	TotalTokens    int
	Estimated      bool // true when the provider did not report usage
	Duration       time.Duration
	Retries        int // retry index of this attempt (0 = first)
	RateLimited    bool
	RateLimitLimit int           // provider TPM/RPM limit when reported (0 = unknown)
	RateLimitKind  string        // "tpm" or "rpm" when the limit's unit was reported
	RetryAfter     time.Duration // provider-stated wait when reported
	Status         int
	Error          string // short category (e.g. "http_413"), never a raw provider body
}

type usage struct {
	Prompt     int `json:"prompt_tokens"`
	Completion int `json:"completion_tokens"`
}

type timings struct {
	Gen float64 `json:"predicted_per_second"` // llama-server's own measure
}
