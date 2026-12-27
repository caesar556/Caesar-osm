package model

import (
	"net/http"
)

type Msg struct {
	Role       string `json:"role"`
	Content    string `json:"content"`
	Reasoning  string `json:"reasoning_content,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string `json:"tool_call_id,omitempty"`
}

type ToolCall struct {
	ID       string `json:"id,omitempty"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"` // a JSON object as a string (OpenAI format)
	} `json:"function"`
}

type Params struct {
	Temperature, TopP float64
	TopK, MaxTokens   int
	Effort            string // off|low|medium|high|xhigh; "" = high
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
}

type usage struct {
	Prompt     int `json:"prompt_tokens"`
	Completion int `json:"completion_tokens"`
}

type timings struct {
	Gen float64 `json:"predicted_per_second"` // llama-server's own measure
}