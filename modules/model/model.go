// Package model is the client for any OpenAI-compatible chat endpoint: a local llama.cpp llama-server (started
// with --jinja, so the GGUF's own chat template renders the tools and parses tool calls), or a hosted API
// (OpenAI, OpenRouter, Claude's OpenAI-compatible endpoint, ...) when a key is set.
package model

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Efforts, weakest to strongest. "off" is no reasoning; the rest scale the
// thinking budget. Local llama.cpp has no effort knob, so a level becomes a
// thinking_budget_tokens cap in chat_template_kwargs (plus reasoning_effort
// for servers that honor it); hosted APIs get reasoning_effort
// (OpenAI, OpenRouter, vLLM, DeepSeek). Servers that don't know a level ignore it.
var Efforts = []string{"off", "low", "medium", "high", "xhigh"}

// EffortBudget is the thinking-token cap for a level (0 = thinking off).
// Clamped to the reply's MaxTokens when the request goes out.
var EffortBudget = map[string]int{"off": 0, "low": 1024, "medium": 4096, "high": 16384, "xhigh": 32768}

// NormalizeEffort canonicalizes a level: "" and "on" mean high (the old
// default), ok=false for anything else.
func NormalizeEffort(s string) (eff string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "on", "true", "1":
		return "high", true
	case "off", "false", "0", "none", "disabled":
		return "off", true
	}
	s = strings.ToLower(strings.TrimSpace(s))
	for _, e := range Efforts {
		if e == s {
			return e, true
		}
	}
	return "", false
}

// secretRE: key-shaped text (private-key blocks, cut ones too; OpenAI/Anthropic, GitHub, AWS, Slack, Google keys).
var secretRE = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[\s\S]*)` +
	`|\bsk-[A-Za-z0-9_-]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bAKIA[0-9A-Z]{16}\b` +
	`|\bxox[abposr]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{35}`)

// mask hides keys in text bound for a hosted API: the shapes above, its own key and the values in c.Mask.
// shortcut: "hosted" means "has a key"; a remote server without one gets the text as is.
func (c *Client) mask(s string) string {
	for _, k := range append(c.Mask, c.Key) {
		if len(k) >= 8 {
			s = strings.ReplaceAll(s, k, "[masked]")
		}
	}
	return secretRE.ReplaceAllString(s, "[masked]")
}

// Chat sends one non-streaming completion request. tools is a JSON array of tool schemas (may be nil).
// With a key (hosted API) only portable fields go out: OpenAI rejects llama.cpp's extras (top_k, min_p, ...) and
// Claude 4.7+ rejects temperature < 1 and top_p, so the provider's own sampling defaults apply.
// A busy or rate-limited server (429, 502, 503, 529), or one that answered before and is now down, is asked again,
// busyTries times, after the time it names or 2, 4, 8, 16, then 30 s: a big model can take minutes to load again.
var busyTries, busyWait = 8, 2 * time.Second

// DefaultMaxRetries is the busy retry budget when Client.MaxRetries is unset.
var DefaultMaxRetries = 8

// MaxRateLimitRetries bounds retries when the provider explicitly states a limit
// or retry-after wait (e.g. RPM 3 / retry in 20s): waiting 8 windows is a retry storm.
var MaxRateLimitRetries = 3

// RateLimitError identifies an HTTP 429 response, preserving the original error for logs/debug
// while giving the UI a clean, categorized explanation.
type RateLimitError struct {
	Status     int // HTTP status (429 or 413)
	Model      string
	Kind       string        // "tpm", "rpm", "tpd", "rpd", or "" when unknown
	Limit      int
	Requested  int
	Used       int
	RetryAfter time.Duration
	Cause      error
}

func (e *RateLimitError) Error() string {
	status := e.Status
	if status == 0 {
		status = http.StatusTooManyRequests
	}
	msg := fmt.Sprintf("HTTP %d rate limit reached", status)
	if e.Model != "" {
		msg += " for " + e.Model
	}
	if e.Limit > 0 {
		unit := "tokens per minute"
		switch e.Kind {
		case "rpm":
			unit = "requests per minute"
		case "tpd":
			unit = "tokens per day"
		case "rpd":
			unit = "requests per day"
		}
		msg += fmt.Sprintf(" (limit %d %s", e.Limit, unit)
		if e.Requested > 0 {
			msg += fmt.Sprintf(", requested %d", e.Requested)
		}
		if e.Used > 0 {
			msg += fmt.Sprintf(", used %d", e.Used)
		}
		msg += ")"
	}
	if e.RetryAfter > 0 {
		msg += "; retry after " + e.RetryAfter.String()
	}
	if e.Limit > 0 && e.Requested+e.Used > e.Limit {
		msg += "; the request exceeded the available token budget"
	}
	return msg
}

func (e *RateLimitError) Unwrap() error { return e.Cause }

// rateLimitInfo holds the provider's explicit rate-limit hints, when present.
type rateLimitInfo struct {
	retryAfter time.Duration // -1 = none
	limit      int
	requested  int
	used       int
	kind       string // "tpm" or "rpm" when the body named the limit's unit
}

var (
	tpmLimitRE     = regexp.MustCompile(`(?i)(?:tpm|tokens? per minute)[^\d]{0,80}limit\s*[:=]?\s*(\d+)|limit\s*[:=]?\s*(\d+)[^\d]{0,40}tpm`)
	rpmLimitRE     = regexp.MustCompile(`(?i)(?:rpm|requests? per minute)[^\d]{0,80}limit\s*[:=]?\s*(\d+)|limit\s*[:=]?\s*(\d+)[^\d]{0,40}rpm`)
	tpdLimitRE     = regexp.MustCompile(`(?i)(?:tpd|tokens? per day|daily token)[^\d]{0,80}limit\s*[:=]?\s*(\d+)|limit\s*[:=]?\s*(\d+)[^\d]{0,40}(?:tpd|tokens? per day)`)
	rpdLimitRE     = regexp.MustCompile(`(?i)(?:rpd|requests? per day|daily request)[^\d]{0,80}limit\s*[:=]?\s*(\d+)|limit\s*[:=]?\s*(\d+)[^\d]{0,40}(?:rpd|requests? per day)`)
	tpmRequestedRE = regexp.MustCompile(`(?i)requested\s*[:=]?\s*(\d+)`)
	tpmUsedRE      = regexp.MustCompile(`(?i)used\s*[:=]?\s*(\d+)`)
	tryAgainRE     = regexp.MustCompile(`(?i)try again in\s*(\d+(?:\.\d+)?)\s*(ms|s|seconds?|m|minutes?)`)
)

// IsRateLimitText reports whether an error string describes a provider rate
// limit (HTTP 429 or a TPM/RPM/TPD/RPD window) rather than a hard failure.
func IsRateLimitText(s string) bool {
	lower := strings.ToLower(s)
	for _, marker := range []string{"429", "rate limit", "tpm", "rpm", "tpd", "rpd", "too many requests", "tokens per day", "requests per day"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// IsTransientUnavailable reports whether an error describes a temporary
// provider overload (HTTP 502/503/529, high demand, temporary unavailability)
// that should be waited out with bounded backoff rather than ending a run.
func IsTransientUnavailable(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"http 502", "http 503", "http 529", "high demand", "spikes in demand",
		"temporarily unavailable", "service unavailable", "overloaded",
		"please try again later",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// RateWaitBudget bounds how long callers keep waiting out provider per-minute
// windows within one operation before giving up. OSM_RATE_WAIT_SECONDS applies
// to every operation (chat and investigation); OSM_CHAT_RATE_WAIT_SECONDS is
// still honored for compatibility; the default is 5 minutes.
func RateWaitBudget() time.Duration {
	for _, name := range []string{"OSM_RATE_WAIT_SECONDS", "OSM_CHAT_RATE_WAIT_SECONDS"} {
		if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 5 * time.Minute
}

// contextOverflowRE names genuine prompt-overflow answers: the request cannot
// fit the model's context window (413 without a token budget, context-length
// and prompt-too-long errors). TPM wording ("tokens per minute", "rate limit")
// is deliberately absent: a per-minute budget is waited out or trimmed bounded,
// never answered by destroying the conversation.
var contextOverflowRE = regexp.MustCompile(`(?i)HTTP 413|request too large|context[ _]?(length|size|window|limit)|context_length_exceeded|maximum context|prompt is too long|exceeds the available context`)

// PromptReductionNeeded reports whether an error demands a smaller prompt: a
// 413 (with or without a stated per-minute token budget) or a context-window
// overflow. A 429 per-minute limit never does: waiting out the window is the
// whole remedy, and compacting on it only destroys investigation history.
func PromptReductionNeeded(err error) bool {
	if err == nil {
		return false
	}
	var rl *RateLimitError
	if errors.As(err, &rl) && rl.Status == http.StatusRequestEntityTooLarge {
		return true
	}
	s := err.Error()
	if IsRateLimitText(s) && !strings.Contains(s, "413") {
		return false
	}
	return contextOverflowRE.MatchString(s)
}

// RateLimitDetails extracts a provider's stated limit and wait from any error
// returned by Chat (413 or 429), so callers can shrink context and pace retries.
func RateLimitDetails(err error) (limit, requested, used int, retryAfter time.Duration, ok bool) {
	if err == nil {
		return 0, 0, 0, 0, false
	}
	var rl *RateLimitError
	if errors.As(err, &rl) {
		return rl.Limit, rl.Requested, rl.Used, rl.RetryAfter, rl.Limit > 0 || rl.RetryAfter > 0
	}
	var a again
	if errors.As(err, &a) && (a.rl.limit > 0 || a.after > 0) {
		return a.rl.limit, a.rl.requested, a.rl.used, a.after, true
	}
	info := parseRateLimit([]byte(err.Error()), "")
	return info.limit, info.requested, info.used, info.retryAfter, info.limit > 0 || info.retryAfter > 0
}

func parseRateLimit(raw []byte, header string) rateLimitInfo {
	info := rateLimitInfo{retryAfter: -1}
	if header != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(header)); err == nil && n >= 0 {
			info.retryAfter = time.Duration(n) * time.Second
		} else if t, err := http.ParseTime(header); err == nil {
			info.retryAfter = max(0, time.Until(t))
		}
	}
	s := string(raw)
	if info.retryAfter < 0 {
		if m := tryAgainRE.FindStringSubmatch(s); m != nil {
			if n, err := strconv.ParseFloat(m[1], 64); err == nil {
				unit := strings.ToLower(m[2])
				switch {
				case strings.HasPrefix(unit, "ms"):
					info.retryAfter = time.Duration(n * float64(time.Millisecond))
				case strings.HasPrefix(unit, "m"):
					info.retryAfter = time.Duration(n * float64(time.Minute))
				default:
					info.retryAfter = time.Duration(n * float64(time.Second))
				}
			}
		}
	}
	if m := tpmLimitRE.FindStringSubmatch(s); m != nil {
		if v, err := strconv.Atoi(cmp.Or(m[1], m[2])); err == nil {
			info.limit, info.kind = v, "tpm"
		}
	} else if m := rpmLimitRE.FindStringSubmatch(s); m != nil {
		if v, err := strconv.Atoi(cmp.Or(m[1], m[2])); err == nil {
			info.limit, info.kind = v, "rpm"
		}
	} else if m := tpdLimitRE.FindStringSubmatch(s); m != nil {
		if v, err := strconv.Atoi(cmp.Or(m[1], m[2])); err == nil {
			info.limit, info.kind = v, "tpd"
		}
	} else if m := rpdLimitRE.FindStringSubmatch(s); m != nil {
		if v, err := strconv.Atoi(cmp.Or(m[1], m[2])); err == nil {
			info.limit, info.kind = v, "rpd"
		}
	}
	if m := tpmRequestedRE.FindStringSubmatch(s); m != nil {
		if v, err := strconv.Atoi(m[1]); err == nil {
			info.requested = v
		}
	}
	if m := tpmUsedRE.FindStringSubmatch(s); m != nil {
		if v, err := strconv.Atoi(m[1]); err == nil {
			info.used = v
		}
	}
	return info
}

// answered: the server URLs that gave a whole reply in this process. A first request that can't connect is a wrong
// address or a server nobody started: that is said at once.
var answered sync.Map

var errCut = errors.New("the stream ended before the reply finished")

// again: err may pass with time. after: the wait the server named, -1 = none.
type again struct {
	err   error
	after time.Duration
	rl    rateLimitInfo
}

func (a again) Error() string { return a.err.Error() }
func (a again) Unwrap() error { return a.err }

// dropped marks a connection that failed as worth another try, if the server is known to work.
func (c *Client) dropped(ctx context.Context, err error) error {
	var ne net.Error
	if _, ok := answered.Load(c.URL); !ok || ctx.Err() != nil || errors.As(err, &ne) && ne.Timeout() {
		return err
	}
	return again{err: err, after: -1}
}

// Chat sends one non-streaming completion request.
func (c *Client) Chat(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Reply, error) {
	if c.Key != "" { // hosted APIs reject or bill thinking sent back (DeepSeek-style); a copy, the caller keeps it
		msgs = slices.Clone(msgs)
		for i := range msgs {
			msgs[i].Reasoning, msgs[i].Content = "", c.mask(msgs[i].Content)
			msgs[i].ToolCalls = slices.Clone(msgs[i].ToolCalls)
			for j := range msgs[i].ToolCalls {
				f := &msgs[i].ToolCalls[j].Function
				if m := c.mask(f.Arguments); m != f.Arguments {
					if f.Arguments = m; !json.Valid([]byte(m)) { // a cut private key takes the closing quote with it
						f.Arguments = `{"masked":true}`
					}
				}
			}
		}
	}
	req := map[string]any{"messages": msgs}
	if c.Model != "" {
		req["model"] = c.Model
	}
	effort, _ := NormalizeEffort(p.Effort)
	if effort == "" {
		effort = "high"
	}
	if c.Key != "" {
		req["max_completion_tokens"] = p.MaxTokens
		if effort != "off" {
			req["reasoning_effort"] = effort // OpenAI / OpenRouter / vLLM / DeepSeek
		}
	} else { // llama.cpp: the sampling the model was tuned with
		ctk := map[string]any{"enable_thinking": effort != "off"}
		if effort != "off" { // the template caps the think block; 0 = uncapped
			budget := EffortBudget[effort]
			if p.MaxTokens > 0 && budget > p.MaxTokens {
				budget = p.MaxTokens
			}
			ctk["thinking_budget_tokens"] = budget
			req["reasoning_effort"] = effort // vLLM/Ollama-compat servers; llama.cpp ignores it
		}
		for k, v := range map[string]any{"max_tokens": p.MaxTokens, "temperature": p.Temperature, "top_p": p.TopP,
			"top_k": p.TopK, "min_p": 0, "cache_prompt": true, "chat_template_kwargs": ctk} {
			req[k] = v
		}
	}
	if len(tools) > 0 {
		req["tools"] = tools
	}
	if c.Stream != nil {
		req["stream"], req["stream_options"] = true, map[string]bool{"include_usage": true}
	}
	body, err := json.Marshal(req)
	if err != nil {
		return Reply{}, err
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	maxRetries := c.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	cuts, downsizes, tpmDownsizes := 0, 0, 0
	for try := 0; ; try++ {
		start := time.Now()
		rep, status, err := c.send(ctx, hc, body)
		var a again
		_ = errors.As(err, &a)
		c.recordUsage(UsageRecord{
			Model:          c.Model,
			Operation:      p.Operation,
			PromptTokens:   rep.PromptTokens,
			GenTokens:      rep.GenTokens,
			Duration:       time.Since(start),
			Retries:        try,
			RateLimited:    status == http.StatusTooManyRequests || status == http.StatusRequestEntityTooLarge && a.rl.limit > 0,
			RateLimitLimit: a.rl.limit,
			RateLimitKind:  a.rl.kind,
			RetryAfter:     a.after,
			Status:         status,
			Error:          errorCategory(status, err),
		}, len(body))
		if err == nil {
			answered.Store(c.URL, true)
			return rep, nil
		}
		// A 413 whose body names a TPM limit needs prompt reduction, not just a
		// smaller completion allowance. Reduce completion once, then let the
		// caller compact context; never retry the same oversized body 4 times.
		tooLarge := isRequestTooLarge(err)
		if tooLarge && a.rl.limit > 0 {
			if tpmDownsizes < 1 && p.MaxTokens > 256 {
				p.MaxTokens = max(256, p.MaxTokens/2)
				field := "max_tokens"
				if c.Key != "" {
					field = "max_completion_tokens"
				}
				req[field] = p.MaxTokens
				body, err = json.Marshal(req)
				if err != nil {
					return Reply{}, err
				}
				tpmDownsizes++
				continue
			}
			return Reply{}, &RateLimitError{
				Status:     status,
				Model:      c.Model,
				Kind:       a.rl.kind,
				Limit:      a.rl.limit,
				Requested:  a.rl.requested,
				Used:       a.rl.used,
				RetryAfter: a.after,
				Cause:      err,
			}
		}
		if tooLarge && downsizes < 4 && p.MaxTokens > 128 {
			// Generic HTTP 413: reduce only the completion allowance; preserve
			// the exact prompt and tool history.
			p.MaxTokens = max(128, p.MaxTokens/2)
			field := "max_tokens"
			if c.Key != "" {
				field = "max_completion_tokens"
			}
			req[field] = p.MaxTokens
			body, err = json.Marshal(req)
			if err != nil {
				return Reply{}, err
			}
			downsizes++
			continue
		}
		// A 429 whose body states the TPM limit, requested and already-used tokens
		// tells us the request itself exceeds the remaining budget. Never retry it
		// unchanged: shrink the completion allowance by the excess, or fail cleanly.
		overBudget := status == http.StatusTooManyRequests && errors.As(err, &a) &&
			a.rl.limit > 0 && a.rl.requested > 0 && a.rl.requested+a.rl.used > a.rl.limit
		if overBudget && tpmDownsizes < 2 && p.MaxTokens > 128 {
			excess := a.rl.requested + a.rl.used - a.rl.limit + 32
			next := max(128, p.MaxTokens-excess)
			if next < p.MaxTokens {
				p.MaxTokens = next
				field := "max_tokens"
				if c.Key != "" {
					field = "max_completion_tokens"
				}
				req[field] = p.MaxTokens
				body, err = json.Marshal(req)
				if err != nil {
					return Reply{}, err
				}
				tpmDownsizes++
				continue
			}
		}
		retryBudget := maxRetries
		if status == http.StatusTooManyRequests && errors.As(err, &a) &&
			(a.after >= 0 || a.rl.limit > 0) && c.MaxRetries <= 0 && retryBudget > MaxRateLimitRetries {
			// A provider that states an explicit wait/limit (e.g. RPM 3, retry in 20s)
			// gets a bounded retry budget instead of waiting through 8 full windows.
			retryBudget = MaxRateLimitRetries
		}
		if errors.Is(err, errCut) { // every try costs the whole reply again
			cuts++
		}
		if !errors.As(err, &a) || try >= retryBudget || cuts > 2 {
			if status == http.StatusTooManyRequests && !isQuotaError([]byte(err.Error())) {
				return Reply{}, &RateLimitError{
					Status:     status,
					Model:      c.Model,
					Kind:       a.rl.kind,
					Limit:      a.rl.limit,
					Requested:  a.rl.requested,
					Used:       a.rl.used,
					RetryAfter: a.after,
					Cause:      err,
				}
			}
			return Reply{}, err
		}
		if overBudget {
			// Cannot shrink the completion allowance further: retrying the same
			// oversized body is a retry storm. Return a controlled error instead.
			return Reply{}, &RateLimitError{
				Status:     status,
				Model:      c.Model,
				Kind:       a.rl.kind,
				Limit:      a.rl.limit,
				Requested:  a.rl.requested,
				Used:       a.rl.used,
				RetryAfter: a.after,
				Cause:      err,
			}
		}
		wait := min(busyWait<<try, 15*busyWait)
		if a.after >= 0 {
			wait = a.after
		}
		if wait > time.Minute { // a used-up daily quota, not a busy moment: say so now
			return Reply{}, err
		}
		if c.Busy != nil {
			c.Busy(fmt.Sprintf("asking again in %s (retry %d/%d): %s", wait, try+1, retryBudget, strings.Join(strings.Fields(err.Error()), " ")))
		}
		select {
		case <-time.After(wait + time.Duration(rand.Int63n(int64(wait)/4+1))): // helpers must not all come back at once
		case <-ctx.Done():
			return Reply{}, fmt.Errorf("model server: %w", ctx.Err())
		}
	}
}

func (c *Client) recordUsage(r UsageRecord, bodyBytes int) {
	if c.OnUsage == nil {
		return
	}
	if r.PromptTokens == 0 && r.GenTokens == 0 {
		r.PromptTokens = max(1, (bodyBytes+3)/4)
		r.Estimated = true
	}
	r.TotalTokens = r.PromptTokens + r.GenTokens
	c.OnUsage(r)
}

func errorCategory(status int, err error) string {
	switch {
	case err == nil:
		return ""
	case status > 0:
		return fmt.Sprintf("http_%d", status)
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		return "request_failed"
	}
}

func isRequestTooLarge(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "HTTP 413") || strings.Contains(strings.ToLower(err.Error()), "request too large"))
}

// send asks once; status is returned for rate-limit and observability handling.
func (c *Client) send(ctx context.Context, hc *http.Client, body []byte) (Reply, int, error) {
	hr, err := http.NewRequestWithContext(ctx, "POST", strings.TrimSuffix(c.URL, "/")+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Reply{}, 0, err
	}
	hr.Header.Set("Content-Type", "application/json")
	if c.Key != "" {
		hr.Header.Set("Authorization", "Bearer "+c.Key)
	}
	start := time.Now()
	resp, err := hc.Do(hr)
	if err != nil {
		return Reply{}, 0, c.dropped(ctx, fmt.Errorf("model server: %w", err))
	}
	defer resp.Body.Close()
	var rep Reply
	if resp.StatusCode == 200 && c.Stream != nil && strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		if rep, err = c.readStream(resp.Body); err != nil {
			if errors.Is(err, errCut) {
				err = c.dropped(ctx, err)
			}
			return Reply{}, resp.StatusCode, err
		}
	} else { // also a server that ignored "stream"
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			return Reply{}, resp.StatusCode, c.dropped(ctx, fmt.Errorf("model server: %w: %w", errCut, err))
		}
		if resp.StatusCode != 200 {
			err := fmt.Errorf("model server: HTTP %d: %.300s", resp.StatusCode, raw)
			if resp.StatusCode == 429 && isQuotaError(raw) {
				return Reply{}, resp.StatusCode, err
			}
			if resp.StatusCode == http.StatusRequestEntityTooLarge {
				rl := parseRateLimit(raw, resp.Header.Get("Retry-After"))
				if rl.limit > 0 || rl.retryAfter > 0 {
					return Reply{}, resp.StatusCode, again{err, rl.retryAfter, rl}
				}
				return Reply{}, resp.StatusCode, err
			}
			if slices.Contains([]int{429, 502, 503, 529}, resp.StatusCode) {
				rl := parseRateLimit(raw, resp.Header.Get("Retry-After"))
				return Reply{}, resp.StatusCode, again{err, rl.retryAfter, rl}
			}
			return Reply{}, resp.StatusCode, err
		}
		var out struct {
			Choices []struct {
				Message struct {
					Msg
					ReasoningAlt string `json:"reasoning"` // OpenAI/Groq reasoning models put the text here
				}
				Finish string `json:"finish_reason"`
			} `json:"choices"`
			Usage   usage   `json:"usage"`
			Timings timings `json:"timings"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return Reply{}, resp.StatusCode, fmt.Errorf("model server: bad JSON: %w", err)
		}
		if len(out.Choices) == 0 {
			return Reply{}, resp.StatusCode, fmt.Errorf("model server: no choices: %.300s", raw)
		}
		m := out.Choices[0].Message.Msg
		if m.Reasoning == "" {
			m.Reasoning = out.Choices[0].Message.ReasoningAlt
		}
		rep = Reply{Msg: m, PromptTokens: out.Usage.Prompt, GenTokens: out.Usage.Completion, TPS: out.Timings.Gen,
			Cut: out.Choices[0].Finish == "length"}
	}
	if rep.TPS == 0 && rep.GenTokens > 0 { // includes network and prompt time, so a lower bound
		rep.TPS = float64(rep.GenTokens) / time.Since(start).Seconds()
	}
	return rep, resp.StatusCode, nil
}

// readStream joins a streamed reply (server-sent events in OpenAI's chunk format), passing text on as it comes.
func (c *Client) readStream(r io.Reader) (Reply, error) {
	rep := Reply{Msg: Msg{Role: "assistant"}}
	var content, reasoning strings.Builder
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	got, done := false, false // done: [DONE] or a finish_reason came; without either the connection dropped mid-reply
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if data = strings.TrimSpace(data); !ok || data == "" {
			continue
		}
		if data == "[DONE]" {
			done = true
			break
		}
		var ch struct {
			Choices []struct {
				Delta struct {
					Content    string `json:"content"`
					Reasoning  string `json:"reasoning_content"`
					Reasoning2 string `json:"reasoning"` // OpenAI/Groq reasoning models stream the text here
					ToolCalls  []struct {
						Index        int                        `json:"index"`
						ID           string                     `json:"id"`
						Type         string                     `json:"type"`
						ExtraContent map[string]json.RawMessage `json:"extra_content,omitempty"`
						Function     struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						}
					} `json:"tool_calls"`
				} `json:"delta"`
				Finish string `json:"finish_reason"`
			} `json:"choices"`
			Usage   *usage          `json:"usage"`
			Timings *timings        `json:"timings"`
			Error   json.RawMessage `json:"error"`
		}
		if err := json.Unmarshal([]byte(data), &ch); err != nil {
			return rep, fmt.Errorf("model server: bad stream chunk: %.300s", data)
		}
		if len(ch.Error) > 0 && string(ch.Error) != "null" {
			return rep, fmt.Errorf("model server: %.300s", ch.Error)
		}
		got = true
		if ch.Usage != nil {
			rep.PromptTokens, rep.GenTokens = ch.Usage.Prompt, ch.Usage.Completion
		}
		if ch.Timings != nil {
			rep.TPS = ch.Timings.Gen
		}
		for _, choice := range ch.Choices {
			rep.Cut = rep.Cut || choice.Finish == "length"
			done = done || choice.Finish != ""
			d := choice.Delta
			if d.Reasoning != "" {
				reasoning.WriteString(d.Reasoning)
				c.Stream(true, d.Reasoning)
			}
			if d.Reasoning2 != "" {
				reasoning.WriteString(d.Reasoning2)
				c.Stream(true, d.Reasoning2)
			}
			if d.Content != "" {
				content.WriteString(d.Content)
				c.Stream(false, d.Content)
			}
			for _, tc := range d.ToolCalls {
				if tc.Index < 0 || tc.Index > 64 {
					return rep, fmt.Errorf("model server: tool call index %d", tc.Index)
				}
				for len(rep.Msg.ToolCalls) <= tc.Index {
					rep.Msg.ToolCalls = append(rep.Msg.ToolCalls, ToolCall{Type: "function"})
				}
				call := &rep.Msg.ToolCalls[tc.Index]
				if tc.ID != "" {
					call.ID = tc.ID
				}
				call.Function.Name += tc.Function.Name
				call.Function.Arguments += tc.Function.Arguments
				// Gemini thinking mode: extra_content.google.thought_signature must
				// be preserved verbatim and replayed in the next turn's history,
				// or the model returns HTTP 400. It arrives in a single chunk, not
				// delta-appended, so overwrite rather than accumulate.
				if len(tc.ExtraContent) > 0 {
					if call.ExtraContent == nil {
						call.ExtraContent = make(map[string]json.RawMessage)
					}
					for k, v := range tc.ExtraContent {
						call.ExtraContent[k] = v
					}
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return rep, fmt.Errorf("model server: %w: %w", errCut, err)
	}
	if !got {
		return rep, fmt.Errorf("model server: empty stream")
	}
	if !done {
		return rep, fmt.Errorf("model server: %w", errCut)
	}
	rep.Msg.Content, rep.Msg.Reasoning = content.String(), reasoning.String()
	return rep, nil
}

// IsDailyQuotaError reports whether an error is a daily token or request quota
// exhaustion (TPD/RPD). Daily quotas reset at midnight, not within minutes, so
// callers must not retry within the investigation's patience budget.
func IsDailyQuotaError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, marker := range []string{"tokens per day", "requests per day", "tpd", "rpd", "daily limit", "daily token", "daily request"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	var rl *RateLimitError
	if errors.As(err, &rl) {
		return rl.Kind == "tpd" || rl.Kind == "rpd"
	}
	return false
}

// IsQuotaError reports whether an error indicates permanent quota, billing, or
// daily limit exhaustion that cannot be waited out within the patience budget.
func IsQuotaError(err error) bool {
	if err == nil {
		return false
	}
	return isQuotaError([]byte(err.Error()))
}

// isQuotaError returns true when an HTTP 429 body indicates permanent quota/billing exhaustion
// rather than a transient per-minute or per-day rate limit window, so the client fails fast
// instead of retrying. This covers daily token/request budgets (TPD/RPD) in addition to the
// classic billing-exhaustion patterns, because a 429-with-daily-limit cannot be waited out
// within the investigation's patience budget (the window resets at midnight, not in minutes).
func isQuotaError(raw []byte) bool {
	s := strings.ToLower(string(raw))
	for _, marker := range []string{
		// Billing exhaustion
		"insufficient_quota",
		"exceeded your current quota",
		"quota exceeded",
		"credit balance",
		"billing hard limit",
		// Daily limits (Groq TPD/RPD, OpenRouter daily cap, etc.)
		// These cannot be waited out within a 5-minute patience budget.
		"tokens per day",
		"requests per day",
		"tpd",
		"rpd",
		"daily limit",
		"daily token",
		"daily request",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}
