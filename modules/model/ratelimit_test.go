package model

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Mirrors the observed hosted 429 payload: TPM 2000, Used 481, Requested 1656.
const groqTPM429 = `{"error":{"message":"Rate limit reached for model ` + "`openai/gpt-oss-safeguard-20b`" + ` in organization ` + "`org_test`" + ` on tokens per minute (TPM): Limit 2000, Used 481, Requested: 1656. Please try again in 0s."}}`

func TestParseRateLimit(t *testing.T) {
	info := parseRateLimit([]byte(groqTPM429), "0")
	if info.limit != 2000 || info.used != 481 || info.requested != 1656 || info.retryAfter != 0 {
		t.Fatalf("parsed rate limit = %+v", info)
	}
	info = parseRateLimit([]byte(""), time.Now().Add(2*time.Minute).UTC().Format(http.TimeFormat))
	if info.retryAfter <= time.Minute {
		t.Fatalf("HTTP-date Retry-After not parsed: %+v", info)
	}
	rpm := []byte(`{"error":{"message":"Rate limit reached on requests per minute (RPM): Limit 3, Used 3, Requested 1. Please try again in 20s."}}`)
	info = parseRateLimit(rpm, "")
	if info.limit != 3 || info.retryAfter != 20*time.Second {
		t.Fatalf("RPM limit / body retry-after not parsed: %+v", info)
	}
}

func TestRateLimitRPMBoundsRetriesAndPreservesDetails(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached for model ` + "`groq-model`" + ` on requests per minute (RPM): Limit 3, Used 3, Requested 1. Please try again in 0s."}}`))
	}))
	defer srv.Close()

	_, err := (&Client{URL: srv.URL, Key: "sk-test", Model: "groq-model"}).Chat(
		context.Background(), []Msg{{Role: "user", Content: "hi"}}, nil, Params{})
	var rl *RateLimitError
	if !errors.As(err, &rl) || rl.Limit != 3 || rl.Used != 3 || rl.Requested != 1 {
		t.Fatalf("expected RPM RateLimitError with details, got %v (%+v)", err, rl)
	}
	if attempts > MaxRateLimitRetries+1 {
		t.Fatalf("RPM retry storm: %d attempts", attempts)
	}
}

func TestRateLimitTPMReducesCompletionBudgetWithoutBlindRetry(t *testing.T) {
	var mu sync.Mutex
	var budgets []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		mu.Lock()
		budgets = append(budgets, int(body["max_completion_tokens"].(float64)))
		n := len(budgets)
		mu.Unlock()
		w.Header().Set("Retry-After", "0")
		if n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(groqTPM429))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":900,"completion_tokens":20}}`))
	}))
	defer srv.Close()

	var records []UsageRecord
	c := &Client{
		URL:     srv.URL + "/v1",
		Key:     "sk-test",
		Model:   "openai/gpt-oss-safeguard-20b",
		OnUsage: func(r UsageRecord) { records = append(records, r) },
	}
	rep, err := c.Chat(context.Background(), []Msg{{Role: "user", Content: "What is WAF bypass?"}}, nil,
		Params{MaxTokens: 512, Operation: "chat_research"})
	if err != nil || rep.Msg.Content != "ok" {
		t.Fatalf("reply=%+v err=%v", rep, err)
	}
	if len(budgets) != 2 || budgets[0] != 512 || budgets[1] >= 512 {
		t.Fatalf("expected one budget reduction, got %v", budgets)
	}
	if len(records) != 2 || !records[0].RateLimited || !records[0].Estimated || records[1].RateLimited || records[1].Estimated {
		t.Fatalf("unexpected usage records: %+v", records)
	}
	if records[1].Operation != "chat_research" || records[1].PromptTokens != 900 || records[1].TotalTokens != 920 {
		t.Fatalf("unexpected actual usage: %+v", records[1])
	}
}

func TestRateLimitOversizedRequestFailsCleanly(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 2000, Used 1800, Requested: 1656"}}`))
	}))
	defer srv.Close()

	_, err := (&Client{URL: srv.URL, Key: "sk-test", Model: "test-model"}).Chat(context.Background(),
		[]Msg{{Role: "user", Content: "x"}}, nil, Params{MaxTokens: 512})
	var rl *RateLimitError
	if !errors.As(err, &rl) {
		t.Fatalf("expected RateLimitError, got %v", err)
	}
	if rl.Limit != 2000 || rl.Used != 1800 || rl.Requested != 1656 || rl.Cause == nil || !strings.Contains(rl.Cause.Error(), "HTTP 429") {
		t.Fatalf("rate limit details not preserved: %+v", rl)
	}
	if !strings.Contains(err.Error(), "exceeded the available token budget") || strings.Contains(err.Error(), "org_") {
		t.Fatalf("unexpected clean error: %s", err.Error())
	}
	if attempts > 3 {
		t.Fatalf("blind retry storm: %d attempts", attempts)
	}
}

func TestPermanentQuotaErrorIsNotRetried(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"message":"insufficient_quota: you exceeded your current quota"}}`)
	}))
	defer srv.Close()

	_, err := (&Client{URL: srv.URL, MaxRetries: 5}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
	var rl *RateLimitError
	if err == nil || attempts != 1 || errors.As(err, &rl) {
		t.Fatalf("expected immediate non-ratelimit failure: attempts=%d err=%v", attempts, err)
	}
}

func TestRateLimitRespectsConfigurableMaxRetries(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "rate limited")
	}))
	defer srv.Close()

	_, err := (&Client{URL: srv.URL, MaxRetries: 2}).Chat(context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
	if err == nil || attempts != 3 {
		t.Fatalf("expected 3 attempts with MaxRetries=2, got %d, err=%v", attempts, err)
	}
}

func TestNonStreamReplyReadsReasoningField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"","reasoning":"CVE-2025-29927 middleware bypass analysis"},"finish_reason":"stop"}],"usage":{"prompt_tokens":50,"completion_tokens":9}}`))
	}))
	defer srv.Close()
	rep, err := (&Client{URL: srv.URL, Key: "sk-test", Model: "groq-model"}).Chat(
		context.Background(), []Msg{{Role: "user", Content: "x"}}, nil, Params{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Msg.Reasoning != "CVE-2025-29927 middleware bypass analysis" || rep.Msg.Content != "" {
		t.Fatalf("reasoning field not captured: %+v", rep.Msg)
	}
}

func TestParseRateLimitKinds(t *testing.T) {
	tpm := parseRateLimit([]byte(groqTPM429), "")
	if tpm.kind != "tpm" {
		t.Fatalf("TPM body kind = %q", tpm.kind)
	}
	rpm := parseRateLimit([]byte(`{"error":{"message":"Rate limit reached on requests per minute (RPM): Limit 3, Used 3, Requested 1."}}`), "")
	if rpm.kind != "rpm" {
		t.Fatalf("RPM body kind = %q", rpm.kind)
	}
}

func TestRateWaitBudgetFromEnv(t *testing.T) {
	if got := RateWaitBudget(); got != 5*time.Minute {
		t.Fatalf("default budget = %s", got)
	}
	t.Setenv("OSM_CHAT_RATE_WAIT_SECONDS", "45")
	if got := RateWaitBudget(); got != 45*time.Second {
		t.Fatalf("chat-env budget = %s", got)
	}
	t.Setenv("OSM_RATE_WAIT_SECONDS", "90")
	if got := RateWaitBudget(); got != 90*time.Second {
		t.Fatalf("shared-env budget = %s", got)
	}
}

func TestIsRateLimitText(t *testing.T) {
	for _, s := range []string{
		"model server: HTTP 429: no",
		"Rate limit reached for tokens per minute",
		"requests per minute (RPM): Limit 3",
	} {
		if !IsRateLimitText(s) {
			t.Fatalf("%q should read as a rate limit", s)
		}
	}
	if IsRateLimitText("model server: HTTP 500: boom") {
		t.Fatal("a 500 must not read as a rate limit")
	}
}
