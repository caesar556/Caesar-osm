package model

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// ---------------------------------------------------------------------------
// isQuotaError
// ---------------------------------------------------------------------------

func TestIsQuotaErrorDailyPatterns(t *testing.T) {
	daily := []string{
		// Groq TPD exact format from the transcript
		`{"error":{"message":"Rate limit reached for model qwen/qwen3.8-27b on tokens per day (TPD): Limit 200000, Used 192382, Requested 7643."}}`,
		`{"error":{"message":"Rate limit reached on requests per day (RPD): Limit 500, Used 500."}}`,
		// Shorter variants
		`quota: daily limit reached`,
		`daily token quota exhausted`,
		`daily request limit exceeded`,
		// Abbreviations
		`tpd limit 1000 used 999`,
		`rpd limit 500 used 500`,
	}
	for _, body := range daily {
		if !isQuotaError([]byte(body)) {
			t.Errorf("isQuotaError(%q) = false, want true (daily quota)", body)
		}
	}
}

func TestIsQuotaErrorBillingPatterns(t *testing.T) {
	billing := []string{
		`{"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}`,
		`exceeded your current quota, please check your plan`,
		`quota exceeded`,
		`credit balance too low`,
		`billing hard limit reached`,
	}
	for _, body := range billing {
		if !isQuotaError([]byte(body)) {
			t.Errorf("isQuotaError(%q) = false, want true (billing)", body)
		}
	}
}

func TestIsQuotaErrorNotSetForPerMinute(t *testing.T) {
	perMinute := []string{
		`Rate limit reached on tokens per minute (TPM): Limit 2000, Used 1950, Requested 300`,
		`Rate limit reached on requests per minute (RPM): Limit 3, Used 3`,
		`HTTP 429 too many requests`,
	}
	for _, body := range perMinute {
		if isQuotaError([]byte(body)) {
			t.Errorf("isQuotaError(%q) = true, want false (per-minute is retriable)", body)
		}
	}
}

// ---------------------------------------------------------------------------
// IsDailyQuotaError
// ---------------------------------------------------------------------------

func TestIsDailyQuotaErrorFromErrorString(t *testing.T) {
	daily := []error{
		fmt.Errorf("model server: HTTP 429: tokens per day limit reached"),
		fmt.Errorf("HTTP 429: requests per day (RPD): Limit 500, Used 500"),
		fmt.Errorf("tpd limit 200000 used 199999"),
		fmt.Errorf("daily limit exhausted"),
	}
	for _, err := range daily {
		if !IsDailyQuotaError(err) {
			t.Errorf("IsDailyQuotaError(%q) = false, want true", err)
		}
	}
}

func TestIsDailyQuotaErrorFromRateLimitError(t *testing.T) {
	for _, kind := range []string{"tpd", "rpd"} {
		err := &RateLimitError{Status: 429, Kind: kind, Limit: 200000}
		if !IsDailyQuotaError(err) {
			t.Errorf("IsDailyQuotaError kind=%q = false, want true", kind)
		}
	}
	// Per-minute kinds must not match.
	for _, kind := range []string{"tpm", "rpm", ""} {
		err := &RateLimitError{Status: 429, Kind: kind, Limit: 2000}
		if IsDailyQuotaError(err) {
			t.Errorf("IsDailyQuotaError kind=%q = true, want false (not daily)", kind)
		}
	}
}

func TestIsDailyQuotaErrorNilIsNotDaily(t *testing.T) {
	if IsDailyQuotaError(nil) {
		t.Error("IsDailyQuotaError(nil) = true, want false")
	}
}

// ---------------------------------------------------------------------------
// parseRateLimit — TPD/RPD extraction
// ---------------------------------------------------------------------------

func TestParseRateLimitExtractsTPD(t *testing.T) {
	body := `{"error":{"message":"Rate limit reached for model qwen/qwen3.8-27b on tokens per day (TPD): Limit 200000, Used 192382, Requested 7643. Please wait until the daily window resets."}}`
	info := parseRateLimit([]byte(body), "")
	if info.kind != "tpd" {
		t.Errorf("kind = %q, want \"tpd\"", info.kind)
	}
	if info.limit != 200000 {
		t.Errorf("limit = %d, want 200000", info.limit)
	}
	if info.used != 192382 {
		t.Errorf("used = %d, want 192382", info.used)
	}
	if info.requested != 7643 {
		t.Errorf("requested = %d, want 7643", info.requested)
	}
}

func TestParseRateLimitExtractsRPD(t *testing.T) {
	body := `{"error":{"message":"requests per day (RPD): Limit 500, Used 500, Requested 1."}}`
	info := parseRateLimit([]byte(body), "")
	if info.kind != "rpd" {
		t.Errorf("kind = %q, want \"rpd\"", info.kind)
	}
	if info.limit != 500 {
		t.Errorf("limit = %d, want 500", info.limit)
	}
}

func TestParseRateLimitTPMUnchanged(t *testing.T) {
	body := `{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 2000, Requested 2436."}}`
	info := parseRateLimit([]byte(body), "")
	if info.kind != "tpm" {
		t.Errorf("kind = %q, want \"tpm\"", info.kind)
	}
	if info.limit != 2000 {
		t.Errorf("limit = %d, want 2000", info.limit)
	}
}

// ---------------------------------------------------------------------------
// RateLimitError.Error() — kind-aware message
// ---------------------------------------------------------------------------

func TestRateLimitErrorMessageTPD(t *testing.T) {
	err := &RateLimitError{Status: 429, Model: "qwen/qwen3.8-27b", Kind: "tpd", Limit: 200000, Used: 192382, Requested: 7643}
	msg := err.Error()
	if !contains(msg, "tokens per day") {
		t.Errorf("TPD error message should say 'tokens per day', got: %s", msg)
	}
	if contains(msg, "tokens per minute") {
		t.Errorf("TPD error message must not say 'tokens per minute', got: %s", msg)
	}
}

func TestRateLimitErrorMessageRPD(t *testing.T) {
	err := &RateLimitError{Status: 429, Kind: "rpd", Limit: 500}
	msg := err.Error()
	if !contains(msg, "requests per day") {
		t.Errorf("RPD error message should say 'requests per day', got: %s", msg)
	}
}

func TestRateLimitErrorMessageTPM(t *testing.T) {
	err := &RateLimitError{Status: 429, Kind: "tpm", Limit: 2000}
	msg := err.Error()
	if !contains(msg, "tokens per minute") {
		t.Errorf("TPM error message should say 'tokens per minute', got: %s", msg)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		func() bool {
			for i := range s {
				if i+len(sub) <= len(s) && s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}())
}

// ---------------------------------------------------------------------------
// Client.Chat — daily quota causes immediate failure, not 5-minute retry loop
// ---------------------------------------------------------------------------

func TestClientFailsFastOnDailyQuota(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		// Groq's exact TPD error format.
		fmt.Fprint(w, `{"error":{"message":"Rate limit reached for model qwen/qwen3.8-27b on tokens per day (TPD): Limit 200000, Used 192382, Requested 7643. Please try again after 2026-12-30T00:00:00Z."}}`)
	}))
	defer srv.Close()

	cli := &Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "qwen/qwen3.8-27b"}
	_, err := cli.Chat(context.Background(), nil, nil, Params{MaxTokens: 100})
	if err == nil {
		t.Fatal("expected error on daily quota exhaustion")
	}
	// Must fail in 1 attempt, not retry through 8 windows.
	if attempts > 2 {
		t.Errorf("daily quota: %d attempts, want ≤ 2 (fail fast)", attempts)
	}
}

func TestClientRetriesOnPerMinuteTPM(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			// Requested (100) < Limit (2000) → window exhausted but request itself fits.
			// overBudget would require requested+used > limit.
			fmt.Fprint(w, `{"error":{"message":"Rate limit reached on tokens per minute (TPM): Limit 2000, Requested 100."}}`)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	}))
	defer srv.Close()

	cli := &Client{URL: srv.URL + "/v1", Key: "sk-test", Model: "some-model", MaxRetries: 4}
	_, err := cli.Chat(context.Background(), nil, nil, Params{MaxTokens: 100})
	if err != nil {
		t.Fatalf("per-minute TPM should be retried and succeed: %v", err)
	}
	if attempts < 3 {
		t.Errorf("expected at least 3 attempts (2 TPM + 1 success), got %d", attempts)
	}
}
