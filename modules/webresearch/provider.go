package webresearch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type SearchProvider interface {
	Name() string
	Supports(q Query) bool
	Search(ctx context.Context, q Query, limit int) ([]Hit, error)
}

type ProviderStatus struct {
	Provider string `json:"provider"`
	OK       bool   `json:"ok"`
	Error    string `json:"error,omitempty"`
	Hits     int    `json:"hits,omitempty"`
}

type MultiProvider struct {
	Providers []SearchProvider
}

func (m MultiProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, []ProviderStatus, error) {
	if limit <= 0 {
		limit = 10
	}
	var all []Hit
	var statuses []ProviderStatus
	seen := map[string]bool{}
	for _, p := range m.Providers {
		if p == nil || !p.Supports(q) {
			continue
		}
		hits, err := p.Search(ctx, q, limit)
		st := ProviderStatus{Provider: p.Name(), OK: err == nil, Hits: len(hits)}
		if err != nil {
			st.Error = err.Error()
		}
		statuses = append(statuses, st)
		for _, h := range hits {
			k := CanonicalHitURL(h.URL)
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			if h.Provider == "" {
				h.Provider = p.Name()
			}
			if h.QueryID == "" {
				h.QueryID = q.ID
			}
			all = append(all, h)
			if len(all) >= limit {
				return all, statuses, nil
			}
		}
	}
	if len(all) == 0 && len(statuses) > 0 {
		// return nil error but statuses explain failures; caller can decide.
		return nil, statuses, nil
	}
	return all, statuses, nil
}

// CanonicalHitURL normalizes equivalent URLs (fragment, trailing slash, tracking
// parameters, host case) so duplicate results are not forwarded to the model.
// The original hit URL is preserved for evidence provenance.
func CanonicalHitURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return strings.ToLower(strings.TrimRight(s, "/"))
	}
	u.Fragment, u.RawFragment = "", ""
	u.Host = strings.ToLower(u.Host)
	u.Path = strings.TrimRight(u.Path, "/")
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "utm_") || slices.Contains([]string{"fbclid", "gclid", "ref", "src"}, lk) {
			q.Del(k)
		}
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func httpGetJSON(ctx context.Context, client *http.Client, endpoint string, headers map[string]string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "OSM-WebResearch/1.0")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("http %d: %s", resp.StatusCode, truncate(string(b), 300))
	}
	if out == nil {
		return resp.StatusCode, nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return resp.StatusCode, err
	}
	return resp.StatusCode, nil
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func newHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &http.Client{Timeout: timeout}
}

func joinURL(base, rawPath string, q url.Values) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	if rawPath != "" {
		u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(rawPath, "/")
	}
	u.RawQuery = q.Encode()
	return u.String()
}
