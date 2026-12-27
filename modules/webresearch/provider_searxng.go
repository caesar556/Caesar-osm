package webresearch

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type SearxNGProvider struct {
	Endpoint string
	Timeout  time.Duration
}

func (p SearxNGProvider) Name() string { return "searxng" }

func (p SearxNGProvider) Supports(q Query) bool {
	return strings.TrimSpace(p.Endpoint) != "" && strings.TrimSpace(q.Text) != ""
}

func (p SearxNGProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	endpoint := strings.TrimSpace(p.Endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("not_configured: searxng endpoint missing")
	}
	if limit <= 0 {
		limit = 10
	}
	v := url.Values{}
	v.Set("q", q.Text)
	v.Set("format", "json")
	u := endpoint
	if strings.Contains(endpoint, "?") {
		u = endpoint + "&" + v.Encode()
	} else {
		u = endpoint + "?" + v.Encode()
	}
	client := newHTTPClient(p.Timeout)
	var resp struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if _, err := httpGetJSON(ctx, client, u, nil, &resp); err != nil {
		return nil, err
	}
	out := make([]Hit, 0, len(resp.Results))
	for i, item := range resp.Results {
		if strings.TrimSpace(item.URL) == "" {
			continue
		}
		out = append(out, Hit{ID: newID("hit"), QueryID: q.ID, Provider: p.Name(), Title: item.Title, URL: item.URL, Snippet: truncate(item.Content, 300), Domain: normalizeDomain(item.URL), Rank: i + 1, DiscoveredAt: time.Now().UTC()})
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}
