package webresearch

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type GoogleCSEProvider struct {
	APIKey   string
	CSEID    string
	Endpoint string
	Timeout  time.Duration
}

func (p GoogleCSEProvider) Name() string { return "google_cse" }

func (p GoogleCSEProvider) Supports(q Query) bool {
	return strings.TrimSpace(q.Text) != ""
}

func (p GoogleCSEProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	key := strings.TrimSpace(p.APIKey)
	cx := strings.TrimSpace(p.CSEID)
	endpoint := strings.TrimSpace(p.Endpoint)
	if endpoint == "" {
		endpoint = "https://www.googleapis.com/customsearch/v1"
	}
	if key == "" || cx == "" {
		return nil, fmt.Errorf("not_configured: googleApiKey/googleCseId missing")
	}
	if limit <= 0 {
		limit = 10
	}
	if limit > 10 {
		limit = 10 // CSE max per request
	}
	v := url.Values{}
	v.Set("key", key)
	v.Set("cx", cx)
	v.Set("q", q.Text)
	v.Set("num", fmt.Sprintf("%d", limit))
	u := endpoint
	if strings.Contains(endpoint, "?") {
		u = endpoint + "&" + v.Encode()
	} else {
		u = endpoint + "?" + v.Encode()
	}
	client := newHTTPClient(p.Timeout)
	var resp struct {
		Items []struct {
			Title   string `json:"title"`
			Link    string `json:"link"`
			Snippet string `json:"snippet"`
		} `json:"items"`
	}
	_, err := httpGetJSON(ctx, client, u, nil, &resp)
	if err != nil {
		return nil, err
	}
	out := make([]Hit, 0, len(resp.Items))
	for i, item := range resp.Items {
		if strings.TrimSpace(item.Link) == "" {
			continue
		}
		out = append(out, Hit{
			ID:           newID("hit"),
			QueryID:      q.ID,
			Provider:     p.Name(),
			Title:        item.Title,
			URL:          item.Link,
			Snippet:      item.Snippet,
			Domain:       normalizeDomain(item.Link),
			Rank:         i + 1,
			DiscoveredAt: time.Now().UTC(),
		})
	}
	return out, nil
}
