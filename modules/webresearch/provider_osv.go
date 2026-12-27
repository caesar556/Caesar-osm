package webresearch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type OSVProvider struct {
	Endpoint string
	Timeout  time.Duration
}

func (p OSVProvider) Name() string { return "osv" }

func (p OSVProvider) Supports(q Query) bool {
	text := strings.ToLower(q.Text)
	return q.Intent == IntentAdvisory || strings.Contains(text, "cve") || strings.Contains(text, "osv")
}

func (p OSVProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	endpoint := strings.TrimSpace(p.Endpoint)
	if endpoint == "" {
		endpoint = "https://api.osv.dev/v1/query"
	}
	if limit <= 0 {
		limit = 5
	}
	payload := map[string]any{"query": compactQueryForOSV(q.Text)}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "OSM-WebResearch/1.0")
	client := newHTTPClient(p.Timeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d: %s", resp.StatusCode, truncate(string(body), 300))
	}
	var out struct {
		Vulns []struct {
			ID      string   `json:"id"`
			Summary string   `json:"summary"`
			Details string   `json:"details"`
			Aliases []string `json:"aliases"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	hits := make([]Hit, 0, len(out.Vulns))
	for i, v := range out.Vulns {
		if i >= limit {
			break
		}
		id := firstNonEmpty(v.ID, "")
		if id == "" {
			continue
		}
		title := id
		if len(v.Aliases) > 0 {
			title = strings.Join(v.Aliases, ", ") + " (" + id + ")"
		}
		hits = append(hits, Hit{ID: newID("hit"), QueryID: q.ID, Provider: p.Name(), Title: title, URL: "https://osv.dev/vulnerability/" + id, Snippet: truncate(firstNonEmpty(v.Summary, v.Details), 300), Domain: "osv.dev", Rank: i + 1, DiscoveredAt: time.Now().UTC()})
	}
	return hits, nil
}

func compactQueryForOSV(q string) string { return compactQueryForNVD(q) }
