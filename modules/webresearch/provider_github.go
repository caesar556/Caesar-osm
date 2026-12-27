package webresearch

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type GitHubProvider struct {
	Endpoint string
	Token    string
	Timeout  time.Duration
}

func (p GitHubProvider) Name() string { return "github" }

func (p GitHubProvider) Supports(q Query) bool {
	text := strings.ToLower(q.Text)
	return q.Intent == IntentAdvisory || q.Intent == IntentExploitResearch || strings.Contains(text, "github.com") || strings.Contains(text, "advisory")
}

func (p GitHubProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	endpoint := strings.TrimSpace(p.Endpoint)
	if endpoint == "" {
		endpoint = "https://api.github.com/advisories"
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 10 {
		limit = 10
	}
	v := url.Values{}
	v.Set("keyword", compactQueryForGitHub(q.Text))
	v.Set("per_page", fmt.Sprintf("%d", limit))
	u := endpoint + "?" + v.Encode()
	client := newHTTPClient(p.Timeout)
	headers := map[string]string{"Accept": "application/vnd.github+json"}
	if strings.TrimSpace(p.Token) != "" {
		headers["Authorization"] = "Bearer " + strings.TrimSpace(p.Token)
	}
	var resp []struct {
		GHSAID      string `json:"ghsa_id"`
		CVEID       string `json:"cve_id"`
		Summary     string `json:"summary"`
		Description string `json:"description"`
		HTMLURL     string `json:"html_url"`
	}
	if _, err := httpGetJSON(ctx, client, u, headers, &resp); err != nil {
		return nil, err
	}
	out := make([]Hit, 0, len(resp))
	for i, item := range resp {
		link := strings.TrimSpace(item.HTMLURL)
		if link == "" && item.GHSAID != "" {
			link = "https://github.com/advisories/" + item.GHSAID
		}
		if link == "" {
			continue
		}
		title := strings.TrimSpace(item.Summary)
		if title == "" {
			title = item.GHSAID
		}
		if item.CVEID != "" {
			title = item.CVEID + " " + title
		}
		out = append(out, Hit{
			ID:           newID("hit"),
			QueryID:      q.ID,
			Provider:     p.Name(),
			Title:        title,
			URL:          link,
			Snippet:      truncate(item.Description, 300),
			Domain:       "github.com",
			Rank:         i + 1,
			DiscoveredAt: time.Now().UTC(),
		})
	}
	return out, nil
}

func compactQueryForGitHub(q string) string {
	replacer := strings.NewReplacer("site:github.com/advisories", " ", "site:github.com", " ", "site:", " ", "inurl:", " ", "intitle:", " ", "intext:", " ")
	q = replacer.Replace(q)
	q = strings.ReplaceAll(q, "\"", " ")
	fields := strings.Fields(q)
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		lf := strings.ToLower(strings.TrimSpace(f))
		if lf == "" || lf == "advisory" || lf == "advisories" || lf == "vulnerability" || lf == "cve" {
			continue
		}
		if seen[lf] {
			continue
		}
		seen[lf] = true
		out = append(out, f)
		if len(out) >= 6 {
			break
		}
	}
	return strings.Join(out, " ")
}
