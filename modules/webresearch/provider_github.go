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
	// Advisory DB only: general technique/error research uses
	// GitHubDiscoveryProvider (repositories/issues) instead of unrelated CVEs.
	return q.Intent == IntentAdvisory || strings.Contains(text, "advisory") ||
		strings.Contains(text, "cve-") || strings.Contains(text, "ghsa-")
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

var githubQueryNoise = map[string]bool{
	"advisory": true, "advisories": true, "vulnerability": true, "cve": true,
	"command": true, "not": true, "found": true, "bash": true, "sh": true,
	"line": true, "error": true, "failed": true, "no": true, "module": true,
	"named": true, "install": true, "installation": true, "official": true,
	"how": true, "to": true, "the": true, "a": true, "an": true, "for": true,
	"in": true, "on": true, "with": true, "is": true, "of": true, "and": true,
	"site:docs.python.org": true, "or": true,
}

func compactQueryForGitHub(q string) string {
	replacer := strings.NewReplacer("site:github.com/advisories", " ", "site:github.com", " ", "site:", " ", "inurl:", " ", "intitle:", " ", "intext:", " ")
	q = replacer.Replace(q)
	q = strings.ReplaceAll(q, "\"", " ")
	fields := strings.Fields(q)
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		clean := strings.TrimFunc(strings.TrimSpace(f), func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
				r == '+' || r == '#' || r == '.' || r == '-' || r == '_' || r == '/')
		})
		lf := strings.ToLower(clean)
		if lf == "" || githubQueryNoise[lf] || seen[lf] {
			continue
		}
		seen[lf] = true
		out = append(out, clean)
		if len(out) >= 5 {
			break
		}
	}
	if len(out) == 0 {
		return strings.Join(fields[:min(3, len(fields))], " ")
	}
	return strings.Join(out, " ")
}
