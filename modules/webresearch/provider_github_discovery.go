package webresearch

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

func mapValues(kv ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

// GitHubDiscoveryProvider is a keyless general-technical search fallback over
// GitHub's public repository and issue search APIs. It covers CTF tools,
// documentation, error messages and technique references when no Google CSE or
// SearxNG endpoint is configured. Results are ranked by the standard source
// classifier (official GitHub / GitHub issues); their text is untrusted data.
type GitHubDiscoveryProvider struct {
	Endpoint string // optional override for tests / GitHub Enterprise
	Token    string
	Timeout  time.Duration
}

func (p GitHubDiscoveryProvider) Name() string { return "github_discovery" }

func (p GitHubDiscoveryProvider) Supports(q Query) bool {
	return strings.TrimSpace(q.Text) != ""
}

func (p GitHubDiscoveryProvider) base() string {
	if e := strings.TrimSpace(p.Endpoint); e != "" {
		return strings.TrimRight(e, "/")
	}
	return "https://api.github.com"
}

func (p GitHubDiscoveryProvider) headers() map[string]string {
	h := map[string]string{
		"Accept":    "application/vnd.github+json",
		"User-Agent": "OSM-WebResearch/1.0",
	}
	if tok := strings.TrimSpace(p.Token); tok != "" {
		h["Authorization"] = "Bearer " + tok
	}
	return h
}

func (p GitHubDiscoveryProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	hits, err := p.search(ctx, q, limit)
	if err == nil && len(hits) > 0 {
		return hits, nil
	}
	// GitHub search uses AND semantics; long technique descriptions often
	// match nothing. Retry once with the two most distinctive terms.
	terms := strings.Fields(compactQueryForGitHub(q.Text))
	if len(terms) > 2 {
		for _, subset := range [][]string{terms[:2], terms[:1]} {
			q2 := q
			q2.Text = strings.Join(subset, " ")
			if relaxed, rerr := p.search(ctx, q2, limit); rerr == nil && len(relaxed) >= 2 {
				return relaxed, nil
			} else if rerr == nil && len(relaxed) == 1 && len(subset) == 1 {
				return relaxed, nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("no github results for %q", q.Text)
}

func (p GitHubDiscoveryProvider) search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	if limit <= 0 {
		limit = 8
	}
	if limit > 10 {
		limit = 10
	}
	terms := compactQueryForGitHub(q.Text)
	if terms == "" {
		return nil, fmt.Errorf("no searchable terms in query")
	}
	var queryTerms []string
	seenTerm := map[string]bool{}
	for _, tok := range strings.Fields(strings.ToLower(terms)) {
		clean := strings.TrimFunc(tok, func(r rune) bool {
			return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '#' || r == '.')
		})
		if len(clean) >= 3 && !seenTerm[clean] {
			seenTerm[clean] = true
			queryTerms = append(queryTerms, clean)
		}
	}
	minOverlap := 2
	if len(queryTerms) <= 3 {
		minOverlap = 1
	}
	relevance := func(title, snippet string) int {
		text := strings.ToLower(title + " " + snippet)
		n := 0
		for _, term := range queryTerms {
			if strings.Contains(text, term) {
				n++
			}
		}
		return n
	}
	client := newHTTPClient(p.Timeout)
	var out []Hit
	seen := map[string]bool{}

	// Repositories first: official tools and libraries for the queried technique.
	var repos struct {
		Items []struct {
			FullName    string `json:"full_name"`
			HTMLURL     string `json:"html_url"`
			Description string `json:"description"`
		} `json:"items"`
	}
	v := mapValues("q", terms, "per_page", fmt.Sprintf("%d", min(limit*2, 10)), "sort", "stars")
	type scored struct {
		hit   Hit
		score int
	}
	var ranked []scored
	if _, err := httpGetJSON(ctx, client, p.base()+"/search/repositories?"+v.Encode(), p.headers(), &repos); err == nil {
		for _, item := range repos.Items {
			u := strings.TrimSpace(item.HTMLURL)
			if u == "" || seen[CanonicalHitURL(u)] {
				continue
			}
			score := relevance(item.FullName+" "+item.Description, "")
			if score < minOverlap {
				continue
			}
			seen[CanonicalHitURL(u)] = true
			ranked = append(ranked, scored{Hit{
				ID: newID("hit"), QueryID: q.ID, Provider: p.Name(),
				Title: item.FullName, URL: u, Snippet: truncate(item.Description, 300),
				Domain: "github.com", DiscoveredAt: time.Now().UTC(),
			}, score})
		}
	}

	// Issues and PRs: concrete error messages, usage fixes and CTF discussions.
	var issues struct {
		Items []struct {
			Title    string `json:"title"`
			HTMLURL  string `json:"html_url"`
			Body     string `json:"body"`
			Comments int    `json:"comments"`
		} `json:"items"`
	}
	v = mapValues("q", terms, "per_page", fmt.Sprintf("%d", min(limit*2, 10)), "sort", "relevance")
	if _, err := httpGetJSON(ctx, client, p.base()+"/search/issues?"+v.Encode(), p.headers(), &issues); err == nil {
		for _, item := range issues.Items {
			u := strings.TrimSpace(item.HTMLURL)
			if u == "" || seen[CanonicalHitURL(u)] {
				continue
			}
			snip := truncate(strings.TrimSpace(item.Body), 300)
			score := relevance(item.Title, snip)
			if score < minOverlap {
				continue
			}
			seen[CanonicalHitURL(u)] = true
			ranked = append(ranked, scored{Hit{
				ID: newID("hit"), QueryID: q.ID, Provider: p.Name(),
				Title: truncate(item.Title, 160), URL: u, Snippet: snip,
				Domain: "github.com", DiscoveredAt: time.Now().UTC(),
			}, score})
		}
	}
	slices.SortStableFunc(ranked, func(a, b scored) int { return b.score - a.score })
	for _, r := range ranked {
		r.hit.Rank = len(out) + 1
		out = append(out, r.hit)
		if len(out) >= limit {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no github results for %q", terms)
	}
	return out, nil
}
