package webresearch

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

type NVDProvider struct {
	Endpoint string
	APIKey   string
	Timeout  time.Duration
}

func (p NVDProvider) Name() string { return "nvd" }

func (p NVDProvider) Supports(q Query) bool {
	text := strings.ToLower(q.Text)
	return q.Intent == IntentAdvisory || strings.Contains(text, "cve") || strings.Contains(text, "nvd.nist.gov")
}

func (p NVDProvider) Search(ctx context.Context, q Query, limit int) ([]Hit, error) {
	endpoint := strings.TrimSpace(p.Endpoint)
	if endpoint == "" {
		endpoint = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	if limit <= 0 {
		limit = 5
	}
	if limit > 10 {
		limit = 10
	}
	v := url.Values{}
	v.Set("keywordSearch", compactQueryForNVD(q.Text))
	v.Set("resultsPerPage", fmt.Sprintf("%d", limit))
	u := endpoint + "?" + v.Encode()
	client := newHTTPClient(p.Timeout)
	headers := map[string]string{}
	if strings.TrimSpace(p.APIKey) != "" {
		headers["apiKey"] = p.APIKey
	}
	var resp struct {
		Vulnerabilities []struct {
			CVE struct {
				ID           string `json:"id"`
				Descriptions []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"descriptions"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if _, err := httpGetJSON(ctx, client, u, headers, &resp); err != nil {
		return nil, err
	}
	out := make([]Hit, 0, len(resp.Vulnerabilities))
	for i, item := range resp.Vulnerabilities {
		id := strings.TrimSpace(item.CVE.ID)
		if id == "" {
			continue
		}
		snippet := ""
		for _, d := range item.CVE.Descriptions {
			if d.Lang == "en" {
				snippet = d.Value
				break
			}
		}
		out = append(out, Hit{
			ID:           newID("hit"),
			QueryID:      q.ID,
			Provider:     p.Name(),
			Title:        id,
			URL:          "https://nvd.nist.gov/vuln/detail/" + id,
			Snippet:      truncate(snippet, 300),
			Domain:       "nvd.nist.gov",
			Rank:         i + 1,
			DiscoveredAt: time.Now().UTC(),
		})
	}
	return out, nil
}

func compactQueryForNVD(q string) string {
	// Remove dork operators to get keyword-ish terms.
	replacer := strings.NewReplacer("site:nvd.nist.gov", " ", "site:", " ", "inurl:", " ", "intitle:", " ", "intext:", " ", "filetype:", " ")
	q = replacer.Replace(q)
	q = strings.ReplaceAll(q, "\"", " ")
	fields := strings.Fields(q)
	// keep useful tokens
	out := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		f = strings.TrimSpace(f)
		lf := strings.ToLower(f)
		if f == "" || lf == "cve" || lf == "or" || lf == "and" {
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
