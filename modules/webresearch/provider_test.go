package webresearch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGoogleCSEProvider_NotConfigured(t *testing.T) {
	p := GoogleCSEProvider{}
	_, err := p.Search(context.Background(), Query{Text: "nextjs server actions"}, 5)
	if err == nil {
		t.Fatalf("expected not configured error")
	}
}

func TestGoogleCSEProvider_ParsesHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "" || r.URL.Query().Get("key") != "k" || r.URL.Query().Get("cx") != "cx" {
			t.Fatalf("bad query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"title":"Next.js Docs","link":"https://nextjs.org/docs/app","snippet":"Server Actions"},{"title":"Advisory","link":"https://github.com/advisories/GHSA-1","snippet":"vuln"}]}`))
	}))
	defer srv.Close()
	p := GoogleCSEProvider{APIKey: "k", CSEID: "cx", Endpoint: srv.URL}
	hits, err := p.Search(context.Background(), Query{ID: "q1", Text: "site:nextjs.org/docs server actions"}, 5)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(hits) != 2 {
		t.Fatalf("hits=%d", len(hits))
	}
	if hits[0].Provider != "google_cse" || hits[0].URL != "https://nextjs.org/docs/app" || hits[0].QueryID != "q1" {
		t.Fatalf("hit0: %+v", hits[0])
	}
}

func TestNVDProvider_ParsesHits(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","descriptions":[{"lang":"en","value":"Next.js issue"}]}}]}`))
	}))
	defer srv.Close()
	p := NVDProvider{Endpoint: srv.URL}
	hits, err := p.Search(context.Background(), Query{ID: "q1", Text: "Next.js 14 CVE", Intent: IntentAdvisory}, 5)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(hits) != 1 || hits[0].URL != "https://nvd.nist.gov/vuln/detail/CVE-2024-1234" {
		t.Fatalf("hits: %+v", hits)
	}
}

func TestMultiProvider_DedupesAndCollectsStatus(t *testing.T) {
	p1 := GoogleCSEProvider{} // not configured
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","descriptions":[{"lang":"en","value":"x"}]}}]}`))
	}))
	defer srv.Close()
	p2 := NVDProvider{Endpoint: srv.URL}
	mp := MultiProvider{Providers: []SearchProvider{p1, p2}}
	hits, statuses, err := mp.Search(context.Background(), Query{ID: "q1", Text: "Next.js CVE", Intent: IntentAdvisory}, 10)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits=%d", len(hits))
	}
	if len(statuses) != 2 {
		t.Fatalf("statuses=%+v", statuses)
	}
	if statuses[0].OK {
		t.Fatalf("google should fail as not configured")
	}
	if !statuses[1].OK {
		t.Fatalf("nvd should succeed: %+v", statuses[1])
	}
}

type duplicateProvider struct{}

func (duplicateProvider) Name() string        { return "dup" }
func (duplicateProvider) Supports(Query) bool { return true }
func (duplicateProvider) Search(_ context.Context, q Query, _ int) ([]Hit, error) {
	return []Hit{
		{URL: "https://Example.com/docs/a#top", Title: "A", DiscoveredAt: time.Now()},
		{URL: "https://example.com/docs/a/", Title: "A duplicate", DiscoveredAt: time.Now()},
		{URL: "https://example.com/docs/a/?utm_source=test", Title: "A tracked duplicate", DiscoveredAt: time.Now()},
		{URL: "https://example.com/docs/b", Title: "B", DiscoveredAt: time.Now()},
	}, nil
}

func TestMultiProviderCanonicalURLDedup(t *testing.T) {
	mp := MultiProvider{Providers: []SearchProvider{duplicateProvider{}}}
	hits, _, err := mp.Search(context.Background(), Query{ID: "q1", Text: "waf bypass"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("expected 2 canonical results, got %d: %+v", len(hits), hits)
	}
	if hits[0].URL != "https://Example.com/docs/a#top" {
		t.Fatalf("original URL must be preserved for provenance: %q", hits[0].URL)
	}
}
