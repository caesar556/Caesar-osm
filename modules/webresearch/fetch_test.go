package webresearch

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetcher_ReadsActualBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><head><title>Next.js</title></head><body><h1>Server Actions</h1><pre>POST /action HTTP/1.1</pre></body></html>"))
	}))
	defer srv.Close()

	f := NewFetcher(SafetyConfig{AllowPrivateNetworks: true, AllowedSchemes: []string{"http", "https"}})
	doc, err := f.Fetch(context.Background(), FetchRequest{URL: srv.URL + "/docs"})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if doc.RetrievalStatus != RetrievalFull {
		t.Fatalf("status=%s err=%s", doc.RetrievalStatus, doc.Error)
	}
	if !strings.Contains(doc.ExtractedText, "Server Actions") || !strings.Contains(doc.ExtractedText, "POST /action") {
		t.Fatalf("expected actual body content, got %q", doc.ExtractedText)
	}
	if doc.BodyHash == "" || doc.StatusCode != 200 {
		t.Fatalf("missing provenance: %+v", doc)
	}
}

func TestFetcher_BlocksLocalhostByDefault(t *testing.T) {
	f := NewFetcher(SafetyConfig{AllowedSchemes: []string{"http", "https"}})
	doc, err := f.Fetch(context.Background(), FetchRequest{URL: "http://127.0.0.1:8080/"})
	if err == nil {
		t.Fatalf("expected error")
	}
	if doc.RetrievalStatus != RetrievalBlocked {
		t.Fatalf("status=%s err=%s", doc.RetrievalStatus, doc.Error)
	}
}

func TestFetcher_CheckRedirectBlocksPrivate(t *testing.T) {
	f := NewFetcher(SafetyConfig{AllowedSchemes: []string{"http", "https"}})
	req, err := http.NewRequest(http.MethodGet, "http://169.254.169.254/latest/meta-data/", nil)
	if err != nil {
		t.Fatal(err)
	}
	via := []*http.Request{{}}
	if err := f.checkRedirect(req, via); err == nil {
		t.Fatalf("expected redirect block")
	}
}

func TestFetcher_CheckRedirectAllowsPublic(t *testing.T) {
	f := NewFetcher(SafetyConfig{AllowedSchemes: []string{"http", "https"}})
	f.Validator = DestinationValidator{LookupIP: func(ctx context.Context, network, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("93.184.216.34")}, nil
	}}
	req, err := http.NewRequest(http.MethodGet, "https://example.com/page", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.checkRedirect(req, []*http.Request{{}}); err != nil {
		t.Fatalf("unexpected block: %v", err)
	}
}

func TestFetcher_TruncatesLargeBody(t *testing.T) {
	big := strings.Repeat("A", 1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()
	f := NewFetcher(SafetyConfig{AllowPrivateNetworks: true, AllowedSchemes: []string{"http"}, MaxBodyBytes: 100})
	doc, err := f.Fetch(context.Background(), FetchRequest{URL: srv.URL})
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if !doc.Truncated || doc.RetrievalStatus != RetrievalPartial {
		t.Fatalf("expected truncated partial, got status=%s truncated=%v len=%d", doc.RetrievalStatus, doc.Truncated, len(doc.ExtractedText))
	}
	if len(doc.ExtractedText) != 100 {
		t.Fatalf("len=%d", len(doc.ExtractedText))
	}
}

func TestFetcher_BlocksUnsupportedContentType(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte{0x00, 0x01})
	}))
	defer srv.Close()
	f := NewFetcher(SafetyConfig{AllowPrivateNetworks: true, AllowedSchemes: []string{"http"}})
	doc, err := f.Fetch(context.Background(), FetchRequest{URL: srv.URL})
	if err == nil {
		t.Fatalf("expected error")
	}
	if doc.RetrievalStatus != RetrievalBlocked {
		t.Fatalf("status=%s", doc.RetrievalStatus)
	}
}

func TestFetcher_HTTPStatusFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(404)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srv.Close()
	f := NewFetcher(SafetyConfig{AllowPrivateNetworks: true, AllowedSchemes: []string{"http"}})
	doc, err := f.Fetch(context.Background(), FetchRequest{URL: srv.URL})
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if doc.RetrievalStatus != RetrievalFailed || doc.StatusCode != 404 {
		t.Fatalf("unexpected doc: %+v", doc)
	}
	if !strings.Contains(doc.ExtractedText, "not found") {
		t.Fatalf("body should still be captured: %q", doc.ExtractedText)
	}
}
