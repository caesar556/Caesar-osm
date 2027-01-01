package webresearch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestGitHubDiscoveryProviderKeylessSearch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/search/repositories":
			fmt.Fprint(w, `{"items":[{"full_name":"ReFirmLabs/binwalk","html_url":"https://github.com/ReFirmLabs/binwalk","description":"Firmware analysis tool"}]}`)
		case "/search/issues":
			fmt.Fprint(w, `{"items":[{"title":"binwalk command not found","html_url":"https://github.com/ReFirmLabs/binwalk/issues/42","body":"install via pipx"}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	p := GitHubDiscoveryProvider{Endpoint: srv.URL, Timeout: 5 * time.Second}
	q := Query{Text: "binwalk command not found", Intent: IntentDocs, CreatedAt: time.Now().UTC()}
	hits, err := p.Search(context.Background(), q, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("want 2 hits, got %d: %+v", len(hits), hits)
	}
	if hits[0].URL != "https://github.com/ReFirmLabs/binwalk" || !strings.Contains(hits[1].URL, "/issues/42") {
		t.Fatalf("unexpected hits: %+v", hits)
	}
}
