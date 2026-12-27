package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebResearch_EndToEnd(t *testing.T) {
	// Mock public sources (served locally; test allows private networks).
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	mux.HandleFunc("/cse", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		_ = q
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"title": "Next.js Server Actions security", "link": srv.URL + "/docs/server-actions", "snippet": "Server Actions security model"},
				{"title": "Next.js advisory", "link": srv.URL + "/advisory/CVE-2024-1234", "snippet": "Next.js 14.1.0 affected"},
			},
		})
	})
	mux.HandleFunc("/docs/server-actions", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>Server Actions</title></head><body>
<h1>Server Actions</h1>
<p>Next.js 14.1.0 Server Actions require explicit authorization checks.</p>
<pre>POST /_next/action HTTP/1.1
Host: target.test</pre>
</body></html>`))
	})
	mux.HandleFunc("/advisory/CVE-2024-1234", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>CVE-2024-1234</title></head><body>
<h1>CVE-2024-1234</h1>
<p>Affects Next.js 14.1.0. Fixed in 14.1.1.</p>
<p>Prerequisites: Server Actions enabled.</p>
<pre>POST /_next/action HTTP/1.1
Content-Type: text/plain

payload</pre>
</body></html>`))
	})
	mux.HandleFunc("/nvd", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"id":"CVE-2024-1234","descriptions":[{"lang":"en","value":"Next.js Server Actions issue affecting 14.1.0"}]}}]}`))
	})
	mux.HandleFunc("/ghadvisories", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})

	runDir := t.TempDir()
	extra := &Extra{
		RunDir:        runDir,
		Investigation: "inv-test",
		WebResearch: WebResearchConfig{
			GoogleAPIKey:         "k",
			GoogleCSEID:          "cx",
			GoogleEndpoint:       srv.URL + "/cse",
			NVDEndpoint:          srv.URL + "/nvd",
			GitHubEndpoint:       srv.URL + "/ghadvisories",
			MaxResults:           5,
			TimeoutSeconds:       5,
			AllowPrivateNetworks: true,
		},
	}
	tools := &Tools{Extra: extra}
	tools.BindScopePolicy(nil) // ensure policy exists (deny-all scope for targets, irrelevant for public research)

	// 1) search returns hits only
	res := tools.webSearch(context.Background(), "site:nextjs.org/docs Server Actions security", 5)
	if strings.Contains(res.Out, `"retrieved": true`) {
		t.Fatalf("search should not claim page read: %s", res.Out)
	}
	var search map[string]any
	if err := json.Unmarshal([]byte(res.Out), &search); err != nil {
		t.Fatalf("unmarshal search: %v\n%s", err, res.Out)
	}
	if search["note"] == nil {
		t.Fatalf("expected note: %v", search)
	}

	// 2) open reads actual page content
	res = tools.webOpen(context.Background(), srv.URL+"/docs/server-actions", "server actions auth")
	var opened map[string]any
	if err := json.Unmarshal([]byte(res.Out), &opened); err != nil {
		t.Fatalf("unmarshal open: %v\n%s", err, res.Out)
	}
	if opened["retrieved"] != true {
		t.Fatalf("expected retrieved=true: %v", opened)
	}
	text, _ := opened["extracted_text"].(string)
	if !strings.Contains(text, "Server Actions") || !strings.Contains(text, "POST /_next/action") {
		t.Fatalf("expected real extracted content: %q", text)
	}

	// 3) autonomous research loop
	res = tools.webResearch(context.Background(), "How do Next.js Server Actions auth boundaries work?", "Next.js", "14.1.0", "Server Actions", "auth boundary / CVE applicability", 3, 2)
	var research map[string]any
	if err := json.Unmarshal([]byte(res.Out), &research); err != nil {
		t.Fatalf("unmarshal research: %v\n%s", err, res.Out)
	}
	if research["status"] != "ok" {
		t.Fatalf("status: %v\n%s", research["status"], res.Out)
	}
	// Must have opened docs
	if n, _ := research["opened_docs"].(float64); n < 1 {
		t.Fatalf("expected opened docs: %v", research)
	}
	// Must have findings/correlations
	findings, _ := research["findings"].([]any)
	corrs, _ := research["correlations"].([]any)
	if len(findings) == 0 || len(corrs) == 0 {
		t.Fatalf("expected findings and correlations: findings=%d corrs=%d\n%s", len(findings), len(corrs), res.Out)
	}
	// Correlation must not be confirmed
	b, _ := json.Marshal(corrs)
	if strings.Contains(strings.ToLower(string(b)), "\"validated\":true") {
		t.Fatalf("must not auto-validate: %s", string(b))
	}
	if !strings.Contains(string(b), "relevant_") {
		t.Fatalf("expected relevance status: %s", string(b))
	}

	// 4) provenance stored
	researchDir := filepath.Join(runDir, "research")
	if _, err := os.Stat(filepath.Join(researchDir, "queries.jsonl")); err != nil {
		t.Fatalf("queries not stored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(researchDir, "documents.jsonl")); err != nil {
		t.Fatalf("documents not stored: %v", err)
	}
	if _, err := os.Stat(filepath.Join(researchDir, "correlations.jsonl")); err != nil {
		t.Fatalf("correlations not stored: %v", err)
	}
	// docs artifacts exist
	entries, _ := os.ReadDir(filepath.Join(researchDir, "docs"))
	if len(entries) == 0 {
		t.Fatalf("expected doc artifacts")
	}
	// correlation should include next step
	if !strings.Contains(string(b), "next_step") {
		t.Fatalf("expected next_step in correlations: %s", string(b))
	}
}
