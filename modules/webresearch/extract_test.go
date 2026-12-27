package webresearch

import (
	"strings"
	"testing"
)

func TestExtractHTML_PreservesCodeAndFindsCVE(t *testing.T) {
	body := `<!doctype html><html><head><title>Next.js Advisory</title></head>
<body>
<h1>Server Actions Vulnerability</h1>
<p>Affects Next.js 14.1.0. CVE-2024-12345.</p>
<pre><code>POST /_next/action HTTP/1.1
Host: target.test

{"id":"x"}</code></pre>
<a href="https://example.com/ref">ref</a>
<script>ignore()</script>
</body></html>`
	doc := &Document{URL: "https://example.com/advisory", ContentType: "text/html", ExtractedText: body}
	ex := ExtractDocument(doc, 20000)
	if ex.Title != "Next.js Advisory" {
		t.Fatalf("title=%q", ex.Title)
	}
	if len(ex.CodeBlocks) == 0 || !strings.Contains(ex.CodeBlocks[0].Content, "POST /_next/action") {
		t.Fatalf("code blocks: %+v", ex.CodeBlocks)
	}
	if !contains(ex.CVEs, "CVE-2024-12345") {
		t.Fatalf("cves: %+v", ex.CVEs)
	}
	if !contains(ex.Versions, "14.1.0") {
		t.Fatalf("versions: %+v", ex.Versions)
	}
	if strings.Contains(ex.MainText, "ignore()") {
		t.Fatalf("script should be stripped: %q", ex.MainText)
	}
	if !contains(ex.Links, "https://example.com/ref") {
		t.Fatalf("links: %+v", ex.Links)
	}
}

func TestExtractJSON_PreservesStructuredContent(t *testing.T) {
	body := `{"cveMetadata":{"cveId":"CVE-2025-0001"},"containers":{"cna":{"title":"Sample vuln","affected":[{"version":"1.2.3"}]}}}`
	doc := &Document{URL: "https://example.com/cve.json", ContentType: "application/json", ExtractedText: body}
	ex := ExtractDocument(doc, 20000)
	if !strings.Contains(ex.MainText, "CVE-2025-0001") {
		t.Fatalf("main text: %q", ex.MainText)
	}
	if !contains(ex.CVEs, "CVE-2025-0001") {
		t.Fatalf("cves: %+v", ex.CVEs)
	}
	if !contains(ex.Versions, "1.2.3") {
		t.Fatalf("versions: %+v", ex.Versions)
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
