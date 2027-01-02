package tools

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Static JS discovery must not stop at six same-host scripts and must extract
// Firebase config, storage keys, worker/Firestore backends, secrets, guards,
// and SPA routes without a browser or loaded proof tools.
func TestScriptsExtractMoreThanSixAndAnalyzeModernWebTargets(t *testing.T) {
	t.Parallel()
	needNet(t)
	var fetched atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/s") && strings.HasSuffix(r.URL.Path, ".js") {
			fetched.Add(1)
			fmt.Fprintf(w, `export const ep = "/api/v2/chunk%s";`, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/s"), ".js"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<!doctype html><html><head>`)
		for i := 1; i <= 8; i++ {
			fmt.Fprintf(w, `<script src="/s%d.js"></script>`, i)
		}
		fmt.Fprint(w, `</head><body><script>
const firebaseConfig = {
  apiKey: "AIzaSyDUMMYKEY1234567890",
  authDomain: "masa-platform-final.firebaseapp.com",
  projectId: "masa-platform-final",
  databaseURL: "https://masa-platform-final-default-rtdb.firebaseio.com"
};
const fp = localStorage.getItem("__nvFP");
sessionStorage.setItem("__nvFR", "1");
fetch("https://withered-queen-d85c.novill9963.workers.dev/api/guard");
fetch("https://firestore.googleapis.com/v1/projects/masa-platform-final/databases/(default)/documents/users");
if (isAdmin() && fp) { path: "/admin/dashboard" }
const bearer = "Bearer ABCDEF1234567890ABCD";
</script></body></html>`)
	}))
	defer srv.Close()

	tl := newTools(t, true)
	tl.Extra = &Extra{Look: true}
	// Fetch the page through the tool's own HTTP path so the response envelope
	// and headers are realistic.
	out := tl.Call(context.Background(), "request_as", fmt.Sprintf(`{"account":"anonymous","method":"GET","url":%q}`, srv.URL+"/")).Out

	for _, want := range []string{
		"firebaseConfig fields", "apiKey=AIzaSyDUMMYKEY1234567890", "projectId=masa-platform-final",
		"__nvFP", "__nvFR",
		"withered-queen-d85c.novill9963.workers.dev",
		"firestore.googleapis.com",
		"Client-side guard signals", "isAdmin",
		"Hardcoded secret candidates", "Bearer",
		"/admin/dashboard",
		"/api/v2/chunk8",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("static JS analysis missing %q in:\n%s", want, out)
		}
	}
	if got := fetched.Load(); got < 8 {
		t.Errorf("only %d of 8 linked scripts were fetched (cap still too low?)", got)
	}
	if !strings.Contains(out, "outside single-host scope") {
		t.Errorf("cross-origin backends should be reported as scope expansion candidates:\n%s", out)
	}
}

// Without Chrome/Chromium, crawl stays in the schema as a static fallback
// instead of silently disappearing, and request_as reports the missing accounts.
func TestNoBrowserCrawlFallsBackToStaticAnalysis(t *testing.T) {
	old := browserLookup
	browserLookup = func(string) (string, error) { return "", errors.New("NO_BROWSER_FOUND") }
	t.Cleanup(func() { browserLookup = old })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><a href="/dashboard">Dash</a><script>
const firebaseConfig = {projectId: "masa-platform-final"};
localStorage.getItem("__nvFP");
</script></body></html>`)
	}))
	defer srv.Close()

	tl := newTools(t, true)
	tl.Extra = &Extra{Look: true}
	schema := string(tl.Schema())
	for _, want := range []string{`"name": "crawl"`, "Static crawl fallback", `"name": "request_as"`, "No test accounts are configured"} {
		if !strings.Contains(schema, want) {
			t.Errorf("no-browser schema missing %q", want)
		}
	}
	r := call(tl, "crawl", map[string]string{"account": "anonymous", "url": srv.URL + "/"})
	if !r.Ran {
		t.Fatalf("static crawl did not run: %+v", r)
	}
	for _, want := range []string{"Static crawl fallback", "link (in scope): " + srv.URL + "/dashboard", "projectId=masa-platform-final", "__nvFP"} {
		if !strings.Contains(r.Out, want) {
			t.Errorf("static crawl missing %q in:\n%s", want, r.Out)
		}
	}
}

func TestBackendURLREMatchesBareGoogleHosts(t *testing.T) {
	code := `
fetch("https://firestore.googleapis.com/v1/projects/demo/databases/(default)/documents/users");
fetch("https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword");
fetch("https://storage.googleapis.com/demo-bucket/file");
fetch("https://www.googleapis.com/storage/v1/b/demo-bucket/o");
fetch("https://demo-worker.example.workers.dev/api/guard");
fetch("https://us-central1-demo.cloudfunctions.net/fn");
`
	out := jsFindings(code)
	for _, want := range []string{
		"https://firestore.googleapis.com/v1/projects/demo/databases/(default)/documents/users",
		"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword",
		"https://storage.googleapis.com/demo-bucket/file",
		"https://www.googleapis.com/storage/v1/b/demo-bucket/o",
		"https://demo-worker.example.workers.dev/api/guard",
		"https://us-central1-demo.cloudfunctions.net/fn",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("jsFindings missing backend URL %q in:\n%s", want, out)
		}
	}
}
