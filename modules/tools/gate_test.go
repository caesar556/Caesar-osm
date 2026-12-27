package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"caesar-osm/modules/scope"
)

// T09: narrowing the scope after planning denies execution. The planner's
// advice (an in-scope classification before the change) is not authority: the
// gate rechecks at start against the scope as it is then.
func TestNarrowedScopeDeniesExecution(t *testing.T) {
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: 5_000_000_000}}
	bindTestScope(tl, "127.0.0.0/8")
	if d := tl.Policy().Classify("http://127.0.0.1/"); d != scope.ScopeIn {
		t.Fatalf("planned target classifies %v before narrowing, want in", d)
	}

	// The user narrows the scope (/scope): every later start is rechecked.
	narrow, _ := scope.Parse("10.0.0.0/8")
	tl.SetScope(narrow, scope.SourceUser)

	args, _ := json.Marshal(map[string]string{"method": "GET", "url": "http://127.0.0.1/", "body": ""})
	r := tl.Call(context.Background(), "http_request", string(args))
	if r.Ran || !strings.Contains(r.Out, "blocked by scope") {
		t.Fatalf("http_request after narrowing: ran=%v out=%q", r.Ran, r.Out)
	}
	args, _ = json.Marshal(map[string]string{"command": "curl -s http://127.0.0.1/"})
	r = tl.Call(context.Background(), "run_shell", string(args))
	if r.Ran || !strings.Contains(r.Out, "blocked by scope") {
		t.Fatalf("run_shell after narrowing: ran=%v out=%q", r.Ran, r.Out)
	}
}

// T10: discovering assets (recon recording a run's output, wildcard names
// learned from answers) never widens the scope or bumps its version. Only user
// commands and open/resume reach Update; discovery holds no such handle.
func TestDiscoveryDoesNotWidenScope(t *testing.T) {
	tl := newFiles(t) // &Tools with a temp box, no jail needed: nothing runs
	tl.Box.Net = true
	tl.Extra = &Extra{ReconDir: t.TempDir()}
	if err := tl.Extra.OpenRecon("acme.test"); err != nil {
		t.Fatal(err)
	}
	bindTestScope(tl, "*.acme.test,127.0.0.0/8")
	before := tl.Policy().Snapshot()

	tl.reconSee("http_request", Result{Ran: true, Input: "GET https://api.acme.test/", Out: "see https://api.acme.test/x and https://other.example.net/y"})
	tl.see("Location: https://seen.acme.test/ https://seen.evil.test/")

	after := tl.Policy().Snapshot()
	if after.Version != before.Version || after.List != before.List {
		t.Fatalf("discovery changed the scope: version %d->%d list %q->%q", before.Version, after.Version, before.List, after.List)
	}
	if tl.Policy().Classify("https://other.example.net/") != scope.ScopeOut {
		t.Error("a discovered out-of-scope asset classified in scope")
	}
}
