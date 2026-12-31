package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"caesar-osm/modules/toolmanager"
)

func TestAutonomousToolingRegistryAndOfflineQueries(t *testing.T) {
	srv := httptest.NewServer(http.NewServeMux())
	defer srv.Close()
	tl := &Tools{
		Extra: &Extra{
			RunDir:        t.TempDir(),
			Investigation: "inv-auto-test",
			WebResearch: WebResearchConfig{
				GoogleEndpoint: srv.URL + "/none", NVDEndpoint: srv.URL + "/none",
				GitHubEndpoint: srv.URL + "/none", AllowPrivateNetworks: true, TimeoutSeconds: 2,
			},
		},
	}
	tl.BindScopePolicy(nil)
	tl.EnableAutonomousTooling()

	// 1) list is read-only and categorized.
	res := tl.call(context.Background(), "tool_ensure", `{"action":"list","category":"reverse"}`)
	if !res.Ran || !strings.Contains(res.Out, "ilspycmd") || strings.Contains(res.Out, "nmap") {
		t.Fatalf("reverse category list unexpected: %s", res.Out)
	}
	if !tl.ReadOnly("tool_ensure", `{"action":"list"}`) {
		t.Fatal("list must be read-only")
	}
	if tl.ReadOnly("tool_ensure", `{"action":"ensure","name":"nmap"}`) {
		t.Fatal("ensure must not be read-only")
	}

	// 2) classify is deterministic and offline.
	res = tl.call(context.Background(), "failure_recover", `{"action":"classify","tool":"ilspycmd","stderr":"bash: ilspycmd: command not found"}`)
	if !res.Ran || !strings.Contains(res.Out, "MISSING_DEPENDENCY") {
		t.Fatalf("classify unexpected: %s", res.Out)
	}
	if !tl.ReadOnly("failure_recover", `{"action":"classify"}`) {
		t.Fatal("classify must be read-only")
	}

	// 3) schemas are registered on the existing registry.
	reg := tl.Registry()
	for _, name := range []string{"tool_ensure", "failure_recover"} {
		def, _, ok := reg.Get(name)
		if !ok || len(def.Schema) == 0 {
			t.Fatalf("%s not registered with schema", name)
		}
		var schema map[string]any
		if err := json.Unmarshal(def.Schema, &schema); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrivilegedInstallAlwaysRequiresApproval(t *testing.T) {
	tl := &Tools{Extra: &Extra{RunDir: t.TempDir()}}
	tl.BindScopePolicy(nil)
	declined := 0
	tl.Ask = func(ctx context.Context, tool, input string) bool {
		if strings.HasPrefix(input, "PRIVILEGED_INSTALL ") {
			declined++
			return false
		}
		return true
	}
	tl.EnableAutonomousTooling()
	// Inspect only, do not execute real installers; verify approval adapter.
	ap := approvalAdapter{t: tl}
	if ap.Approve(context.Background(), toolmanager.ApprovalRequest{
		Tool: "nmap", Method: toolmanager.MethodApt,
		Command: []string{"apt-get", "install", "-y", "nmap"}, Privileged: true,
	}) {
		t.Fatal("declined privileged install was approved")
	}
	if declined != 1 {
		t.Fatalf("expected approval prompt, got %d", declined)
	}
	if !Drastic("tool_ensure", "PRIVILEGED_INSTALL nmap: apt-get install -y nmap") {
		t.Fatal("privileged install must be drastic even in yolo mode")
	}
}
