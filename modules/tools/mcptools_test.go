package tools

import (
	"context"
	"testing"

	"caesar-osm/modules/mcp"
)

func TestMCPIsBlockedForNetworkInvestigations(t *testing.T) {
	tl := &Tools{
		Box: Box{Dir: t.TempDir(), Net: true},
		Extra: &Extra{MCP: map[string]mcp.Server{
			"fixture": {Command: []string{"must-not-start"}},
		}},
	}
	r := tl.loadMCP(context.Background(), "mcp fixture", []string{"fixture"})
	if r.Ran || r.Blocked == "" || tl.Extra.conns != nil {
		t.Fatalf("MCP server started or ran without scoped transport isolation: %+v conns=%v", r, tl.Extra.conns)
	}
	call := tl.callMCP(context.Background(), "mcp__fixture__fetch", map[string]any{"url": "http://127.0.0.1/"}, `{"url":"http://127.0.0.1/"}`)
	if call.Ran || call.Blocked == "" {
		t.Fatalf("MCP call escaped the network-investigation block: %+v", call)
	}
}
