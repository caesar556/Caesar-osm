package attackgraph

import (
	"path/filepath"
	"testing"

	"caesar-osm/modules/recon"
)

func TestAttackSurfaceGraphQueryAndReconSync(t *testing.T) {
	g := New()
	g.AddAsset(AssetNode{
		ID:          "host:api.test",
		Kind:        "host",
		Value:       "api.test",
		Fingerprint: map[string]string{"framework": "express"},
		Guards:      []string{"cloudflare"},
	})
	g.AddAsset(AssetNode{
		ID:    "ep:/users",
		Kind:  "endpoint",
		Value: "https://api.test/users",
	})
	g.AddAsset(AssetNode{
		ID:    "ep:/admin",
		Kind:  "endpoint",
		Value: "https://api.test/admin",
	})
	g.AddAssetEdge(AssetEdge{From: "host:api.test", To: "ep:/users", Kind: "serves"})
	g.AddAssetEdge(AssetEdge{From: "host:api.test", To: "ep:/admin", Kind: "serves"})

	g.AddExploration(ExplorationNode{ID: "hyp:1", Kind: "hypothesis", Ref: "IDOR on /users"})
	g.AddExploration(ExplorationNode{ID: "fact:1", Kind: "fact", Ref: "200 OK", ExecID: "e1"})
	g.AddExplorationEdge(ExplorationEdge{From: "fact:1", To: "hyp:1", Kind: "yields"})

	nodes, err := g.Query(GraphQuery{Layer: "asset", Kind: "endpoint", UnderAsset: "host:api.test"})
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 endpoints under host:api.test, got %d", len(nodes))
	}

	// Verify round-trip snapshot
	snap := g.Snapshot()
	g2 := New()
	g2.LoadSnapshot(snap)
	nodes2, _ := g2.Query(GraphQuery{Layer: "exploration", Kind: "hypothesis"})
	if len(nodes2) != 1 || nodes2[0].ID != "hyp:1" {
		t.Fatalf("expected exploration node hyp:1 after LoadSnapshot, got %+v", nodes2)
	}

	// Verify ADR-4 option (a) sync to recon.Map
	m, err := recon.Open(filepath.Join(t.TempDir(), "recon.json"), "api.test")
	if err != nil {
		t.Fatalf("recon.Open failed: %v", err)
	}
	g.SyncToReconMap(m)
	if !m.Known("api.test") {
		t.Fatalf("expected api.test synced to recon.Map")
	}
	linked := m.Linked("api.test", "serves", false)
	if len(linked) != 2 {
		t.Fatalf("expected 2 serves links in recon.Map, got %v", linked)
	}
}
