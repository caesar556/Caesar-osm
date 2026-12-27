// Package attackgraph implements the 2.0 queryable Attack-Surface Graph
// (08-ATTACK-SURFACE-INTELLIGENCE.md), separating the shared Asset Graph from
// the per-thread Exploration Graph and feeding recon.Map per ADR-4 option (a).
package attackgraph

import (
	"maps"
	"slices"
	"strings"
	"sync"

	"caesar-osm/modules/recon"
)

// AssetNode represents a discovered target asset (domain, host, port, service, endpoint, parameter, credential).
type AssetNode struct {
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Value       string            `json:"value"`
	Fingerprint map[string]string `json:"fingerprint,omitempty"`
	Guards      []string          `json:"guards,omitempty"`
}

// AssetEdge connects two AssetNodes (e.g., serves, trusts, authenticates_via, contains).
type AssetEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// ExplorationNode represents an investigation reasoning/evidence node (goal, intent, fact, hypothesis, finding).
type ExplorationNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Ref    string `json:"ref"`
	ExecID string `json:"exec_id,omitempty"`
}

// ExplorationEdge connects ExplorationNodes (spawns, derived-from, yields, proves).
type ExplorationEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"`
}

// GraphQuery specifies a bounded query over the AttackSurfaceGraph.
type GraphQuery struct {
	Layer      string `json:"layer,omitempty"` // "asset" | "exploration" | "" (both)
	Kind       string `json:"kind,omitempty"`
	UnderAsset string `json:"under_asset,omitempty"`
	EdgeKind   string `json:"edge_kind,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

// Node is a unified query result item.
type Node struct {
	Layer       string            `json:"layer"`
	ID          string            `json:"id"`
	Kind        string            `json:"kind"`
	Value       string            `json:"value"`
	ExecID      string            `json:"exec_id,omitempty"`
	Fingerprint map[string]string `json:"fingerprint,omitempty"`
	Guards      []string          `json:"guards,omitempty"`
}

// AttackSurfaceGraph is the contract from 08-ATTACK-SURFACE-INTELLIGENCE.md.
type AttackSurfaceGraph interface {
	AddAsset(n AssetNode)
	AddAssetEdge(e AssetEdge)
	AddExploration(n ExplorationNode)
	AddExplorationEdge(e ExplorationEdge)
	Query(q GraphQuery) ([]Node, error)
}

// Snapshot is the JSON-serializable persistence representation of Graph.
type Snapshot struct {
	Assets           []AssetNode       `json:"assets,omitempty"`
	AssetEdges       []AssetEdge       `json:"asset_edges,omitempty"`
	Exploration      []ExplorationNode `json:"exploration,omitempty"`
	ExplorationEdges []ExplorationEdge `json:"exploration_edges,omitempty"`
}

// Graph is a thread-safe AttackSurfaceGraph implementation.
type Graph struct {
	mu               sync.RWMutex
	assets           map[string]AssetNode
	assetOrder       []string
	assetEdges       []AssetEdge
	exploration      map[string]ExplorationNode
	explorationOrder []string
	explorationEdges []ExplorationEdge
}

// New creates an empty Graph.
func New() *Graph {
	return &Graph{
		assets:      make(map[string]AssetNode),
		exploration: make(map[string]ExplorationNode),
	}
}

func (g *Graph) AddAsset(n AssetNode) {
	if g == nil || n.ID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if existing, ok := g.assets[n.ID]; ok {
		if n.Kind != "" {
			existing.Kind = n.Kind
		}
		if n.Value != "" {
			existing.Value = n.Value
		}
		if len(n.Fingerprint) > 0 {
			if existing.Fingerprint == nil {
				existing.Fingerprint = make(map[string]string)
			}
			maps.Copy(existing.Fingerprint, n.Fingerprint)
		}
		for _, guard := range n.Guards {
			if !slices.Contains(existing.Guards, guard) {
				existing.Guards = append(existing.Guards, guard)
			}
		}
		g.assets[n.ID] = existing
		return
	}
	n.Fingerprint = maps.Clone(n.Fingerprint)
	n.Guards = slices.Clone(n.Guards)
	g.assetOrder = append(g.assetOrder, n.ID)
	g.assets[n.ID] = n
}

func (g *Graph) AddAssetEdge(e AssetEdge) {
	if g == nil || e.From == "" || e.To == "" || e.Kind == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !slices.Contains(g.assetEdges, e) {
		g.assetEdges = append(g.assetEdges, e)
	}
}

func (g *Graph) AddExploration(n ExplorationNode) {
	if g == nil || n.ID == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.exploration[n.ID]; !ok {
		g.explorationOrder = append(g.explorationOrder, n.ID)
	}
	g.exploration[n.ID] = n
}

func (g *Graph) AddExplorationEdge(e ExplorationEdge) {
	if g == nil || e.From == "" || e.To == "" || e.Kind == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if !slices.Contains(g.explorationEdges, e) {
		g.explorationEdges = append(g.explorationEdges, e)
	}
}

// Query returns bounded matching nodes from the asset and/or exploration layers.
func (g *Graph) Query(q GraphQuery) ([]Node, error) {
	if g == nil {
		return nil, nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()

	var allowedIDs map[string]bool
	if q.UnderAsset != "" {
		allowedIDs = g.reachableAssetsLocked(q.UnderAsset, q.EdgeKind)
	}

	var out []Node
	if q.Layer == "" || q.Layer == "asset" || q.Layer == "both" {
		for _, id := range g.assetOrder {
			n := g.assets[id]
			if q.Kind != "" && !strings.EqualFold(n.Kind, q.Kind) {
				continue
			}
			if allowedIDs != nil && !allowedIDs[n.ID] {
				continue
			}
			out = append(out, Node{
				Layer:       "asset",
				ID:          n.ID,
				Kind:        n.Kind,
				Value:       n.Value,
				Fingerprint: maps.Clone(n.Fingerprint),
				Guards:      slices.Clone(n.Guards),
			})
			if q.Limit > 0 && len(out) >= q.Limit {
				return out, nil
			}
		}
	}

	if q.Layer == "" || q.Layer == "exploration" || q.Layer == "both" {
		for _, id := range g.explorationOrder {
			n := g.exploration[id]
			if q.Kind != "" && !strings.EqualFold(n.Kind, q.Kind) {
				continue
			}
			out = append(out, Node{
				Layer:  "exploration",
				ID:     n.ID,
				Kind:   n.Kind,
				Value:  n.Ref,
				ExecID: n.ExecID,
			})
			if q.Limit > 0 && len(out) >= q.Limit {
				return out, nil
			}
		}
	}

	return out, nil
}

func (g *Graph) reachableAssetsLocked(root, edgeKind string) map[string]bool {
	seen := map[string]bool{}
	queue := []string{root}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, e := range g.assetEdges {
			if e.From != cur {
				continue
			}
			if edgeKind != "" && e.Kind != edgeKind {
				continue
			}
			if !seen[e.To] {
				seen[e.To] = true
				queue = append(queue, e.To)
			}
		}
	}
	return seen
}

// Snapshot returns a serializable copy of the graph.
func (g *Graph) Snapshot() Snapshot {
	if g == nil {
		return Snapshot{}
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	snap := Snapshot{
		Assets:           make([]AssetNode, 0, len(g.assetOrder)),
		AssetEdges:       slices.Clone(g.assetEdges),
		Exploration:      make([]ExplorationNode, 0, len(g.explorationOrder)),
		ExplorationEdges: slices.Clone(g.explorationEdges),
	}
	for _, id := range g.assetOrder {
		n := g.assets[id]
		n.Fingerprint = maps.Clone(n.Fingerprint)
		n.Guards = slices.Clone(n.Guards)
		snap.Assets = append(snap.Assets, n)
	}
	for _, id := range g.explorationOrder {
		snap.Exploration = append(snap.Exploration, g.exploration[id])
	}
	return snap
}

// LoadSnapshot restores graph state from a persisted Snapshot.
func (g *Graph) LoadSnapshot(snap Snapshot) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.assets = make(map[string]AssetNode, len(snap.Assets))
	g.assetOrder = make([]string, 0, len(snap.Assets))
	for _, n := range snap.Assets {
		if n.ID == "" {
			continue
		}
		n.Fingerprint = maps.Clone(n.Fingerprint)
		n.Guards = slices.Clone(n.Guards)
		g.assetOrder = append(g.assetOrder, n.ID)
		g.assets[n.ID] = n
	}
	g.assetEdges = slices.Clone(snap.AssetEdges)
	g.exploration = make(map[string]ExplorationNode, len(snap.Exploration))
	g.explorationOrder = make([]string, 0, len(snap.Exploration))
	for _, n := range snap.Exploration {
		if n.ID == "" {
			continue
		}
		g.explorationOrder = append(g.explorationOrder, n.ID)
		g.exploration[n.ID] = n
	}
	g.explorationEdges = slices.Clone(snap.ExplorationEdges)
}

// Highlights returns up to limit concise asset-graph summaries for context rendering.
func (g *Graph) Highlights(limit int) []string {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []string
	for _, id := range g.assetOrder {
		n := g.assets[id]
		line := n.Kind + ": " + n.Value
		if len(n.Guards) > 0 {
			line += " [guards: " + strings.Join(n.Guards, ",") + "]"
		}
		out = append(out, line)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// SyncToReconMap exports asset nodes and edges into recon.Map via recon.Record
// so the existing visualization pipeline (ADR-4 option a) can render AttackSurfaceGraph state.
func (g *Graph) SyncToReconMap(m *recon.Map) {
	if g == nil || m == nil {
		return
	}
	snap := g.Snapshot()
	byID := make(map[string]string, len(snap.Assets))
	kindByID := make(map[string]string, len(snap.Assets))
	facts := make([]recon.Fact, 0, len(snap.Assets)+len(snap.AssetEdges))
	for _, n := range snap.Assets {
		kind := n.Kind
		if kind == "" {
			kind = "host"
		}
		name := n.Value
		if name == "" {
			name = n.ID
		}
		byID[n.ID] = name
		kindByID[n.ID] = kind
		facts = append(facts, recon.Fact{Kind: kind, To: name})
	}
	for _, e := range snap.AssetEdges {
		from := byID[e.From]
		to := byID[e.To]
		if from == "" {
			from = e.From
		}
		if to == "" {
			to = e.To
		}
		kind := kindByID[e.To]
		if kind == "" {
			kind = "host"
		}
		facts = append(facts, recon.Fact{
			From: from,
			Rel:  e.Kind,
			To:   to,
			Kind: kind,
		})
	}
	if len(facts) > 0 {
		m.Record("attackgraph", "sync", "attackgraph", "ok", "synced attackgraph", facts)
	}
}
