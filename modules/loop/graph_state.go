package loop

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"caesar-osm/modules/attackgraph"
)

// SyncGraph deterministically projects blackboard assets, executions, and
// accepted verdicts into the semantic graph and persists its snapshot.
func (e *Engine) SyncGraph() {
	if e == nil || e.State == nil || e.Graph == nil {
		return
	}
	for _, asset := range e.State.Assets() {
		if asset == "" {
			continue
		}
		e.Graph.AddAsset(attackgraph.AssetNode{ID: "asset:" + asset, Kind: "target", Value: asset})
	}
	for _, ex := range e.State.Execs() {
		if ex.ID == "" {
			continue
		}
		ref := fmt.Sprintf("%s %s (ran=%t)", ex.Tool, ex.Input, ex.Ran)
		e.Graph.AddExploration(attackgraph.ExplorationNode{
			ID: "exec:" + ex.ID, Kind: "observation", Ref: ref, ExecID: ex.ID,
		})
		if endpoint := endpointFromExec(ex.Tool, ex.Args); endpoint != "" {
			id := "endpoint:" + endpoint
			e.Graph.AddAsset(attackgraph.AssetNode{ID: id, Kind: "endpoint", Value: endpoint})
			for _, asset := range e.State.Assets() {
				if endpointHostMatches(endpoint, asset) {
					e.Graph.AddAssetEdge(attackgraph.AssetEdge{From: "asset:" + asset, To: id, Kind: "exposes"})
					break
				}
			}
		}
	}
	for _, verdict := range e.State.Findings() {
		if !verdict.OK || verdict.ExecID == "" {
			continue
		}
		sum := sha256.Sum256([]byte(verdict.Claim))
		id := "finding:" + hex.EncodeToString(sum[:8])
		e.Graph.AddExploration(attackgraph.ExplorationNode{
			ID: id, Kind: "finding", Ref: verdict.Claim, ExecID: verdict.ExecID,
		})
		e.Graph.AddExplorationEdge(attackgraph.ExplorationEdge{
			From: id, To: "exec:" + verdict.ExecID, Kind: "proven_by",
		})
	}
	e.State.SetGraph(e.Graph.Snapshot())
}

func endpointFromExec(tool, args string) string {
	if tool != "http_request" && tool != "request_as" && tool != "crawl" && tool != "recon" && tool != "probe" {
		return ""
	}
	var v map[string]any
	if json.Unmarshal([]byte(args), &v) != nil {
		return ""
	}
	for _, key := range []string{"url", "target", "base_url"} {
		s, _ := v[key].(string)
		u, err := url.Parse(strings.TrimSpace(s))
		if err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return u.Scheme + "://" + u.Host + u.EscapedPath()
		}
	}
	return ""
}

func endpointHostMatches(endpoint, asset string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, strings.TrimPrefix(strings.TrimPrefix(asset, "http://"), "https://"))
}
