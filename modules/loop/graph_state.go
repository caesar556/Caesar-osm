package loop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"caesar-osm/modules/attackgraph"
)

// SyncGraph deterministically projects blackboard assets, executions, and
// accepted verdicts into the semantic graph and persists its snapshot. The
// projection is incremental: only assets, executions and findings the graph does
// not hold yet are added, so a long investigation with tens of thousands of
// recorded executions does not replay the whole log on every tool call.
func (e *Engine) SyncGraph() {
	if e == nil || e.State == nil || e.Graph == nil {
		return
	}
	assets := e.State.Assets()
	execs := e.State.Execs()
	findings := e.State.Findings()
	e.graphMu.Lock()
	done := e.graphDone
	e.graphDone = graphProgress{assets: len(assets), execs: len(execs), findings: len(findings)}
	e.graphMu.Unlock()
	changed := false
	if len(assets) < done.assets || len(execs) < done.execs || len(findings) < done.findings {
		// A restored or reset blackboard: rebuild from scratch.
		done = graphProgress{}
	}
	for _, asset := range assets[done.assets:] {
		if asset == "" {
			continue
		}
		e.Graph.AddAsset(attackgraph.AssetNode{ID: "asset:" + asset, Kind: "target", Value: asset})
		changed = true
	}
	hosts := make(map[string]string, len(assets)) // host -> one asset id, for endpoint edges
	for _, asset := range assets {
		if asset != "" {
			if _, ok := hosts[strings.ToLower(asset)]; !ok {
				hosts[strings.ToLower(asset)] = asset
			}
		}
	}
	for _, ex := range execs[done.execs:] {
		if ex.ID == "" {
			continue
		}
		ref := fmt.Sprintf("%s %s (ran=%t)", ex.Tool, ex.Input, ex.Ran)
		e.Graph.AddExploration(attackgraph.ExplorationNode{
			ID: "exec:" + ex.ID, Kind: "observation", Ref: ref, ExecID: ex.ID,
		})
		changed = true
		if endpoint := endpointFromExec(ex.Tool, ex.Args); endpoint != "" {
			id := "endpoint:" + endpoint
			e.Graph.AddAsset(attackgraph.AssetNode{ID: id, Kind: "endpoint", Value: endpoint})
			if asset := hostAssetOf(hosts, endpoint); asset != "" {
				e.Graph.AddAssetEdge(attackgraph.AssetEdge{From: "asset:" + asset, To: id, Kind: "exposes"})
			}
		}
	}
	for _, verdict := range findings[done.findings:] {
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
		changed = true
	}
	if !changed && done == (graphProgress{}) {
		return
	}
	e.State.SetGraph(e.Graph.Snapshot())
}

// hostAssetOf maps an endpoint's host to a known blackboard asset, without the
// per-execution scan over every asset the earlier projection paid.
func hostAssetOf(hosts map[string]string, endpoint string) string {
	u, err := url.Parse(endpoint)
	if err != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	if a, ok := hosts[host]; ok {
		return a
	}
	if h, _, ok := strings.Cut(host, ":"); ok {
		return hosts[h]
	}
	return ""
}

// cachedPlannerSnapshot returns the planner's view of the current state,
// recomputed only when the blackboard moved since the last snapshot: taking it
// after every tool call made each call wait on a full planner rebuild.
func (e *Engine) cachedPlannerSnapshot() (AttackPathSnapshot, bool) {
	if e.Planner == nil {
		return AttackPathSnapshot{}, false
	}
	key := fmt.Sprintf("%d/%d/%d", len(e.State.Assets()), len(e.State.Execs()), len(e.State.Findings()))
	e.graphMu.Lock()
	same := e.plannerKey == key
	snap, ok := e.plannerSnap, e.plannerOK
	e.graphMu.Unlock()
	if same {
		return snap, ok
	}
	res, err := e.Planner.PlannerSnapshot(context.Background(), e.Cfg.AttackPath.Normalize())
	if err != nil {
		e.note("[planner] %v", err)
		e.graphMu.Lock()
		e.plannerKey, e.plannerOK = key, false
		e.graphMu.Unlock()
		return AttackPathSnapshot{Enabled: e.Cfg.AttackPath.Normalize().Enabled}, false
	}
	e.graphMu.Lock()
	e.plannerKey, e.plannerSnap, e.plannerOK, e.plannerAlign = key, res.Snapshot, len(res.Snapshot.Results) > 0, res.EvaluateAlignment
	e.graphMu.Unlock()
	return res.Snapshot, len(res.Snapshot.Results) > 0
}

// plannerAlignment scores a model-selected call against the cached planner
// snapshot, when the planner offered an alignment callback.
func (e *Engine) plannerAlignment(tool, args, input string) AttackPathAlignment {
	e.graphMu.Lock()
	align := e.plannerAlign
	e.graphMu.Unlock()
	if align == nil {
		return AttackPathAlignment{}
	}
	return align(tool, args, input)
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
