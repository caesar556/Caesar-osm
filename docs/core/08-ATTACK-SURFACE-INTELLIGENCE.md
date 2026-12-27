# 08 — Attack-Surface Intelligence

## Two graphs, not one (the ARTEX-derived design `agent/PLAN.md` already chose)

`agent/PLAN.md` explicitly adopts a two-graph model under "State store outside the
context":

- **Asset graph** — shared across the whole engagement: domains, subdomains, IPs, ports,
  services, endpoints, parameters, credentials. Durable across tasks.
- **Exploration graph** — per investigation thread: goals → intents → facts → findings,
  with typed edges (`spawns`, `derived-from`, `yields`, `proves`).

2.0 formalizes both as queryable structures the Reasoning Engine and Reviewer can
traverse directly, rather than only receiving a flattened text summary.

```go
type AssetNode struct {
    ID       string
    Kind     string // domain | subdomain | ip | port | service | endpoint | api | param
    Value    string
    Fingerprint map[string]string // tech -> version, where known
    Guards   []string            // CDN/WAF in front of it, from recon's runs.go model
}

type AssetEdge struct {
    From, To string
    Kind     string // "resolves_to" | "serves" | "routes_to" | "trusts" | "authenticates_via"
}

type ExplorationNode struct {
    ID     string
    Kind   string // goal | intent | fact | hypothesis | finding
    Ref    string // AssetNode.ID this concerns, if any
    ExecID string // blackboard exec id, if this node is "fact"-kind
}

type ExplorationEdge struct {
    From, To string
    Kind     string // spawns | derived-from | yields | proves
}

type AttackSurfaceGraph interface {
    AddAsset(n AssetNode) 
    AddAssetEdge(e AssetEdge)
    AddExploration(n ExplorationNode)
    AddExplorationEdge(e ExplorationEdge)
    Query(q GraphQuery) ([]Node, error) // e.g. "all untested endpoints under asset X"
}
```

## Relationship to what already exists

`agent/internal/recon` is today's asset-layer source of truth (per-target JSON memory,
discovery rules, guard/service modeling) and `agent/internal/graph` is today's
*rendering* of an investigation as a live graph — but `internal/graph`'s own package
comment is explicit that it is a presentation layer: "shows an investigation as a graph
in the browser... kept and laid out by the engine, a program of its own
(`dashbaord/engine`)... Recon neither needs nor knows it." That C++ engine communicates
over a local Unix-socket binary protocol and owns layout/visual state, not the
asset/exploration semantics this document defines. **These are two different
components with a naming collision, not one component** — `25-ARCHITECTURAL-DECISIONS.
md` records this explicitly so it is not rediscovered as a surprise mid-implementation.
2.0's `AttackSurfaceGraph` is new: it sits between `internal/recon`'s data and
`internal/graph`'s rendering, giving the rendering engine a real structured graph to
draw instead of (or in addition to) whatever `recon` feeds it today, and giving the
Reasoning Engine and Reviewer something queryable that today's flat per-target JSON file
is not.

## How discoveries update the model

Every new Observation (`04`) that recon or enumeration produces is translated, by a
deterministic per-tool normalizer (`05`, `06`, `07`), into zero or more asset-graph
mutations plus zero or more exploration-graph nodes. A port-scan result adds a `service`
node and a `serves` edge; a crawled form adds an `endpoint` node; a successful
credentialed request against another user's object adds a `fact` node with an edge
`derived-from` the request that produced it and, once the Evidence Gate accepts it,
`proves` edge to a new `finding` node.

## Trust relationships and entry points

`trusts` and `authenticates_via` edges exist specifically to represent what
`RESEARCH_landscape.md` identifies as the hardest and most commonly missed class of
issue: authorization boundaries and multi-service trust assumptions. An endpoint that
`authenticates_via` a session cookie issued by a *different* subdomain than the one
serving it is a structurally interesting graph pattern (a candidate for a cross-origin
or session-fixation hypothesis) whether or not any single enumeration pass happened to
notice it — this is the concrete payoff of a real graph over a flat list: patterns across
nodes, not just facts about one node at a time.

## Querying the graph

The Reasoning Engine does not receive the whole graph every turn (that would defeat
`15`'s token budget entirely) — it receives the coverage picker's ranked candidates
(`03`, `07`) and can issue bounded queries ("what else is known about asset X", "what
proved finding Y") when a hypothesis needs more context than the rendered summary
carries. The Reviewer, which runs less frequently and can afford a larger context
budget, is the component expected to traverse the graph most broadly — e.g. checking
whether a claimed finding's "impact" story is actually supported by the trust edges
recorded, not just the one request that produced it.
