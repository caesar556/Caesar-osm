# 06 — Reconnaissance Engine

## What already exists

`agent/internal/recon` is a real, tested reconnaissance-memory subsystem, not a
placeholder: `map.go` is described in its own package comment as "the memory of an
investigation: what belongs to a target, how each thing was found, and what is still
worth doing," persisted as one JSON file per target so an investigation can continue
across sessions. `rules.go` encodes discovery→next-question logic explicitly credited to
Jason Haddix's recon methodology plus the project's own additions, with scores that
*order* leads without forcing the model to take them in that order. `runs.go` models
what stands in front of a host and what runs on it (guards/CDNs/WAFs, services). This
is a stronger starting point than most of the agents surveyed in
`agent/RESEARCH_landscape.md`, several of which have no structured recon memory at all.

2.0's job for this subsystem is mainly **integration**, not reinvention: wiring
`internal/recon`'s existing memory model into the attack-surface graph (`08`) as its
asset layer, and making its lead-scoring rules drive the coverage picker described in
`03`/`08` instead of being a recon-only concern.

## Passive reconnaissance

Capabilities: subdomain discovery, DNS intelligence, certificate-transparency search,
OSINT, WHOIS where applicable. These are tool adapters (external CLI or API-backed)
behind the uniform `Tool` interface (`05`); none of them touch the target directly, so
they are classified `ReadOnly` and `Independent` by default and run with minimal
approval friction.

```go
type PassiveFinding struct {
    Asset      string // subdomain, email, repo, cert
    Source     string // which passive source produced it
    Confidence float64
    SeenAt     time.Time
}
```

Every passive finding becomes a candidate asset-graph node (`08`), not an immediate
target for active probing — passive discovery expands the *known* surface; it is
`rules.go`'s scoring (generalized) that decides which candidate is worth active
confirmation next.

## Active reconnaissance

HTTP probing, port discovery, service fingerprinting, cloud-asset discovery where
authorized. Every active-recon tool call goes through the full scope-checked, sandboxed,
network-jailed path (`05`, `13`) — passive and active recon share a registry and a
schema shape but not an approval posture: active recon contacts the target and is
therefore never auto-independent of the scope engine's live resolution step
(`scope.Resolve`, which re-confirms addresses at call time rather than trusting a cached
passive result, closing the DNS-rebinding window the scope package's own documentation
flags).

## Asset correlation

`runs.go`'s existing model (what guards a host, what runs on it) is the correlation
layer: a newly active-confirmed host is checked against already-known guard/CDN
signatures before being treated as a fresh, directly-reachable target — a Cloudflare-
fronted host and its origin IP are not the same attack surface node, and conflating them
is a documented failure mode in fingerprinting-naive agents.

## From reconnaissance results to structured observations and leads

```mermaid
flowchart LR
    A[Tool output: dig/subfinder/httpx/etc.] --> B["Tool-specific normalizer\n(parses into typed fields)"]
    B --> C["recon memory (map.go)\nasset record + how-found"]
    C --> D["rules.go: score next questions\nfrom this discovery"]
    D --> E["Attack-Surface Graph (08):\nnew node / edge"]
    D --> F["Coverage Picker (03/08):\nranked candidate leads"]
    B --> G["Blackboard: raw Exec record\n(id, hash) — evidence trail"]
```

Nothing here is model-authored text becoming state directly — every arrow from raw tool
output to recon memory passes through a deterministic parser, so the same nmap output
always produces the same asset-graph update regardless of which model is reasoning that
turn. This is what makes recon memory resumable and auditable rather than a restatement
of whatever the model remembered to mention.

## Gaps for 2.0 to close (explicitly, not silently assumed)

- `internal/recon` today is per-target file-based memory; `08-ATTACK-SURFACE-
  INTELLIGENCE.md` requires it to also be queryable as a graph (asset relationships,
  not just a flat "what's worth doing" list) — this is new integration work, not a
  rewrite of the existing rules/scoring logic.
- Cloud-asset discovery (authorized cloud recon against AWS/GCP/Azure-fronted targets)
  has no existing adapter in `internal/tools` as read; it is new tool-adapter work,
  explicitly flagged here rather than assumed to exist.
