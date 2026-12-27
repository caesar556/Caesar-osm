# 07 — Enumeration Engine

## What already exists

Tool adapters for several enumeration capabilities already exist in
`agent/internal/tools`: `crawl.go` (opens a target in a real browser so client-side
scripts reveal addresses no page or script names in full), `nuclei.go` (template-based
scanning integration), `caido.go`/`caidodocs.go`/`ws.go` (proxy history read + osm's own
requests/proofs written back via Caido's GraphQL API), `inject.go` (injection-payload
testing, HTML-escaping aware), and `accounts.go` (multi-account request diffing — the
mechanism `internal/report.go`'s IDOR finding templates assume: "as $who... as $whose").
`agent/skills/*` already has one playbook directory per vulnerability/technique class
(idor, ssrf, graphql, jwt, oauth, business-logic-errors, parameter-pollution, and ~90
more), matching exactly the "playbooks = installed skills, loaded on demand" design in
`agent/PLAN_BUGBOUNTY.md`.

What does **not** yet exist, per that same plan document's own statement, is the
coverage engine that turns these adapters into systematic coverage rather than ad hoc
model-directed probing — this document specifies that missing piece.

## The coverage matrix

```go
type CoverageCell struct {
    Endpoint  string
    Parameter string // "" for endpoint-level checks (e.g. auth boundary)
    VulnClass string // matches a skills/ playbook name
    Status    string // untested | in_progress | tested_negative | hypothesis | finding
    LastTouch time.Time
}

type CoverageModel interface {
    // NextCell returns the highest-scoring untested cell for the current asset,
    // or ok=false if none remains (a stage-exit signal for 03's lifecycle).
    NextCell(asset string) (cell CoverageCell, ok bool)
    Record(cell CoverageCell, status string)
}
```

The engine, not the model, enumerates the matrix and proposes the next untested cell as
a ranked candidate (feeding directly into `03`'s coverage-picker/planning stage); the
model executes the one small step the matching playbook describes rather than planning
an entire engagement's enumeration from scratch each turn. This directly targets the
"over-long planning" and "cascading misses" failure modes `agent/PLAN.md` names: if
recon under-populates the endpoint set the matrix is built from, that's a visible,
fixable recon gap — not a silent downstream omission, because the matrix itself is
inspectable state, not an implicit consequence of what the model happened to think of.

## Directory, endpoint, and parameter discovery

Standard content-discovery tooling (ffuf/feroxbuster-class adapters) populates new
endpoint-level coverage cells; parameter discovery (Arjun-class tooling, or parameter
mining from crawled JavaScript) populates parameter-level cells under each endpoint.
Both write through the same normalize → blackboard → graph path as `06`'s recon tools —
there is exactly one path from "a tool found something" to "it's part of the attack
surface," reused across every subsystem in this spec.

## API and GraphQL enumeration

A REST/GraphQL schema (introspection where enabled, inferred from observed traffic via
the Caido-bridge otherwise) is its own coverage dimension: each operation/field is a
candidate endpoint-equivalent, and the `graphql` skills playbook supplies the matching
vuln-class checks (batching abuse, introspection leakage, authorization-per-field gaps)
the coverage matrix enumerates against.

## Authentication analysis and multi-step flows

`accounts.go`'s multi-account mechanism is the authentication/authorization-boundary
testing primitive: the same request replayed as two distinct authenticated identities,
diffed, is how IDOR and missing-login-check findings (already templated in
`internal/report.go`'s `idor-read`/`missing-login-read`/etc. kinds) get their evidence.
Session reuse across a multi-step flow (login → TOTP/email step → authenticated action)
is handled by the Tool Executor maintaining session state per identity across calls, not
by the model re-deriving cookies/tokens each turn.

## JavaScript analysis

Client-side JavaScript fetched during crawling is parsed for endpoint references,
parameter names, and client-side routing — output becomes coverage-matrix seed data, the
same as any other enumeration source. This is explicitly a research/parsing step, not an
execution step: parsed JS content is untrusted data like any other target content
(`04`, `09`) and is never treated as instructions.

## Technology fingerprinting feeding adaptive enumeration

A fingerprinted technology (framework, CMS, library version) narrows which skills
playbooks and which coverage cells are even opened — this is the "expose only the tools
a task needs" principle (`05`) applied to enumeration specifically: a Laravel app and a
raw Express API do not get the same default coverage-matrix seed, because their default
vuln-class priors differ. The fingerprint-to-playbook mapping is itself a piece of
state (an extension point for new technologies, not a hardcoded `switch`), so adding
coverage for a newly-relevant framework is a data change, not an engine change.
