# Caesar OSM 2.0 — Architecture Specification

This `docs/core/` tree is the architectural specification for **Caesar OSM 2.0**: an
autonomous, LLM-reasoned, engine-enforced offensive security investigation agent. The
current implementation is in this repository's `modules/` and `cmd/osm/` directories.
The numbered documents remain the design source; they do not by themselves prove that
a feature is implemented, integrated into the production loop, or acceptance-tested.

## How to read this

Documents are numbered in build order, not importance order. `00`–`05` fix the
vocabulary and the component boundaries; everything after them assumes those words mean
one thing. If you are implementing a single subsystem, read `00`–`05` first regardless
of which subsystem you're building.

| Range | What it covers |
|---|---|
| `00`–`05` | Vision, requirements, the component map, the investigation lifecycle, the reasoning engine, the tool-execution system. Read these first, always. |
| `06`–`11` | The capability subsystems: recon, enumeration, attack-surface modeling, research, vulnerability investigation, exploitation. |
| `12`–`16` | The cross-cutting engine guarantees: evidence, scope/safety, state/resumability, context management, reliability. |
| `17`–`22` | Infrastructure concerns: model-provider abstraction, external research tooling, reporting, observability, testing, performance. |
| `23`–`25` | Delivery: the phased roadmap, acceptance criteria, and the architectural decision log (including what's still open). |
| `architecture/` | The diagram set — Mermaid sources referenced by the numbered docs rather than duplicated inline everywhere. |

## Current implementation baseline (2026-12-27)

This checkout declares Go 1.26.8 in the root `go.mod` and the module path `caesar-osm`.
The implementation packages are `modules/model`, `scope`, `tools`, `osexec`,
`blackboard`, `audit`, `loop`, `evidence`, `report`, `coverage`, `attackgraph`,
`recon`, `webresearch`, `intel`, `exploitation`, `mcp`, `caido`, `hooks`, and `config`;
the CLI lives under `cmd/osm/`.

Package presence is not the same as a complete 2.0 feature. At this baseline:

- **Implemented foundations:** provider/config, scope policy, tool registry and sandbox,
  blackboard persistence, audit/kill switch, turn loop, recon, web research, report
  rendering, and exploitation adapters have code and package tests.
- **Implemented but still being integrated:** generalized evidence claims, reviewer
  evaluation, coverage matrix, attack-surface graph, and priority context rendering.
  Their production integration and acceptance status must be checked against the live
  call paths, not inferred from type or package existence.
- **Environment-dependent verification:** scoped network tests require the runtime
  network-jail dependencies (`bwrap`, `slirp4netns`, `nft`, and `ip`) and usable namespaces. A test
  that cannot start those dependencies is not evidence that the network boundary passed.

The older baseline paragraphs in subsystem documents use `agent/internal/*` paths and
should be read as historical context until those references are updated. Current feature
status is maintained here and in the repository audit report, not in those legacy path
references.

## What this spec does not have

No prior formal architecture audit, reliability-remediation report, security-remediation
report, or independent adversarial security audit exists as a committed file in this
repository at the time of writing. If such a review happened in an earlier working
session, its findings were not found in `agent/`, `.github/`, or `ctf/` and are not
assumed here. Where this spec would normally cite such a document, it instead derives
conclusions directly from the current source and says so.

## Terminology fixed by this spec

- **Engagement / Investigation**: one authorized, scoped unit of work against one or
  more targets, from `target initialization` to `investigation completion`
  (`03-INVESTIGATION-LIFECYCLE.md`).
- **OSM Engine**: the Go process (or process group) that owns tool execution, scope
  enforcement, state, evidence, and reporting. The LLM never executes anything itself.
- **Reasoning Engine**: the LLM-facing planning/decision loop (`04`). May be backed by
  more than one model (planner/executor/reviewer split, `17`).
- **Blackboard**: the persistent, structured investigation state — the source of truth,
  never the chat transcript (`14`).
- **Finding**: a claim that has passed the evidence gate (`12`). Everything short of
  that is a *hypothesis* or an *observation*.
