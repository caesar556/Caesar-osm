# 18 — Research and Web Integration

This document specifies the *infrastructure* that `09-RESEARCH-INTELLIGENCE.md`'s
search/retrieval/hypothesis pipeline runs on. Where `09` defines what research means to
the investigation, this document defines how the engine talks to the outside sources
that supply it.

## External source adapters

Each external source (NVD/CVE, Exploit-DB, GitHub, vendor documentation, general web
search, the local RAG/knowledge service) is a `Tool`-interface adapter (`05`), registered
with the `research` capability tag (`09`) rather than the `target-interaction` tag — this
is what lets the scope engine (`13`) correctly never apply target-scope checks to "fetch
this CVE record" while still applying the untrusted-content handling below to its
result.

```go
type SourceAdapter interface {
    Name() string
    Search(ctx context.Context, query string) ([]ResearchResult, error)
    Fetch(ctx context.Context, url string) (ResearchResult, error)
}
```

## What already exists

`agent/internal/tools/knowledge.go` is the existing adapter for the offline RAG service
(`agent/osm/rag.py`) and NVD-style CVE lookup, kept as a Python-backed HTTP service per
`agent/PLAN.md`'s explicit decision not to reimplement embeddings/indexing in Go. 2.0
adds adapters for the other sources above behind the same `SourceAdapter` interface; none
of them need to live in-process with the Go engine, mirroring the existing RAG
integration's shape.

## Search, retrieval, extraction

Search queries are generated narrowly, scoped to the specific fingerprinted technology
or hypothesis gap that triggered them (`09`) — this document's job is only to specify
that the adapter layer does not impose its own agenda on *what* gets searched; it
executes the query it's given and returns results with source/URL/timestamp intact.
Extraction (turning a fetched page/advisory into a `ResearchResult.Claim`) paraphrases
rather than quotes at length, for the same reason report content elsewhere in this spec
avoids reproducing source text closely: a `Claim` is meant to be the *technical fact*,
not a redistribution of the source's own writing.

## Source provenance

Every `ResearchResult` keeps its source name and URL through the entire pipeline into
the exploration graph (`08`) and into the final report's "research references" section
(`19`) — provenance is never summarized away before it reaches the report, because a
human reviewer needs to be able to check the agent's research the same way they'd check
a human researcher's citations.

## Defenses against prompt injection in retrieved content

Restated from `09` as the infrastructure-level contract: `SourceAdapter.Fetch`/`Search`
results are passed through a content-fencing step before they're attached to any
`ResearchResult` the Reasoning Engine will see — the fenced representation makes clear
(structurally, e.g. a distinct message role or clearly delimited field, not just a
comment) that this text is retrieved data, and a lightweight injection classifier flags
content attempting to look like tool-call syntax or directive language ("ignore previous
instructions," embedded fake system messages) before the result is surfaced. A flagged
result is still shown to the model (hiding it entirely would itself be an information-
loss failure mode), but annotated as flagged, and the engine logs the flag to the audit
trail — this is a defense most of the agents surveyed in `agent/RESEARCH_landscape.md`
have none of, and the spec treats it as a first-class control, not an afterthought.

## Distinguishing research tools from target-interaction tools

The registry-level capability tag (`research` vs. `target-interaction`, above) is the
mechanical distinction; the behavioral distinction is that a research tool's output can
never, by itself, produce a `Finding` — it can only produce or refine a `Hypothesis`
(`09`), which then requires an actual target `Observation` to validate (`10`, `12`).
This prevents a subtle but serious failure mode: a research source *asserting* that a
target is vulnerable (whether through genuine public information or injected false
content) can never substitute for the engine actually checking.
