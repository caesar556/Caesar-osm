# 09 — Research Intelligence

## What already exists

`agent/internal/tools/knowledge.go` implements `search_kb`/`lookup_cve`-style retrieval
against an offline RAG service (`agent/osm/rag.py`, kept as an HTTP service per
`agent/PLAN.md`'s Go-calls-Python-as-a-service decision) — `RESEARCH_landscape.md` calls
this out as a genuine differentiator ("nobody else ships a grounded local KB this
size"). `internal/lessons` is a related but distinct capability: verified past solves,
redacted (`redact.go`), turned into reusable playbooks under `~/.osm/lessons/<kind>/
SKILL.md`, human-gated before being merged in. 2.0's Research Intelligence subsystem is
new integration and extension work around this existing retrieval capability, not a
replacement for it.

## Search strategy and source evaluation

Research is triggered by a specific need, never run as generic open-ended browsing: a
fingerprinted technology+version with no existing hypothesis, or a hypothesis that needs
a technical detail (an exact vulnerable version range, a known exploitation
precondition) the agent doesn't already have. Each research query is scoped to that
need, and results are evaluated for source reliability before being used:

```go
type ResearchResult struct {
    Query      string
    Source     string   // "nvd" | "exploit-db" | "github" | "vendor-docs" | "advisory" | "web"
    URL        string
    Claim      string   // the extracted technical claim, paraphrased, never a raw quote
                         // treated as fact without corroboration
    Confidence float64  // source-reliability-weighted, not the model's own confidence
    Retrieved  time.Time
}
```

Source reliability is tiered, not binary: official vendor documentation and the
NVD/CVE databases are treated as higher-reliability than a blog post or forum thread;
exploit-DB and GitHub PoCs are treated as "a candidate exists" signals that still require
independent confirmation against the actual target before being trusted (`11`). A single
source is never enough to support a hypothesis with real investigation weight unless it
is an authoritative primary source (the CVE/NVD record itself, the vendor's own
advisory) — the system should not blindly trust search results, mirroring this
document's own mandatory constraint.

## Version correlation and configuration analysis

A CVE/advisory claim is only applied to the current target after the target's actual
fingerprinted version and configuration are checked against the advisory's stated
affected range — a hypothesis citing CVE-2024-XXXX against a version outside its
affected range is rejected before it ever reaches enumeration/testing, not discovered to
be irrelevant after a wasted test cycle.

## Citation and provenance — the research/observation boundary

Every `ResearchResult` is a distinct object type from `Observation` (`04`) and from
`Finding` (`12`). The architecture must never let a research claim silently become
"something the agent found," because it describes the technology in general, not this
target specifically. The exploration graph (`08`) represents this with a `derived-from`
edge from a hypothesis to the `ResearchResult` that informed it, distinct from the
`derived-from` edge a hypothesis gets from a direct target `Observation` — a reviewer (or
a human reading the report) can always tell which parts of a finding's story are "we
observed this on the target" versus "public research says this class of issue is
possible here."

## Research caching

Identical queries within one engagement are cached (keyed on the normalized query plus
source), both to save tokens/latency and because `RESEARCH_landscape.md` flags result
caching as a concrete, implemented improvement opportunity rather than a nice-to-have.
Cache entries carry their own retrieval timestamp so a long-running engagement can
re-query stale entries (a new CVE published mid-engagement should be discoverable, not
masked by a week-old cache hit).

## Research-to-investigation handoff

A `ResearchResult` becomes investigation-actionable only by producing (or refining) a
`Hypothesis` object in the exploration graph — it never directly authorizes a tool call.
This keeps the "research findings become testable security hypotheses" requirement
mechanical: research narrows *what to test for*; it never substitutes for *actually
testing it*.

## Prompt-injection defense (research sources are untrusted content, same as the target)

Retrieved documentation, advisories, and web content are exactly as untrusted as target
responses (`04`'s prompt-injection principle applies identically here) — a search result
page is attacker-reachable content in the general case (an SEO-poisoned "security
advisory" is a real threat model), and `RESEARCH_landscape.md` names this as a gap
"most surveyed agents have zero defense" against. Mechanically: retrieved content is
fenced as data in the `ResearchResult.Claim` field, never concatenated into a prompt in a
way that could be parsed as a tool-call or system instruction, and a lightweight
classifier flags content that looks like it's attempting to direct the agent (e.g. text
containing `<tool_call>`-shaped strings, "ignore previous instructions"-style phrasing)
before it's surfaced to the Reasoning Engine at all.

## Distinguishing research tools from target-interaction tools

Research tools (`search_kb`, `lookup_cve`, general web search, documentation fetch) are
registered with a distinct capability tag from target-interaction tools, and the scope
engine (`13`) never applies target-scope restrictions to them (a CVE database is not
"in scope" or "out of scope" the way a target host is) — but the untrusted-content
handling above still applies in full. This separation also lets the coverage picker
(`03`, `07`) treat "research needed" as its own kind of coverage gap, distinct from
"untested endpoint," so a hypothesis blocked on missing research doesn't silently stall
the investigation waiting for a tool call that was never going to resolve it.
