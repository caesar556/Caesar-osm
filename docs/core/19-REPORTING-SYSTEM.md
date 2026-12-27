# 19 — Reporting System

## What already exists

`agent/internal/report` is a working, non-trivial reporting implementation: a `Finding`
struct carrying title, kind, CWE id, CVSS severity/score/vector, the affected
method+address, URLs, reproduction steps, impact, fix guidance, the claims that produced
it, and the proof (the specific blackboard exec that substantiated it). A `kind` table
already defines regex-based templates for a real initial set of vulnerability classes
(IDOR read/write, missing login check, reflected/stored XSS, SQL injection, command
execution, and others not read in full during this analysis) — each template supplies
its own CWE, CVSS vector, title/impact/fix prose, and reproduction-step template with
`$variable` substitution from the regex capture groups. Output formats already targeted:
Markdown (for sending), JSON, and SARIF 2.1 (for other tools). The package comment is
explicit that "All of it comes from the engine's log, none from the model" — i.e., the
*rendering* is already deterministic template expansion over structured data, which is
exactly the property this spec wants to preserve and extend.

## What 2.0 changes

The input to `report.Finding` construction changes: today a `kind`'s regex matches
against the model's free-text claim string directly. Per `12-EVIDENCE-AND-FINDINGS.md`'s
closed gap, 2.0 requires every `Finding` to be constructed from an already-`Verify`-
accepted `Verdict`, whose `Claim.Fields` were extracted (and evidence-checked) *before*
reaching the reporting layer — the `kind` templates themselves (CWE/CVSS/prose) are
unchanged; only their trigger point moves from "the model's prose, directly" to "an
accepted Verdict's structured fields."

## Report structure

```go
type Report struct {
    ExecutiveSummary string
    Scope            string   // the engagement's scope allowlist, as authorized
    Methodology      string   // stages visited, tools used, model roles/providers (17)
    AttackSurface    AttackSurfaceSummary // from 08's graph, summarized
    Findings         []Finding
    Limitations      string   // what wasn't covered and why (coverage gaps, degraded ops from 16)
    ResearchRefs     []ResearchResult // provenance, from 09/18
}
```

`Limitations` is a required section, not optional prose — an investigation that
degraded (`16`), hit a hard cap, or left coverage-matrix cells untested must say so
explicitly in the report, because a report that's silent about what it didn't check
is exactly the overclaiming this entire spec is built to prevent.

## Severity, impact, and reproduction

Severity is CVSS-derived per-finding, never inherited from "the first finding of this
CWE we saw" — `RESEARCH_landscape.md` flags exactly this bug in a competitor (Strix
#2004: "severity per finding, not inherited from the first of its CWE") as a defect to
avoid, and `report.go`'s existing per-`kind` CVSS vector already does this correctly;
2.0 keeps that property as new kinds are added. Reproduction steps are rendered from
the finding's actual proof (the real request/response, with the agent's own marker
value where one was used, e.g. `{{osm}}`), never a generic template with placeholders
left unfilled.

## Remediation recommendations and limitations

Each `kind` template's `fix` field supplies starting remediation guidance; this is
deliberately generic defensive advice (e.g. "compare the object's owner with the logged-
in user before answering, for every method on this address") rather than a claim about
the target's specific codebase, since the agent does not have (and should not assume)
source-level access unless the engagement specifically grants it (white-box mode, `21`).

## Machine-readable and human-readable output

SARIF 2.1 output is for CI/tooling integration — `agent/PLAN.md`'s own CI-mode
requirement ("don't exit success on rate-limit/abort") applies directly here:
the SARIF exporter's exit code reflects the engagement's actual `Status` (`14`), never a
hardcoded success. JSON output is the full `Report` struct for programmatic consumption
(e.g., feeding a dashboard or a ticketing-system integration). Markdown is the primary
human-facing artifact, structured as `Report`'s fields in order, and is the format a
security team can send to an engineering team without further editing of the evidence
sections.
