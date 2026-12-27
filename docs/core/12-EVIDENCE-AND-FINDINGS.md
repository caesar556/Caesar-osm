# 12 — Evidence and Findings

## Core principle: No Proof, No Finding

This is already real, working code in `agent/internal/evidence`, not aspirational
language. `Check`/`VerifyFlags` accept a claim only if some recorded `Observation`'s
output contains it *and* that same claim wasn't merely typed into the input of that same
call (the "typed" vs. "found" distinction — an `echo FLAG{x}` that then prints `FLAG{x}`
is not evidence of anything). Rejected claims are returned with a `Reason`, never
silently dropped, and the engine (`internal/loop.go`'s `record`/`Gate`) persists both
accepted and rejected verdicts to the blackboard.

## The gap 2.0 must close

Today's `evidence.Verdict` and `Check` are **CTF-flag-shaped**: they verify that a
specific string (a flag) appears in tool output. `internal/report.go`'s `Finding` type is
a **separate, richer structure** — CWE id, CVSS vector/score, severity, a kind-specific
regex that extracts fields like `who`/`whose`/`method`/`url` out of a natural-language
claim string the model wrote (e.g. matching `^IDOR: (?P<who>\S+) can read (?P<whose>\S
+)'s private data at (?P<method>GET) (?P<url>\S+)`). **These two systems are not
formally chained today**: `report.go` extracts structured fields from the model's prose
via regex, but nothing in the current code requires that prose to have first passed
through `evidence.Check` the way a CTF flag must. This is the single most important
architectural seam this spec identifies (see `25-ARCHITECTURAL-DECISIONS.md` for the
decision record) — closing it is what makes "No Proof, No Finding" actually hold for
bug-bounty-style findings, not just CTF flags.

## The generalized evidence gate

```go
// Claim generalizes evidence.Verdict beyond flag strings: any assertion the model
// wants to make, of a kind the report system knows how to template.
type Claim struct {
    Kind       string            // matches a report.kind id: "idor-read", "xss-reflected", ...
    Statement  string            // the model's natural-language assertion
    Fields     map[string]string // extracted per-kind (who/whose/method/url/...)
    ExecIDs    []string          // every Observation the model asserts supports this
}

type Verdict struct {
    Claim   Claim
    OK      bool
    ProofID string // the single Observation that actually substantiates it
    Reason  string // always set when !OK; often set (provenance) when OK too
}

// Verify is Check generalized: every field the kind's template requires must be
// independently traceable to a recorded, in-scope, "ran=true" Observation — not merely
// present somewhere in the model's prose, and not present only in an Observation whose
// Input (not Output) the model itself supplied the matching value into.
func Verify(c Claim, obs []Observation, kindDef KindTemplate) Verdict
```

The mechanism is the same shape as today's flag check — "does a real, logged,
in-scope Output contain this, and did the model avoid simply typing it into the matching
Input" — generalized from one hardcoded string format (`PREFIX{...}`) to any
`KindTemplate`'s required fields. This is deliberately conservative: rather than
inventing a new trust model for bug-bounty findings, 2.0 reuses the CTF evidence gate's
proven mechanism and widens its input shape.

## Observation models and provenance

Every `Observation` the gate can check against already carries (`02`, and existing
`blackboard.Exec`): an id, the tool, the input, the output, a sha256 of the output, and
whether it actually ran against the target (`Ran`) — a call that was blocked or refused
never counts as evidence, exactly as `blackboard.Obs()` already implements (`Ran: false`
→ output withheld from the evidence view entirely).

## Claim statuses: observed facts vs. hypotheses vs. findings

The exploration graph (`08`) already distinguishes `fact` / `hypothesis` / `finding`
node kinds; this document fixes what promotes a node between them:

| From | To | Requires |
|---|---|---|
| Observation (fact) | Hypothesis | Model's interpretation, recorded with sources (`09`, `10`) |
| Hypothesis | (tested, still hypothesis) | A test ran; `RequiredProof` not yet observed |
| Hypothesis | Finding | `Verify` returns `OK: true` against a `Ran: true` Observation, AND (where the reviewer role is active) the Reviewer concurs |
| Finding | Rejected | `Verify` returns `OK: false` — recorded with `Reason`, never deleted |

Reproducibility is structural, not aspirational: because a Finding's `ProofID` points at
a specific, hash-recorded `Exec`, "reproduce this finding" literally means "re-run this
exact input against this asset and confirm the same class of output" — the report (`19`)
includes the proof `Exec`'s input verbatim for this reason.

## Confidence levels

A Finding does not get a single opaque confidence number; it inherits the three-part
basis this spec already requires: prerequisite-match strength (`10`), directness of the
required-proof observation (`10`, `11`), and reviewer concurrence status (`04`). A
Finding reached without reviewer concurrence (reviewer role disabled, or reviewer
unavailable) is marked as such in the report — confidence provenance is never erased by
rendering a report.
