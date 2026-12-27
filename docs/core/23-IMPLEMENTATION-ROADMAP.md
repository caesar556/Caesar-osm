# 23 — Implementation Roadmap

> **Status note (2026-12-27):** this roadmap predates the current `modules/` layout.
> Its phases describe integration and acceptance goals, not a claim that the named
> packages do not exist. Check the current call paths and `CORE-CMD-AUDIT.md` before
> treating a phase as open or complete.

This roadmap assumes the baseline in `README.md` is accurate: the engine skeleton, CTF
capability, and several bug-bounty-path tool adapters already exist. Phases below are
framed as *closing specific gaps this spec identified*, not as a from-zero build —
re-litigating already-working, already-tested code (the scope engine, the evidence
gate's core mechanism, the sandbox, the blackboard, the supervisor) wastes the exact
"correctness first" investment `agent/PLAN.md` already made.

## Phase A — Close the evidence/reporting seam (prerequisite for everything claiming "finding")

- **Objective**: make `12-EVIDENCE-AND-FINDINGS.md`'s generalized `Claim`/`Verify`
  real, and chain `internal/report`'s `kind` templates to consume only accepted
  `Verdict`s.
- **Dependencies**: none beyond existing `internal/evidence`, `internal/report`.
- **Components**: `internal/evidence` (generalize beyond flag strings), new glue between
  `evidence.Verify` and `report.Finding` construction.
- **Deliverables**: generalized evidence gate; report construction only from accepted
  verdicts; migration of existing `kind` regex templates to also define their
  `KindTemplate` evidence requirements.
- **Technical tasks**: define `Claim`/`KindTemplate`/generalized `Verdict`; add a
  `Verify` test suite mirroring `evidence_test.go`'s style including adversarial
  "claim typed into input" cases per kind.
- **Risks**: a `kind` template whose regex can match text that was never actually
  evidence-checked is a silent false-positive risk if this phase is skipped or rushed —
  treat it as blocking, not optional polish.
- **Tests**: unit tests per kind; one CI eval case asserting a crafted false claim is
  rejected.
- **Completion criteria**: every `report.Finding` constructed in the codebase traces to
  an accepted `Verdict`; no code path constructs a `Finding` from a raw model string.

## Phase B — Coverage matrix and dynamic lifecycle

- **Objective**: implement `03`/`07`'s coverage-picker-driven planning layer on top of
  the existing `internal/loop` turn cycle.
- **Dependencies**: Phase A (findings must be trustworthy before "more coverage" is
  worth building toward).
- **Components**: new `internal/coverage`, integration points in `internal/loop` and
  `internal/recon`.
- **Deliverables**: `CoverageCell`/`CoverageModel` implementation; coverage-aware
  `Context` rendering (`15`); a dynamic-lifecycle eval scenario (asset with multiple
  candidate cells, agent must prioritize sensibly).
- **Risks**: a naive ranking function can reproduce the "over-long planning" failure
  mode in a new form if it's not itself kept simple and inspectable — prefer an
  explainable scoring function (ported from `recon/rules.go`'s approach) over a learned
  one for the initial version.
- **Completion criteria**: an engagement with a non-trivial coverage set visibly skips,
  revisits, and reprioritizes without human intervention, and the model's reasoning for
  any divergence from the top-ranked candidate is logged (`20`).

## Phase C — Attack-surface graph

- **Objective**: build `08`'s queryable asset/exploration graph on top of existing
  `internal/recon` data and reconcile its relationship with `internal/graph`'s
  rendering engine per `25`'s decision record.
- **Dependencies**: Phase B (coverage model is a natural consumer/producer of graph
  state).
- **Deliverables**: `AttackSurfaceGraph` implementation; `internal/graph`'s C++ renderer
  fed from it (decide: directly, or still via `internal/recon`'s existing file-based
  feed — recorded as an open decision in `25` until implemented).
- **Completion criteria**: a bounded graph query ("untested endpoints under asset X")
  returns correct results against a fixture engagement; the rendering engine still
  displays a live investigation correctly.

## Phase D — Research intelligence and provenance

- **Objective**: `09`/`18`'s source-adapter layer, hypothesis derivation, and
  prompt-injection defenses for retrieved content.
- **Dependencies**: Phase C (hypotheses reference asset-graph nodes).
- **Deliverables**: `SourceAdapter` implementations beyond the existing RAG/CVE lookup;
  injection-content classifier; research caching.
- **Risks**: an injection classifier with a high false-negative rate is worse than none
  if it creates false confidence — treat its own false-negative rate as an eval metric
  from day one, not an afterthought.

## Phase E — Vulnerability investigation and reviewer role

- **Objective**: `10`'s hypothesis lifecycle, `04`'s reviewer-model dual-check.
- **Dependencies**: Phases A–D (evidence, coverage, graph, and research all feed this).
- **Deliverables**: `Hypothesis` lifecycle implementation; reviewer-role wiring in the
  provider gateway (`17`); false-positive-rate eval metric tracked per `21`.

## Phase F — Exploitation engine

- **Objective**: `11`'s four exploit paths behind the shared `ExploitPath` interface,
  with independent effect-validation as a hard gate.
- **Dependencies**: Phase E (a hypothesis must already be `plausible` with checked
  prerequisites before this phase's paths are invoked).
- **Deliverables**: existing-PoC and Metasploit adapters; LLM-authored/custom-test
  paths; per-path prerequisite and sandboxing tests; destructive-action approval-tier
  enforcement tests.
- **Risks**: this phase has the highest safety surface in the whole spec — no path ships
  without its adversarial sandbox-escape and scope-bypass test (`21`) passing first.

## Phase G — Reporting, observability, performance hardening

- **Objective**: extend `19`/`20`/`22` to the new subsystems; finalize SARIF/JSON/
  Markdown output for the generalized finding set; performance benchmarks per
  completed phase above.

## Ordering note

Prioritize a working, trustworthy loop (Phase A) before expanding what the loop can
claim to find (Phases B–F) — this is the project's own stated principle
("Prioritize a working autonomous agent loop before implementing every security
capability") applied to a codebase that already has a working loop for CTF: the
priority here is trustworthiness of *claims*, then breadth of *coverage*, then
*offensive capability*, in that order.
