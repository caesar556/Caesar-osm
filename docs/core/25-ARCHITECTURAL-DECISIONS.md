# 25 — Architectural Decisions

Each entry: context, problem, alternatives considered, the approach this spec takes,
rationale, trade-offs, consequences. Entries marked **CONFIRMED** are load-bearing
assumptions the rest of this spec relies on. Entries marked **OPEN — NEEDS APPROVAL**
are flagged exactly where they occur in the numbered docs above; this log collects them
so they aren't missed.

---

### ADR-1 — Generalize the existing CTF evidence gate rather than build a second one *(CONFIRMED)*

**Context**: `internal/evidence` is a proven, tested "no proof, no finding" mechanism,
but shaped specifically for CTF flag strings. `internal/report` independently extracts
structured fields from model prose via regex, with no formal evidence requirement.

**Problem**: Without reconciliation, bug-bounty-style findings have no equivalent of the
flag gate's guarantee — a plausible-sounding but unverified claim could become a
`Finding`.

**Alternatives considered**: (a) build a wholly separate evidence system for structured
findings; (b) require `report.go`'s regex to match only already-gated text (chosen); (c)
drop the flag-specific gate and unify on a generic string-match-anywhere check.

**Approach**: (b) — widen `evidence.Check`'s mechanism (does a real, in-scope,
`Ran: true` Output contain this, and was it not merely typed into a matching Input) to
operate on generalized `Claim`/`KindTemplate` fields, and require `report.Finding`
construction to consume only accepted `Verdict`s (`12`, `19`).

**Rationale**: Reuses a mechanism already proven correct on a hard case (CTF flags,
including adversarial "model typed it itself" attempts) rather than re-deriving trust
from scratch for a harder case (open-ended web findings).

**Trade-offs**: Requires migrating every existing `report.kind` template to also declare
which fields must be evidence-backed, which is real migration work, not free.

**Consequences**: This is Phase A in `23` and is a release-blocking prerequisite for
every later phase that reports findings.

---

### ADR-2 — `internal/graph` (rendering) and the new Attack-Surface Graph (semantics) are different components *(CONFIRMED)*

**Context**: `internal/graph`'s own package comment states it is purely a presentation
layer over a separate C++ layout/rendering engine (`agent/dashbaord/engine`), fed by a
file `internal/recon` writes; it explicitly says "Recon neither needs nor knows it."

**Problem**: The project brief's "attack-surface graph" (asset + exploration graphs,
queryable by the reasoning engine and reviewer) sounds like the same thing as
`internal/graph`, but is not — conflating them would mean building query/reasoning
dependencies on a visualization pipeline, or under-speccing the visualization's actual
data source.

**Approach**: Treat them as two components with a feed relationship: the new
`AttackSurfaceGraph` (`08`) is the semantic, queryable structure; `internal/graph`
remains the renderer, fed from the new structure (directly, or still via
`internal/recon`'s existing file format — this specific wiring is ADR-4, below, an open
decision).

**Consequences**: Prevents a predictable, costly mid-implementation surprise where
"the graph" turns out to mean two different things to two different people reading
this spec.

---

### ADR-3 — Keep Python as external services, never embed it in the Go engine *(CONFIRMED, inherited)*

**Context**: `agent/PLAN.md` already made and justified this decision (RAG, the CTF
eval oracle, and training stay as HTTP/subprocess services the Go engine calls).

**Approach**: 2.0's new research-source adapters (`09`, `18`) and any future training/
fine-tuning pipeline (`01`'s "future capabilities") follow the identical pattern — new
Python-shaped capability work is a service behind an adapter interface, never an
embedded interpreter inside the Go process.

**Rationale**: One static Go binary for the engine; Python's ecosystem strengths
(embeddings, ML training) used where they're actually needed, without a two-language
build/deploy story for the core engine.

---

### ADR-4 — OPEN — NEEDS APPROVAL: how the Attack-Surface Graph feeds the existing visualization engine

**Context**: `internal/graph` currently reads a file `internal/recon` writes. The new
`AttackSurfaceGraph` (`08`, built in Phase C of `23`) is a richer structure.

**Options**: (a) `AttackSurfaceGraph` writes the same file format `internal/recon`
writes today, keeping the C++ engine and its wire protocol completely unchanged; (b)
extend the Unix-socket binary protocol (`kindEvents`/`kindMark`/etc. in `internal/
graph`) with new message kinds carrying graph-native data; (c) have the C++ engine read
the new graph structure directly instead of through `internal/recon`'s file.

**Recommendation**: (a) for the first implementation (lowest risk, the rendering engine
and its three-way-sanitized CI job are untouched), revisit (b) only if the richer
graph's query shape genuinely can't be expressed in the existing file format. This is
recorded as open rather than decided because it depends on inspecting the C++ engine's
actual wire format and the dashboard's rendering capabilities in more depth than this
analysis pass covered.

---

### ADR-5 — OPEN — NEEDS APPROVAL: Metasploit integration transport

**Context**: `11`'s Path B requires module discovery, metadata analysis, and execution
against Metasploit. No existing adapter was found in `agent/internal/tools` during this
analysis.

**Options**: (a) Metasploit RPC API (`msfrpcd`) over the network, wrapped as a
`SourceAdapter`-shaped Go client; (b) drive `msfconsole` as a subprocess inside the
existing `Box` sandbox, parsing its text output (more fragile, but reuses the existing
sandboxing path with zero new infrastructure).

**Recommendation**: (a), because it gives structured module metadata without text
parsing, but this requires confirming `msfrpcd`'s availability/licensing posture in the
target deployment environment before committing — flagged open rather than decided.

---

### ADR-6 — OPEN — NEEDS APPROVAL: reviewer-role cost/latency budget

**Context**: `04`'s reviewer role re-checks every claim before it becomes a finding,
which is an additional LLM call per claim.

**Options**: (a) reviewer fires on every claim (highest confidence, highest cost); (b)
reviewer fires on a sampled fraction plus every claim above a severity threshold; (c)
reviewer fires only when executor confidence is below a threshold.

**Recommendation**: (a) for the initial implementation, since false-positive rate is
explicitly the headline metric this whole project is trying to win on, with (b)
available as a configuration option once real cost data from `22`'s benchmarking exists
to justify the trade-off — not decided here because it's a data-driven call this spec
can't make without that data.

---

## Confirmed vs. recommendation-only, restated

ADRs 1–3 are confirmed design the rest of this spec depends on. ADRs 4–6 are explicitly
open — this spec names the trade-offs and gives a recommendation, per the governing
instruction not to silently assume an answer where one can't be established confidently,
but implementation should not proceed on them without an explicit decision from the
project's maintainers.
