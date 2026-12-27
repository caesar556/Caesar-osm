# 14 — State and Resumability

## What already exists

`agent/internal/blackboard` is the existing, working source of truth: a `State` struct
(`Task`, `Scope`, `Assets`, `Attempt`, `Steps`, `Status`, `Execs`, `Findings`, `Failed`,
`Tasks`) serialized to `state.json`, saved **atomically** (temp file + rename) so a kill
mid-write never leaves a torn file — this already satisfies the "survive application
restarts" and "survive interrupted execution" requirements for the pieces of state it
covers today. A helper sub-agent's `State` holds a `parent` pointer and forwards every
write (`AddExec`, `Block`, `Find`) to the parent, so a helper's discoveries land in the
one blackboard the main engagement resumes from — there is already no "helper state"
that can be lost independently of the main engagement.

## What 2.0 adds to the schema

The attack-surface graph (`08`), the coverage matrix (`07`), and research provenance
(`09`) are new state categories the current `blackboard.State` struct does not yet carry
— they extend the same struct (and the same atomic-save discipline), they do not
introduce a second, separately-persisted state file:

```go
type State struct {
    // existing fields unchanged: Task, Scope, Assets, Attempt, Steps, Status,
    // Execs, Findings, Failed, Tasks
    AssetGraph      AttackSurfaceGraph `json:"asset_graph"`
    ExplorationGraph AttackSurfaceGraph `json:"exploration_graph"`
    Coverage        []CoverageCell     `json:"coverage"`
    Hypotheses      []Hypothesis       `json:"hypotheses"`
    Research        []ResearchResult   `json:"research"`
}
```

## What the investigation must survive

Application restarts, LLM request failures, network failures, tool crashes, context
exhaustion, and interrupted execution — all six are already partially addressed by the
existing design (atomic save after every step; the kill switch stops new work cleanly
rather than mid-call wherever possible) and are fully specified by the combination of
this document and `16-ERROR-RECOVERY-AND-RELIABILITY.md`.

## Checkpoints, resume behavior, and idempotency

Resume is **not** "replay the conversation" — it is "load `state.json`, render a
summary from it in place of chat history, and continue the turn loop" exactly as
`internal/loop.go`'s `attempt(ctx, resumed)` already does: `resumed` appends the
blackboard's rendered `Summary` to the task description instead of trusting an absent
conversation. Idempotency follows from this directly: because every executed call is
already recorded with an id before the model ever sees its result, a resumed session's
next proposed action is chosen against the *same* coverage model a crash interrupted —
it does not re-run completed coverage cells, because they're marked `tested_negative` /
`finding` / etc. in the resumed state, not re-derived from scratch.

`cmd/osm`'s existing `checkpoint.go` is the CLI-level hook for this; 2.0's addition is
ensuring the new state categories above (graph, coverage, hypotheses, research) are
included in whatever a checkpoint captures, not just `Execs`/`Findings`.

## The blackboard is the source of truth, not conversation history

This is restated here as the controlling constraint for this document specifically:
`internal/loop.go`'s `compact` function already treats the task description plus the
blackboard's rendered `Summary` as what's authoritative when history must be dropped —
2.0 extends `Summary`'s rendering to include coverage-model and attack-surface-graph
highlights (within the same token budget discipline as `15`), but the principle that
"compacting away the chat loses nothing an informed next step needs" does not change.

## Recovery

A crash or kill during a tool execution leaves that execution's result un-recorded (the
atomic-save discipline guarantees the blackboard itself is never corrupted, but a call
in flight when the process dies simply never got an `AddExec`) — on resume, the engine
does not assume that call succeeded or failed; it is treated as never having happened,
and the coverage cell it targeted remains `untested`. This is a deliberate conservative
choice: re-attempting a possibly-already-run destructive action is worse than one extra,
possibly-redundant read-only probe, so destructive-classified actions interrupted
mid-flight require explicit human confirmation before a resumed session retries them,
while read-only/independent actions resume automatically.
