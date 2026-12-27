# 20 — Observability and Logging

## What already exists

`agent/internal/audit` is a working append-only log (JSONL, 0600 permissions) recording
every command, its output hash, and the engine's decision, plus a file-based kill switch
checked before every model call and tool run, honoring `SIGINT`/`SIGTERM`. `internal/
loop.go`'s `Event` type already structures per-user-facing progress (`step`, `tool`,
`answer`, `verdict`, `user`, `note` kinds) with a `Text` renderer for the CLI, and
`cmd/osm/chat.go`'s TUI already surfaces streaming/thinking status live. This is a solid
foundation for both machine-auditable logging (the audit log) and human-readable
progress (the `Event` stream) — 2.0 widens both to the new state categories (`14`)
rather than introducing a second logging mechanism.

## Structured logs and investigation traces

Every audit-log entry already carries a `kind` (`start`, `exec`, `block`, `verdict`,
`end`) and a structured payload; 2.0 adds `kind`s for the new subsystems without
changing the log's shape: `research_query`, `hypothesis_created`, `coverage_update`,
`exploit_attempt`, `reviewer_verdict`. Because the log is append-only JSONL, adding a
new `kind` is forward-compatible with any existing tooling that reads the log and
ignores unrecognized kinds.

## Tool-execution logs, LLM-request metadata, decision logs

Tool execution is already fully logged (command/input, output hash, ran/blocked,
timing). LLM-request metadata (which role, which provider, token counts, latency) is a
new log category feeding directly into `17`'s cost/token tracking and `22`'s performance
dashboard. Decision logs are the `coverage_update`/`hypothesis_created` entries above —
every time the coverage picker (`03`, `07`) ranks candidates or the model diverges from
the top-ranked candidate, that divergence (and the model's stated reason, if any) is
logged, because "the model chose not to follow the engine's top suggestion" is itself
useful signal for later tuning the coverage picker's scoring.

## Metrics and progress reporting

Per-engagement metrics (wall-clock time, tool-call count, tokens in/out, cost,
coverage-matrix completion percentage) are computed from the audit log and blackboard
state, not tracked by a separate counter that could drift from what actually happened —
this mirrors the existing design where `report.go` derives everything "from the engine's
log, none from the model." Progress reporting to the user during a run reuses the
existing `Event` stream (`step`/`tool`/`verdict` kinds already cover most of this; a new
`coverage` kind reports "N/M coverage cells tested" progress).

## Debugging and audit trails

Because every tool execution, block, and verdict carries a timestamp, a content hash,
and (from `14`) a position in the resumable blackboard, a post-engagement debugging
session can reconstruct the exact sequence of engine decisions without needing access to
the original model's conversation — this is the direct payoff of "the blackboard, not
the chat log, is the source of truth" applied to observability specifically, not just
resumability.

## What the user must be able to see without driving every step

Per `00`'s "observable autonomy" principle: a user attached to a live engagement sees,
at minimum, which coverage gap or hypothesis the engine is currently working, the last
few tool calls and their outcomes, any pending approval requests (destructive actions
under `ask`/`auto_safe` tiers), and running totals (coverage %, findings so far, spend).
None of this requires the user to approve each step for the engine to make progress
within its configured approval tier — observability and control are deliberately
separate concerns here.
