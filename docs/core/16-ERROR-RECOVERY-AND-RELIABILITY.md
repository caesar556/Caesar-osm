# 16 — Error Recovery and Reliability

## The controlling rule

A rate-limited, aborted, timed-out, or context-overflowed run must never report
success. This is stated as its own requirement in `01` because three of the agents
surveyed in `agent/RESEARCH_landscape.md` fail exactly this way (Strix #1990 exits 0 on
rate limit, #2008 ends the scan on context overflow; PentAGI has no automated
validation that would catch an equivalent silent failure). 2.0 treats this as a CI-gated
regression test (`21`), not only a design intention.

## Failure classification and handling

| Failure | Where it's caught | Handling |
|---|---|---|
| Tool process error/timeout | `Box.Run` (existing) | Returned as descriptive `ToolResult.Out` text, recorded as a normal (non-evidence, since not `Ran`) exec; loop continues |
| Model request failure (network, malformed response) | Reasoning Engine's `Propose` call | Retried with backoff up to a configured limit; status surfaced as a `note` event; does not silently become "no proposal" |
| Context-overflow server error | `internal/loop.go`'s `overflowRE` detection (existing — matches llama-server/OpenAI/Anthropic's distinct phrasings) | Triggers `compact` (`15`), then retries the same turn — never treated as "the model declined," never ends the engagement |
| Scope violation | `scope.Check*` (existing) | Blocked result recorded with reason (`blackboard.Block`); loop continues, nothing executed |
| Sandbox setup failure (bwrap/jail unavailable) | `JailWorks()` check (existing) at engine start | Hard stop *before* any tool call is offered — the engine refuses to run unsandboxed rather than degrading silently |
| Kill switch / interrupt | `audit.Killed()` checked before each call and each model request (existing) | Engagement status set to `killed`, state saved, audit entry written — distinct status from `unsolved`/`error`, never conflated |
| Hard cap reached (calls/tokens) | `supervisor.Stop()` (existing) | Engagement status set to a cap-specific reason string, state saved — distinct from both `solved` and `error` |
| Partial/ambiguous exploitation result | `11`'s `ExploitAttempt.Outcome` | Never promoted to a Finding; hypothesis returns to `testing`/`tested_negative` with reason |

## Retries and backoff

Idempotent, read-only, non-destructive calls may retry automatically on transient
infrastructure failure (connection reset, 5xx from the target, model-server timeout)
with exponential backoff and a hard retry ceiling. Destructive-classified calls (`13`)
**never** auto-retry — a failed brute-force-adjacent or state-changing call surfaces its
failure to the model as an observation and requires a fresh, explicitly-approved
proposal to try again, rather than the engine silently re-attempting something that could
compound real-world effect (an account lockout, a duplicate state change).

## State consistency and duplicate-execution prevention

Covered in depth in `14`; restated here as a reliability property: because every
executed call is recorded *before* its result is shown to the model, and resume treats
an un-recorded call as never-having-happened rather than guessing its outcome, a crash
mid-call can produce at most one missing (never duplicated) coverage-cell test on
resume — the system's failure direction is "redo a possibly-already-tried read," never
"double-fire a destructive action."

## Degraded operation

When a dependency the engine prefers is unavailable (no reviewer model configured, no
RAG/knowledge service reachable, no Caido proxy connected), the relevant subsystem
degrades to a reduced but still-correct mode rather than failing the engagement:
findings proceed without reviewer concurrence (explicitly marked as such, `12`),
research hypotheses rely only on reachable sources, enumeration skips proxy-sourced
coverage cells. Degradation is always visible in the report and the audit log — never
silently substituted for the full-capability path without a trace.

## Graceful shutdown

On a user-requested stop (distinct from the kill switch, which is an emergency control),
the engine finishes the in-flight tool call, records its result, saves state, and exits
— it does not finish the in-flight *turn's reasoning* (i.e., it does not let the model
propose and execute additional new calls after a stop request lands), matching the
existing `Supervisor.Close()` pattern ("leaves room for one last reply after a cap:
every call is refused").

## Fault isolation

A single failed tool, one helper sub-agent crashing, or one research source being
unreachable must never terminate the whole investigation (`01`'s requirement,
restated as the implementation contract): each of those is caught at its own
component boundary (`Tool.Execute`'s error return, a helper's own goroutine, a
`ResearchResult` fetch failure) and surfaces as a recorded, reasoned failure at that
boundary, never as a panic or an unhandled error propagating up through the Agent Loop.
