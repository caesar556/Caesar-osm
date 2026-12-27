# 04 — LLM Reasoning Engine

## Role split: planner / executor / reviewer

`agent/PLAN.md` already settles this as a hybrid-model decision: a frontier model (or a
larger local model) as planner and finding-reviewer, a small/fast local model as
executor for the bulk of tool-calling steps. 2.0 formalizes this as three roles behind
one interface (`17-LLM-PROVIDER-ABSTRACTION.md`), independently assignable to any model:

- **Planner**: turns an objective and the current coverage model into ranked
  candidate next-steps or a task tree. Runs relatively rarely (on re-planning triggers,
  not every turn).
- **Executor**: carries out one selected step with tools — the per-turn `Propose` call
  in `02-AGENT-ARCHITECTURE.md`'s interface. This is the model that must emit a trained,
  consistent tool-call format (`05`), including the smallest/fastest model in the
  gateway.
- **Reviewer**: independently evaluates a proposed claim against the blackboard before
  it is allowed to reach the Evidence Gate (or, cheaply, re-checks a sampled fraction of
  accepted findings). Disagreement between executor and reviewer is an auto-reject or
  re-test, never a silent pass-through — this is the "dual-model check" from
  `agent/RESEARCH_landscape.md`'s lessons, and it is cheap because it only fires on
  claims, not on every tool call.

## What the Reasoning Engine is handed, and what it is never handed

It receives: the engagement objective, a token-budgeted rendered summary of the
blackboard (`14`, `15`), the ranked coverage-gap/hypothesis candidates from the planner
layer, and the tool/claim schema it may use. It is never handed: raw unredacted
credentials, the scope allowlist's internal representation (only "in scope" / "out of
scope" results on specific checks it already attempted), or tool output that hasn't
passed through the engine's recording step — there is no path from "the engine ran a
command" to "the model sees the output" that skips the blackboard.

## Observation interpretation and hypothesis generation

An **Observation** (`02`'s struct) is a fact: a command ran, here's what came back. A
**Hypothesis** is the model's interpretation: "this looks like it might be SQL-
injectable because the response timing changed under a boolean-true/false payload pair."
The architecture keeps these as distinct, differently-confident objects in the
blackboard — a hypothesis is never silently promoted to a finding by the model simply
restating it confidently. Promotion only happens through the Evidence Gate (`12`), which
is mechanical, not persuadable.

## Tool selection and action planning

Tool selection is constrained by the coverage picker's candidate list (`03`, `08`) plus
the tool registry's schema (`05`) — the model picks from what's offered, it does not
invent tool names or argument shapes, and the registry only offers tools applicable to
the current asset's fingerprinted technology (don't put every nuclei template and every
SQL dialect's playbook in every prompt; `agent/PLAN.md`'s "token economy" principle and
the "expose only the tools a task needs" lesson from `RESEARCH_landscape.md`/the
architecture review both apply directly here).

## Preventing the known failure modes, by mechanism, not instruction

| Failure mode | Mechanism that prevents it |
|---|---|
| **Inventing tool results** ("soliloquizing") | The model may only *cite* an execution id in its reasoning; it has no channel to assert new tool output. Every Observation the model sees was written by the Tool Executor, never by the model's own prior turn. |
| **Inventing evidence / findings** | The Evidence Gate (`12`) mechanically checks every claim against recorded Observations; a claim with no matching, non-self-typed Observation is rejected with a reason, not accepted on the model's say-so. |
| **Assuming vulnerabilities without verification** | A Hypothesis cannot become a Finding without passing through Validation + the Evidence Gate (`03`, `12`); "plausible" and "proven" are different blackboard object types. |
| **Repeating unsuccessful actions indefinitely** | The Supervisor's repeat/near-duplicate/degenerate-output detection (`agent/internal/supervisor`, already implemented) blocks a near-identical call and nudges toward a different approach; hard call/token caps are a backstop. |
| **Losing track of investigation objectives** | The objective and the current coverage-gap/hypothesis ranking are re-injected every turn from the blackboard, not carried only in a conversation history that can be compacted away. |
| **Making decisions based on stale observations** | Every Observation carries a timestamp and execution id; the context-construction layer (`15`) prioritizes recency and flags when a fact underlying a current hypothesis predates a scope or asset change. |

## Structured interaction protocol

The protocol between Reasoning Engine and Agent Loop is exactly two message shapes in
each direction:

```go
// Engine -> Model, every turn.
type Context struct {
    Objective      string
    StateSummary   string          // blackboard.Summary()-equivalent, token-budgeted
    Candidates     []CoverageGap   // ranked, from the coverage picker
    AvailableTools json.RawMessage // schema, scoped to current asset's fingerprint
    Inbox          []string        // user messages since last turn, if any
}

// Model -> Engine, every turn: exactly one of these.
type Proposal struct {
    ToolCalls []ToolCall // may be >1 for an explicitly independent/parallel batch
    Claim     *Claim     // a prospective finding or final answer
    Stop      *StopReason
}
```

No other channel exists. A model that wants to "just explain its reasoning" does so in
free text accompanying one of the above, which the engine logs but never acts on as
if it were a tool result or a verdict.

## Confidence, retries, and model failures

Every Hypothesis and every rejected Claim carries a reason string, not just a boolean.
Retry policy on a model request failure (timeout, malformed tool call, context-overflow
error from the server) is handled by `16-ERROR-RECOVERY-AND-RELIABILITY.md`'s policy —
the Reasoning Engine interface itself is oblivious to transport retries; from its
contract's point of view, `Propose` either returns a valid `Proposal` or an error the
loop handles.

## Token management

Context construction, compaction, and the clear-old-output strategy are specified fully
in `15-MODEL-CONTEXT-MANAGEMENT.md`; this document only fixes the constraint the
Reasoning Engine must honor: it must be able to operate correctly having seen only the
*current* rendered `Context`, because a resumed or compacted session hands it exactly
that and nothing more. Any reasoning strategy that silently depends on "I remember what
I said three hundred tokens ago, even though it's been cleared" is a bug in the
reasoning strategy, not something the context layer should work around.

## Provider independence

This document deliberately says nothing about which model is reasoning. See
`17-LLM-PROVIDER-ABSTRACTION.md` for the interface that makes planner/executor/reviewer
each swappable, including between a local llama.cpp-served model (today's
`internal/model` client) and a hosted frontier API.
