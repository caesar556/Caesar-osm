# 15 — Model Context Management

## What already exists

`agent/internal/loop.go` already implements a working, tested context-management
strategy, not a placeholder `fit()` call (which `agent/PLAN.md` explicitly names as the
thing being replaced): a constant token budget (`clearAt` = 32000 tokens or half the
model's context window, whichever triggers first), a policy of clearing all but the
newest `keepOutputs` (4) tool outputs down to a short head (`clearHead` = 200 chars) plus
any lines matching "who can read what" patterns (`gist`'s `sweepRE`/`provenRE`
extraction), and a `compact` function that replaces old history entirely with the task
description plus the blackboard's rendered `Summary` when needed, while always
preserving the system identity line and the latest assistant turn if requested.
`clearOld` is careful about *when* it cuts: it only cuts when doing so frees at least as
many characters as are needed, because every cut changes the prompt's prefix and
invalidates a model server's prompt cache — this is already token-economy-aware in the
way `agent/PLAN.md`'s "token economy" section demands.

## What stays unchanged for 2.0

This mechanism does not need replacing — it needs its inputs widened to the new state
categories (`14`) and formalized as the component contract other subsystems depend on:

```go
type ContextBudget struct {
    MaxPromptTokens int
    ReplyRoom       int // tokens reserved for the model's response
    SummaryChars    int // blackboard.Summary()'s budget when it replaces history
}

type ContextBuilder interface {
    // Render produces exactly what the Reasoning Engine sees this turn (04's Context
    // struct) from the current blackboard state, within budget, prioritizing recency
    // and the current coverage-picker candidates over exhaustive history.
    Render(state State, budget ContextBudget) (Context, error)
}
```

## Context construction and prioritization

Priority order when truncating, highest first: (1) the engagement objective and current
scope, (2) the coverage picker's ranked candidates for this turn (`03`, `07`, `08`), (3)
the newest few full tool outputs, (4) a rendered summary of older executions/findings/
failures (the existing `Summary` shape), (5) attack-surface-graph highlights relevant to
the current candidates — never the whole graph. This ordering exists so that truncation
under token pressure degrades toward "the model still knows what to do next" rather than
toward "the model has lots of old detail but no clear next step," which is the inverse
of what a long investigation needs.

## Context compression and information preservation

`gist`'s pattern-preserving extraction (keep the start of a cleared output plus any lines
matching known-useful patterns) is the existing mechanism for "don't lose critical
information when compacting" — 2.0 extends the pattern set rather than changing the
mechanism, and anything compressed out of the live prompt remains fully available in
`state.json` and the audit log (`14`) for the Reviewer role or a resumed session to query
on demand, never truly discarded.

## Context refresh and long-running investigations

A long engagement's token efficiency must not degrade with investigation length —
this is the measurable requirement from `01`. Because the rendered `Context` is built
fresh each turn from current state (not accumulated chat history), a 500-step
investigation and a 5-step one get structurally the same shape of prompt, differing only
in which coverage candidates and which summary lines are current — this is the direct
payoff of treating the blackboard, not the conversation, as the source of truth (`14`).

## Model-specific context limits

`ContextBudget.MaxPromptTokens` is set per the active model (via the provider
abstraction, `17`) and re-evaluated on a planner/executor/reviewer model swap — a
context budget tuned for a 128k-context frontier model must shrink correctly when the
executor role swaps to a smaller local model mid-engagement, which is why this is a
parameter to `Render`, not a compile-time constant.

## Investigating complex targets over long sessions without losing critical information

The combination above — priority-ordered rendering, pattern-preserving compression, full
detail retained in durable state, and coverage/graph state (not just chat) carrying the
"what have I learned so far" burden — is what the brief's "long sessions without losing
critical information" requirement decomposes into. No single mechanism here is new;
2.0's contribution is formalizing `ContextBuilder` as the seam other subsystems (notably
`08`'s graph and `07`'s coverage matrix) must render *through*, rather than each
subsystem inventing its own ad hoc way of telling the model what it knows.
