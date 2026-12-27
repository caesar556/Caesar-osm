# 02 — Agent Architecture

See `architecture/SYSTEM-DIAGRAMS.md` for the full component diagram this document
specifies. This document defines what each component owns, what it exposes, and what it
is forbidden from doing.

## Major components

| Component | Go package (existing / target) | Owns |
|---|---|---|
| **Reasoning Engine** | `internal/model` (client) + new `internal/reason` (planner/executor/reviewer orchestration) | Turning state + objective into the next proposed action(s) or claim(s). Never touches the target. |
| **Agent Loop** | `internal/loop` (exists) | The turn cycle: send context → get proposal → validate → execute → record → decide whether to continue. Owns no target-facing logic itself — it is the conductor. |
| **Tool Registry + Executor** | `internal/tools` (exists, 49 files) | Tool metadata, schema, invocation, sandboxing (`Box`/bubblewrap jail, `netjail.go`), output normalization. The only component permitted to touch the target. |
| **Scope Engine** | `internal/scope` (exists) | Resolving every host a call would contact and checking it against the allowlist, in code, before execution. |
| **Blackboard** | `internal/blackboard` (exists) | Persistent investigation state: executions, findings, failures, tasks. Source of truth; outlives the chat context. |
| **Evidence Gate** | `internal/evidence` (exists, CTF-scoped today; generalized in `12`) | "No proof, no finding." Accepts or rejects every claim against the blackboard's recorded observations. |
| **Attack-Surface Graph** | new `internal/attacksurface` (builds on `internal/recon`, `internal/graph`) | The asset graph (shared across the engagement) and exploration graph (per investigation thread), queried by the reasoning engine and the reviewer. |
| **Research Intelligence** | new `internal/research` (builds on `internal/tools/knowledge.go`) | Search, retrieval, source evaluation, and hypothesis derivation from external sources (CVE/NVD, advisories, docs). |
| **Exploitation Engine** | new `internal/exploit` (builds on `internal/tools/{inject,prove,accounts}.go`, Metasploit adapter) | Exploit-path selection (existing PoC / Metasploit / LLM-authored / custom test), execution, and result interpretation. |
| **Supervisor** | `internal/supervisor` (exists) | Repeat/no-progress/degenerate-output detection, hard call/token caps. Scaffolding around the loop, not a decision-maker. |
| **Audit Log** | `internal/audit` (exists) | Append-only record of every execution, decision, and kill-switch state. |
| **Reporting** | `internal/report` (exists, CWE/CVSS-templated) | Rendering accepted findings to Markdown/JSON/SARIF. Reads only from the blackboard + evidence gate output, never from the model directly. |
| **Model-Provider Gateway** | `internal/model` (exists, single-provider today) + new abstraction (`17`) | Talking to whichever LLM backs planner/executor/reviewer; isolates the rest of the system from provider differences. |
| **Config / Workspace** | `internal/config` (exists) | Engagement-scoped settings, provider credentials, per-target workspace state. |
| **Hooks** | `internal/hooks` (exists) | User-supplied before/after scripts around tool calls — explicitly unjailed, explicitly the user's own code. |

## Responsibilities and boundaries

**The Reasoning Engine never executes.** It receives a rendered blackboard summary and a
tool/action schema, and returns either a tool call proposal or a claim. It cannot read a
file, send a packet, or write a report. This is enforced structurally: the model's output
channel is JSON tool-call syntax (or the `TextCalls` fallback parser for models that emit
it as text), and the Agent Loop is the only consumer of that channel that can reach the
Tool Executor.

**The Tool Executor never decides.** It receives a fully-specified call, scope-checks it,
classifies it (read-only / independent / destructive — `agent/internal/tools.go`'s
`ReadOnly`/`Independent`/`Guesses` functions already do this for the current tool set),
runs it inside the `Box` sandbox, and returns a result with an execution id. It has no
opinion about whether the call was a good idea.

**The Scope Engine is advisory at the text layer, enforced at the network layer.** This
mirrors the existing design explicitly documented in `agent/internal/scope/scope.go`'s
package comment: text-based host resolution catches the call *before* it runs and gives
the model an early, specific reason; the network namespace firewall (`netjail.go`) is
what actually prevents an out-of-scope packet from leaving, because hosts hidden in
variables or an unrecognized tool's own argument parsing can defeat a text-level check.
2.0 keeps both layers — removing either one re-introduces a class of bug the current
scope engine's own documentation calls out by name.

**The Blackboard is never bypassed.** Every tool execution, regardless of which
subsystem initiated it (recon, enumeration, exploitation, a helper sub-agent), is
recorded through one `AddExec`-shaped call before its output reaches the model. This is
what lets the evidence gate, the reporting system, and a resumed session all agree on
what actually happened.

**The Evidence Gate is the only path to "finding."** `internal/report`'s structured
`Finding` type must be constructed only from accepted `evidence.Verdict`s, not derived
independently from the model's prose. (Today's code has these two systems adjacent but
not formally chained — `12-EVIDENCE-AND-FINDINGS.md` closes that gap as a 2.0
requirement, not an existing guarantee.)

## Interfaces (illustrative — architecture-level, not final APIs)

```go
// Reasoning Engine's view of the world: everything it needs to propose a next step,
// and nothing it can use to act directly.
type Observation struct {
    ID              string // blackboard exec id ("e42"); the model may cite, never invent
    InvestigationID string
    Tool            string
    Input           string
    Output          string // only populated if the call actually ran against the target
    Ran             bool
    Time            time.Time
}

type Proposal struct {
    Kind  string // "tool_call" | "claim" | "stop"
    Call  *ToolCall
    Claim *ClaimProposal
}

type ReasoningEngine interface {
    // Propose asks the model for the next step given the rendered state. It never
    // sees raw target content the engine hasn't already recorded as an Observation.
    Propose(ctx context.Context, state StateView) (Proposal, error)
}

// Tool Executor's contract: it is handed a fully-specified call, never a free-form
// instruction, and it is the only component with a path to the target.
type Tool interface {
    Definition() ToolDefinition
    Classify(input string) Classification // ReadOnly / Independent / Destructive
    Execute(ctx context.Context, input ToolInput) (ToolResult, error)
}

type ToolResult struct {
    Out     string
    Ran     bool // false => blocked/refused; never counted as evidence
    Blocked string
    ExecID  string // set by the engine after recording, not by the tool
}
```

## Communication patterns

- **Reasoning Engine ↔ Agent Loop**: request/response, one proposal per turn. No direct
  channel to any other component.
- **Agent Loop ↔ Tool Executor**: synchronous for a single call, fan-out/fan-in
  (goroutine pool + `sync.WaitGroup`, as `internal/loop.runBatch` already does) for
  independent parallel calls.
- **Tool Executor ↔ Scope Engine**: synchronous pre-check, in the same call path, not a
  side channel — a call that isn't checked is a call that can reach the target.
- **Everything ↔ Blackboard**: write-through, synchronous, mutex-guarded (the existing
  `blackboard.State.mu` pattern extends to any new recorded fact type).
- **Agent Loop ↔ Evidence Gate**: invoked whenever the model proposes a claim (a
  prospective finding or a final answer), not only at investigation end.
- **Everything ↔ Audit Log**: fire-and-forget append, never load-bearing for control
  flow (the audit log records truth, it does not gate it — the kill switch is the one
  exception, checked synchronously before each call and each model request).

## Data ownership

| Data | Owner | Readers |
|---|---|---|
| Scope definition | Scope Engine (parsed once per engagement) | Tool Executor, generated-script checker |
| Execution history, findings, failures, tasks | Blackboard | Evidence Gate, Reasoning Engine (via rendered summary), Reporting |
| Asset graph / exploration graph | Attack-Surface Graph | Reasoning Engine, Reviewer, Reporting |
| Research findings + provenance | Research Intelligence | Vulnerability Investigation, Reasoning Engine |
| Credentials, API keys | Config/Workspace | Tool Executor only (injected at execution time, never placed in model-visible context unmasked) |

## Execution boundaries

A single investigation runs as one `Engine` (the existing `internal/loop.Engine` shape)
plus zero or more helper sub-engines ("crew," `agent/internal/loop.go`'s existing
`helper` concept) that share the parent's blackboard but keep their own conversation
context. Helpers are bounded by the same scope, the same kill switch, and the same audit
log as their parent — there is no privilege escalation path through delegation.

## Event flow and error propagation

Tool execution errors, scope violations, and sandbox failures are not exceptions that
unwind the loop — they are typed results (`ToolResult.Blocked`, a non-nil `error` from
`Execute`) that the loop records and feeds back to the model as an observation, exactly
like a successful result. Only three things stop an investigation outright: the kill
switch, a hard supervisor cap (call/token budget), and `ctx` cancellation. Everything
else is recoverable state, per `16-ERROR-RECOVERY-AND-RELIABILITY.md`.

## Component lifecycle

1. **Engagement init**: parse scope, create or load blackboard, open audit log.
2. **Per-turn**: Reasoning Engine proposes → Agent Loop validates shape → Tool Executor
   (scope-checked, sandboxed) or Evidence Gate (for claims) → Blackboard records →
   Supervisor applies nudges/caps → next turn or stop.
3. **Engagement end**: final evidence pass on any outstanding claims, Reporting renders
   from the blackboard, state is saved, audit log is closed (not deleted).
4. **Resume**: Blackboard loads from disk, Reasoning Engine receives a rendered summary
   in place of conversation history, execution ids continue monotonically.

Each numbered document from `03` onward elaborates exactly one of these components or
cross-cutting concerns in depth.
