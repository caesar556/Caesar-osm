# 05 — Tool Execution System

## What already exists

`agent/internal/tools` (49 files) is the largest existing package and already implements
most of this document's requirements for its current tool set (`run_shell`,
`http_request`, plus recon/caido/nuclei/crawl/inject/prove/accounts/mcp-bridge/skills/
knowledge adapters):

- A uniform execution path through `Box.Run`, which wraps every call in a bubblewrap
  jail (`--ro-bind` the host read-only except the working dir and a private home,
  `--unshare-net` unless the job needs network, hidden paths for `~/.osm`, SSH agent
  sockets, and other secrets, an empty starting environment, an 8 MiB output cap via
  `Capped`).
- A tool-call parser fallback (`TextCalls`/`StripCalls`) for models whose server doesn't
  parse structured tool calls, covering both Qwen3 `<tool_call>{json}</tool_call>` and
  Qwen4 `<tool_call><function=...><parameter=...>` shapes.
- Call classification (`ReadOnly`, `Independent`, `Guesses`) used today to decide
  auto-approval and safe parallel batching.
- A conservative read-only shell-command allowlist (`readOnlyShell`) that fails closed —
  anything it can't parse confidently is treated as not read-only.

2.0 keeps this package as the Tool Executor's implementation and extends its interface
(below) to cover the new capability subsystems (`06`–`11`) uniformly, rather than each
subsystem growing its own ad hoc execution path.

## Tool registry and schema

```go
type ToolDefinition struct {
    Name        string
    Description string
    Schema      json.RawMessage // JSON Schema for arguments, in the exact wording the
                                 // executor model was trained on where applicable —
                                 // agent/internal/tools.go's embedded Schemas constant
                                 // already documents why this must be byte-for-byte
    ReadOnly    func(input string) bool
    Destructive func(input string) bool
    Independent func(input string) bool // safe to run concurrently with others like it
}

type Registry interface {
    Register(def ToolDefinition, exec Executor)
    // Schema returns only the definitions applicable now: current asset's fingerprint,
    // current job's network/file-only mode, and any MCP-bridged tools currently loaded.
    // This is the existing Tools.Schema() behavior (dropping http_request for no-network
    // jobs), generalized to a registry instead of two hardcoded entries.
    Schema(ctx InvestigationContext) json.RawMessage
}
```

## Tool invocation path

```mermaid
flowchart TD
    A["Model proposes ToolCall"] --> B{"Scope check\n(scope.CheckCommand / CheckURL)"}
    B -- fail --> F["Blocked result recorded;\nreason shown to model"]
    B -- pass --> C{"Hooks: before-hook\n(internal/hooks)"}
    C -- blocks --> F
    C -- allows --> D{"Approval tier\n(ask / auto-safe / yolo)\nvs. ReadOnly/Destructive"}
    D -- needs approval, none given --> F
    D -- cleared --> E["Execute in sandbox (Box.Run / netjail)"]
    E --> G["Output capped, normalized,\nparsed into structured fields"]
    G --> H["Blackboard.AddExec:\nid, sha256, ran=true"]
    H --> I["Hooks: after-hook (may append context)"]
    I --> J["Supervisor.After: repeat/stuck nudges"]
    J --> K["Returned to model as Observation"]
```

## Input validation and output normalization

Input validation is the scope check plus each tool's own argument-shape validation
(e.g. `setTasks`'s JSON-shape check in `internal/loop.go` is the existing pattern for a
non-target-facing tool; target-facing tools additionally run through
`scope.CheckCommand`/`CheckURL` before anything executes).

Output normalization means every tool parses its own raw output into blackboard-ready
structured fields *in addition to* the capped text the model sees — this is the
"`internal/recon`-style parsing" pattern already present for recon tools and required by
`agent/PLAN_BUGBOUNTY.md`'s "output parsed into the blackboard (not pasted raw)" item.
Raw nmap/ffuf/nuclei text is not an acceptable long-term state representation; it is a
transient Observation that the relevant subsystem (recon, enumeration) turns into graph
nodes/edges and coverage-matrix cells.

## Process execution, timeouts, cancellation, resource limits

- Every execution runs with a context timeout (`Box.Timeout`, already present) and is
  killed on timeout, context cancellation, or kill-switch activation — killed, not
  "asked to stop," since a target-interacting process cannot be trusted to self-
  terminate cleanly.
- Resource limits: output byte cap (existing `Capped`, 8 MiB), process-group kill on
  cancellation (existing `prlimit`/pgid handling), and a per-engagement concurrency
  limit on simultaneously running tools (new: a worker-pool semaphore sized by
  configuration, generalizing the existing helper `slots` channel in `internal/loop.go`
  to apply to any parallel tool batch, not only helper sub-agents).
- Execution isolation: the bubblewrap jail is the baseline; a Docker-per-task sandbox
  with an egress allowlist is the non-CTF-mode escalation `agent/PLAN.md` already
  specifies for Phase 2+, and is required for anything beyond the CTF sandbox's
  single-host assumption.

## Result storage and execution history

Every result becomes exactly one `blackboard.Exec` record (id, tool, input, output,
sha256 of output, whether it actually ran against the target). This is already how
`internal/blackboard.AddExec` works and does not change for 2.0 — new tool categories
produce more exec records, not a different storage shape.

## Tool failures and retry policy

A tool failure (non-zero exit, timeout, sandbox setup failure) is a normal `ToolResult`,
not a thrown error the loop must catch specially — `internal/tools`'s existing pattern of
returning descriptive text ("command timed out after Ns and was killed", "tool error:
...") as the `Out` string is kept, because the model needs to see and reason about
failures the same way it reasons about any other observation. Automatic retry is a
per-tool policy (idempotent read operations may retry transiently on network error;
anything destructive never auto-retries) — see `16` for the full policy table.

## Tool dependencies

Some tools depend on external services reachable over HTTP/subprocess rather than being
reimplemented in Go — this is an explicit, deliberate `agent/PLAN.md` decision ("Python
kept only as services behind HTTP: model, RAG, the eval/sandbox oracle, and training. The
Go agent calls these; it does not embed them"), and 2.0 keeps it: the RAG/knowledge
service, the CTF scoring oracle, and any future fine-tuning pipeline stay as services the
Go engine calls, never as embedded interpreters inside the engine process. A tool that
needs an external proxy (Caido, `internal/caido`) or an MCP server (`internal/mcp`)
declares that dependency in its registration and the registry refuses to offer it in the
schema when the dependency isn't reachable, rather than offering a tool that will only
fail.

## Coexistence of native, external-CLI, custom-script, and framework-integration tools

All four categories implement the same `Tool` interface from `02-AGENT-ARCHITECTURE.md`:

- **Native Go tools**: scope check, recon memory updates, evidence-gate interaction —
  anything that needs tight integration with blackboard/evidence internals.
- **External CLI tools** (nmap, ffuf, nuclei, sqlmap): invoked via `Box.Run`, output
  parsed by a tool-specific normalizer.
- **Custom agent-generated scripts**: scope-checked identically to a direct shell call
  before execution — `agent/PLAN.md`'s "scope applies to generated code too" principle;
  there is no separate, laxer path for "the model wrote this itself."
- **Framework/protocol integrations** (MCP client tools, Caido's GraphQL bridge): wrapped
  behind the same `Tool` interface so the Reasoning Engine sees one consistent schema
  regardless of transport; `internal/mcp`'s existing stdio/streamable-HTTP client is the
  transport layer underneath this wrapper, not a parallel tool-calling system the model
  must reason about differently.

The Reasoning Engine interacts with exactly one tool interface, regardless of which of
these four categories backs a given tool name — this is the core promise of this
document and the reason the registry (not ad hoc per-subsystem code) is the extension
point for `06`–`11`.
