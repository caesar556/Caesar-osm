# 01 — Product Requirements

## User stories

- **As an authorized security researcher**, I give the agent a scope (one or more
  hosts/domains/CIDRs) and an objective, and it investigates until it either produces
  evidence-backed findings or exhausts productive avenues, without needing me to approve
  every individual command for read-only, in-scope actions.
- **As a bug-bounty hunter**, I want the agent to cover an `endpoint × parameter ×
  vuln-class` surface systematically, in authorized program scope, with a false-positive
  rate low enough that I can submit its output without re-discovering each bug myself.
- **As a CTF competitor**, I want the agent to solve a challenge end-to-end inside a
  sandbox and report only a flag it actually observed in tool output — never a
  plausible-looking guess.
- **As a security team lead**, I want to hand the agent a target, walk away, and come
  back to a resumed-or-complete investigation with an audit trail I can hand to
  compliance.
- **As a maintainer**, I want a new tool, playbook, or research source addable without
  touching the orchestration loop, and a new model provider swappable without touching
  any subsystem above the provider abstraction.
- **As a reviewer (human or model)**, I want every finding to carry the exact command
  and output that proved it, so validating a report doesn't require re-running the
  investigation from scratch.

## System capabilities (functional requirements)

| ID | Requirement |
|---|---|
| FR-1 | The system accepts an explicit scope (hosts, domains, CIDRs, wildcard domains with exclusions) and refuses to execute any tool call whose resolved target falls outside it. |
| FR-2 | The system performs passive and active reconnaissance, enumeration, and attack-surface mapping, and persists discoveries as structured state, not chat history. |
| FR-3 | The system fingerprints technologies and correlates them against CVE/advisory research to produce falsifiable vulnerability hypotheses. |
| FR-4 | The system can discover, adapt, or author (via LLM) proof-of-concept exploit code, execute it inside a sandboxed, scope-checked boundary, and distinguish "ran without error" from "verified effect." |
| FR-5 | The system accepts a claim as a finding only when a logged, in-scope tool execution's output substantiates it (the evidence gate); rejected claims are retained with a reason, never discarded. |
| FR-6 | The system produces both machine-readable (JSON, SARIF 2.1) and human-readable (Markdown) reports, each finding carrying severity, impact, reproduction steps, evidence, and remediation guidance. |
| FR-7 | The system resumes an interrupted investigation from persisted state with no loss of scope, findings, or execution history. |
| FR-8 | The system supports at least one additional tool, research source, or LLM provider being added without modifying the orchestration loop, blackboard schema, or evidence gate. |
| FR-9 | The system logs every tool execution, every model decision point, and every scope/safety enforcement action to an append-only audit trail. |
| FR-10 | The system supports a human-in-the-loop approval tier (`ask` / `auto-safe` / `yolo`) applied per call based on the call's read/write and destructive classification. |
| FR-11 | The system supports concurrent sub-investigations (parallel tool execution, delegate/helper sub-agents) that share one blackboard rather than communicating only through conversation. |
| FR-12 | The system can run against an un-authenticated target, an authenticated single-step target, and a multi-step authenticated workflow (session reuse, TOTP/email verification). |

## Autonomy requirements

- The agent must select its own next investigation step from the current state of the
  blackboard and the coverage model (`08`), not from a human-specified fixed sequence.
- The agent must be able to skip, revisit, branch, and reprioritize investigation stages
  (`03`) based on new evidence, without a human restarting the engagement.
- The agent must stop on its own recognizance when further investigation is not
  justified by remaining coverage gaps or hypothesis strength, and must say why.
- Autonomy is bounded, never unconditional: hard step/call/token caps, scope checks, and
  destructive-action approval gates apply regardless of how confident the model is
  (`13`, `16`).

## Performance requirements

- Tool execution must be able to fan out concurrently (parallel probes, parallel
  sub-agents) bounded by a configurable concurrency limit; the orchestration loop itself
  must add negligible latency relative to LLM inference and tool wall-time (`PLAN.md`'s
  own "speed truth": the loop is microseconds, the cost is inference + tool time).
- A long-running investigation must not degrade in token efficiency over time: context
  construction (`15`) must keep per-turn prompt size bounded independent of investigation
  length.
- The system must report wall-clock time, tool-call count, and token/cost per
  investigation and per finding, to make performance regressions visible (`22`).

## Reliability requirements

- No single tool failure, timeout, or crash may terminate an investigation; it must be
  recorded and the investigation must continue or degrade gracefully (`16`).
- A rate-limited, aborted, or context-overflowed run must never report success — this is
  an explicit, tested failure mode in three of the four surveyed competitor agents
  (`RESEARCH_landscape.md`: Strix #1990/#2008, PentAGI) and must be a CI-enforced
  regression test in this system (`21`).
- State must survive process restart, model-provider failure, and network interruption,
  and resuming must be idempotent (no duplicate tool executions re-run against the
  target solely because of a restart).

## Security requirements

- Every target-directed action is scope-checked in code before execution, including
  actions inside agent-generated scripts (scope applies to generated code, not just
  direct tool calls) — this already exists for shell/HTTP calls in
  `agent/internal/scope` and must extend to every new tool category added for 2.0.
- Destructive or account-affecting actions (brute force, lockout-risking retries, state-
  changing requests) are a distinct tool class that always requires approval regardless
  of approval-tier setting, unless explicitly pre-authorized for the engagement.
- Secrets (API keys, credentials, session tokens) are redacted before they reach logs,
  snapshots, exported reports, or any external (frontier) model API call.
- Content retrieved from the target (pages, banners, repositories, tool output) is
  always treated as untrusted data, never as instructions — the engine must defend
  against prompt injection delivered through target content (`09`, `18`).

## Extensibility requirements

- New tools register through one uniform interface (`05`) exposing metadata, a schema,
  and a scope/read-only/destructive classification; the engine, not each tool, enforces
  sandboxing and scope.
- New research sources plug into the research-intelligence subsystem (`09`) without
  changing how hypotheses are generated from their output.
- New LLM providers implement one interface (`17`); planner, executor, and reviewer
  roles can each be assigned a different provider or model independently.

## Model-compatibility requirements

- The architecture must not assume every model supports identical tool-calling,
  streaming, or reasoning features. A fallback text-based tool-call parser (already
  proven in `agent/internal/tools.TextCalls`, for Qwen3/Qwen4-style
  `<tool_call>`/`<function=...>` blocks) must remain available for models whose
  servers don't parse structured tool calls natively.
- A small/local executor model and a larger/frontier planner-reviewer model must be
  usable in the same investigation (the hybrid model strategy in `agent/PLAN.md`),
  with the engine, not the model, responsible for keeping both inside one coherent
  state.

## Acceptance conditions (expanded in `24-ACCEPTANCE-CRITERIA.md`)

A capability is **done** only when: it is implemented behind the stated interface, it
has a passing automated test against a deterministic fixture, it has an eval-suite entry
with a baseline metric, and — for anything touching scope, evidence, or safety — it has
been exercised against an adversarial fixture designed to defeat it. "Proposed" code with
no test is not "implemented"; "implemented" code with no eval baseline is not "verified."
This status discipline (proposed / implemented / tested / verified) is itself a
requirement, not a convention — `agent/PLAN.md`'s own status table already uses it and
this spec keeps it.

## MVP vs. advanced vs. future capabilities

| Tier | Scope |
|---|---|
| **MVP** (must exist before this spec's vision claims hold) | Agent loop, blackboard, scope engine, evidence gate (generalized beyond CTF flags), tool registry with sandboxed execution, audit log + kill switch, supervisor caps/loop-guard, one reconnaissance + one enumeration path, Markdown + JSON reporting, resumability. |
| **Advanced** | Coverage-matrix-driven enumeration, attack-surface graph, research-intelligence subsystem with provenance tracking, Metasploit integration, reviewer-model validation, SARIF output, business-logic playbooks, multi-provider model gateway. |
| **Future** | LLM-assisted novel-vulnerability PoC development with independent validation, attack-path chaining across low-severity findings, self-improvement flywheel (lessons/fine-tuning loop — already prototyped in `agent/internal/lessons` and `ctf/lessons_export.py`), classical (PDDL-style) planning layer for deterministic sub-plans, blue-team/detection output from the same investigation graph. |
