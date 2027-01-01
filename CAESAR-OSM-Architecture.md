# CAESAR OSM --- Architecture

**Document type:** Architecture Design\
**Status:** Proposed target architecture\
**Project:** CAESAR OSM\
**Primary direction:** Universal Autonomous Security Agent\
**Design priority:** Balanced capability, reliability, and user
experience\
**Deployment model:** Local-first, modular Go application

------------------------------------------------------------------------

## 1. Purpose

CAESAR OSM is designed as a universal security agent that can understand
security tasks, plan investigations, select suitable tools, execute work
within explicit boundaries, adapt its plan based on observed results,
and verify its conclusions.

The system should support multiple security domains through specialized
engines while retaining one shared orchestration, execution, evidence,
memory, and reporting infrastructure.

The objective is not to create a large collection of tool wrappers. The
objective is to build an agent that can:

1.  Understand the user's objective and applicable scope.
2.  Break the objective into traceable tasks.
3.  Select the appropriate security engine and capabilities.
4.  Discover, validate, and use suitable tools.
5.  Interpret tool results and update its hypotheses.
6.  Adapt its plan when an approach fails or new evidence appears.
7.  Distinguish observations, hypotheses, and verified findings.
8.  Produce useful reports with traceable evidence.
9.  Present progress through a clear, responsive terminal interface.

This document describes the target architecture. It does not claim that
every component described here already exists in the current codebase.
Existing modules should be audited and reused before introducing
replacements.

## 2. Architectural Principles

### 2.1 Modular monolith

CAESAR OSM should remain a single Go application with well-defined
internal modules. Microservices are not required for the current
local-first deployment model.

Modules communicate through explicit interfaces and structured data
contracts. Internal implementation details should not leak across module
boundaries.

### 2.2 One core, multiple specialized engines

There should be one central orchestrator, not a separate autonomous
agent implementation for every security domain.

Specialized engines own domain-specific workflows and reasoning
requirements. The orchestrator owns task lifecycle, coordination, shared
context, and policy enforcement.

### 2.3 Capability-based tool selection

Engines should request capabilities such as `static-binary-analysis`,
`dynamic-debugging`, or `http-enumeration`, rather than hardcoding
assumptions about a particular installed executable.

The Tool Manager resolves those capabilities to validated tools and
supported execution methods.

### 2.4 Evidence-driven conclusions

A model-generated statement, a solver's printed output, or a value
copied from a research source is not automatically proof.

Every finding must retain provenance. Verification must use an
appropriate independent check against the original target, challenge, or
authorized environment.

### 2.5 Explicit scope and controlled execution

All operations must pass through shared scope and execution controls.
Engines must not bypass the execution layer to run arbitrary commands.

The system must fail closed when scope, authorization, or execution
boundaries cannot be established.

### 2.6 Event-driven observability

The core emits structured events. The TUI, logger, investigation
recorder, and reporting components consume those events without being
coupled to engine internals.

### 2.7 Local-first operation

Investigation state, reports, and reusable knowledge should be stored
locally by default. Model providers remain replaceable and should not be
required for local file analysis when deterministic tools can perform
the work.

### 2.8 Incremental evolution

The architecture should support adding an engine, tool, provider, or UI
feature without requiring broad changes to unrelated modules.

------------------------------------------------------------------------

## 3. High-Level Architecture

``` mermaid
flowchart TB
    U[User] --> UI[CLI / Interactive TUI]
    UI <--> EV[Event Stream]
    UI --> ORCH[Agent Orchestrator]

    ORCH --> INT[Intent and Task Decomposition]
    ORCH --> PLAN[Planner and Scheduler]
    ORCH --> REG[Engine Registry]

    REG --> RECON[Recon Engine]
    REG --> WEB[Web Security Engine]
    REG --> REV[Reverse Engineering Engine]
    REG --> EXP[Exploitation Engine]
    REG --> RES[Research Engine]
    REG --> CTF[CTF Orchestration Engine]

    RECON --> RT[Shared Runtime]
    WEB --> RT
    REV --> RT
    EXP --> RT
    RES --> RT
    CTF --> RT

    RT --> SCOPE[Scope and Policy]
    RT --> TM[Tool Manager]
    RT --> SB[Sandbox and Execution]
    TM --> SB

    SB --> TOOLS[External Tools and Local Targets]

    ORCH --> EVID[Evidence Store]
    SB --> EVID
    EVID --> VERIFY[Verification and Review]
    VERIFY --> ORCH

    ORCH --> MEM[Local Memory and Knowledge]
    EVID --> REPORT[Report Generator]
    MEM --> REPORT
    EV --> LOG[Investigation Event Log]
    REPORT --> OUT[Local Investigation Output]
```

### 3.1 Main layers

  -----------------------------------------------------------------------
  Layer                               Responsibility
  ----------------------------------- -----------------------------------
  User Interface                      CLI, interactive TUI, approvals,
                                      status, and output presentation

  Orchestration                       Intent classification, planning,
                                      task coordination, and lifecycle

  Specialized Engines                 Domain-specific analysis and
                                      workflows

  Shared Runtime                      Common services exposed to engines

  Tool Management                     Discovery, installation, version
                                      checks, and capability resolution

  Execution and Policy                Scope enforcement, sandboxing, and
                                      controlled process execution

  Evidence and Verification           Provenance, validation, review, and
                                      finding confidence

  Memory and Knowledge                Investigation context, reusable
                                      techniques, and failure lessons

  Reporting                           Human-readable reports and
                                      machine-readable investigation
                                      records
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 4. Core Orchestrator

The Orchestrator coordinates an investigation from initial request to
completion. It should not contain the detailed logic of every security
domain.

### 4.1 Responsibilities

-   Classify the user's intent.
-   Resolve the requested target and scope.
-   Select one or more suitable engines.
-   Decompose the objective into tasks and dependencies.
-   Build and update an execution plan.
-   Schedule tasks and manage their state.
-   Supply relevant context to engines.
-   Handle retry, timeout, cancellation, and recoverable failures.
-   Request user approval when required by policy.
-   Evaluate engine results and determine the next action.
-   Coordinate verification and report generation.

### 4.2 Task lifecycle

A task should have an explicit lifecycle, for example:

``` text
Created
  -> Planned
  -> Ready
  -> Running
  -> AwaitingApproval
  -> Completed

Running -> Failed
Running -> Blocked
Running -> Cancelled
Failed  -> Retried (when policy allows)
```

A task record should include:

-   Stable task ID.
-   Parent investigation and parent task IDs.
-   Objective and description.
-   Selected engine and required capabilities.
-   Scope reference.
-   Dependencies.
-   Current state.
-   Start and end timestamps.
-   Result references.
-   Evidence references.
-   Failure details and retry history.

### 4.3 Planning model

The planner should produce an explicit, inspectable plan rather than an
opaque sequence of tool calls.

Each planned step should define:

-   Objective.
-   Preconditions.
-   Required capabilities.
-   Expected outputs.
-   Scope requirements.
-   Risk or approval requirements.
-   Completion criteria.

Plans must be revisable. New evidence, blocked tools, failed
assumptions, or changed scope can justify replanning.

### 4.4 Model responsibilities and deterministic responsibilities

The model can help interpret intent, propose plans, explain outputs, and
generate hypotheses.

Deterministic application code must enforce scope, validate tool
arguments, manage process execution, record provenance, apply approval
rules, and evaluate verification results.

The model must not be the final authority for policy enforcement or
proof acceptance.

------------------------------------------------------------------------

## 5. Specialized Security Engines

Engines implement domain-specific workflows behind a common contract.
They use the shared runtime for tools, execution, scope, evidence, and
events.

### 5.1 Recon Engine

Responsibilities:

-   Asset and subdomain discovery.
-   DNS and network enumeration.
-   HTTP service discovery.
-   Technology identification.
-   Surface mapping.
-   Recon result normalization.

### 5.2 Web Security Engine

Responsibilities:

-   HTTP request and response analysis.
-   Authentication and authorization testing.
-   Input-handling and injection analysis.
-   Session and configuration testing.
-   Vulnerability hypothesis generation.
-   Controlled validation in authorized scope.

### 5.3 Reverse Engineering Engine

Responsibilities:

-   Binary and file profiling.
-   Format, architecture, and protection identification.
-   Static analysis and decompilation.
-   Dynamic analysis and debugging.
-   Control-flow and data-flow investigation.
-   Obfuscation and packing analysis.
-   Solver development for applicable challenges.
-   Independent result verification.

Suggested internal structure:

``` text
modules/reverse/
  profiler/
  formats/
  static/
  dynamic/
  decompiler/
  debugger/
  unpacking/
  obfuscation/
  solver/
  verification/
```

Tool examples by capability:

  Capability            Candidate tools
  --------------------- -----------------------------------------------
  ELF / PE inspection   `file`, `readelf`, `objdump`, `strings`, `nm`
  Static analysis       Ghidra, radare2 / Cutter
  Linux debugging       GDB, pwndbg
  Windows debugging     x64dbg, WinDbg where available
  .NET analysis         ILSpy / ilspycmd
  Java analysis         JADX, CFR
  Runtime tracing       `strace`, `ltrace`
  Memory diagnostics    Valgrind

These are candidate integrations, not mandatory dependencies. The
profiler should select workflows based on the actual input and available
capabilities.

### 5.4 Exploitation Engine

Responsibilities:

-   Analyze exploitability of validated weaknesses.
-   Develop controlled proof-of-concept tests.
-   Support binary exploitation and relevant web exploitation workflows.
-   Operate within explicit authorization and scope.
-   Record reproduction steps and impact evidence.
-   Separate theoretical exploitability from demonstrated exploitation.

### 5.5 Research Engine

Responsibilities:

-   Search official documentation, advisories, CVE/NVD records,
    repositories, technical articles, and relevant writeups.
-   Extract technical information relevant to the current investigation.
-   Track source URLs and retrieval metadata.
-   Assess relevance and reliability.
-   Provide techniques and context to other engines.

Research results are knowledge inputs, not target evidence. A public
writeup or copied flag must never be treated as proof that the current
challenge has been solved.

### 5.6 CTF Engine

The CTF Engine is primarily an orchestration layer for challenge-solving
workflows. It classifies challenges and coordinates other engines.

Example routing:

-   ELF crackme: Reverse Engineering Engine.
-   Buffer overflow: Reverse Engineering and Exploitation Engines.
-   Web challenge: Web Security Engine.
-   Obfuscated .NET challenge: Reverse Engineering and Research Engines.
-   Multi-stage challenge: multiple engines coordinated through a shared
    task graph.

The CTF Engine should not duplicate the underlying capabilities of those
engines.

------------------------------------------------------------------------

## 6. Shared Runtime and Tool Manager

### 6.1 Shared Runtime

The runtime is the supported interface through which engines access
shared application services.

It should expose narrowly scoped interfaces for:

-   Tool resolution.
-   Controlled execution.
-   Scope checks.
-   Sandbox operations.
-   Evidence recording.
-   Event publishing.
-   Investigation context.
-   Research access.
-   Cancellation and deadlines.

Engines should not instantiate their own unrestricted process runners.

### 6.2 Tool Manager

Suggested responsibilities:

``` text
Tool Manager
  ├── Tool Registry
  ├── Tool Discovery
  ├── Availability Checker
  ├── Version Checker
  ├── Capability Registry
  ├── Installer
  │    ├── System Package Manager
  │    ├── Go
  │    ├── Python Virtual Environment
  │    ├── Git
  │    └── Verified Binary Distribution
  ├── Permission Manager
  └── Health Checker
```

A tool definition should contain:

-   Canonical tool name and version constraints.
-   Supported platforms and architectures.
-   Capabilities provided.
-   Executable identity and expected location.
-   Installation methods and trusted sources.
-   Integrity or signature validation requirements where available.
-   Health-check commands.
-   Runtime requirements.
-   Known limitations.

### 6.3 Tool resolution flow

1.  An engine requests a capability.
2.  The Tool Manager searches registered providers.
3.  It checks availability, compatibility, and version.
4.  If no suitable tool exists, it identifies approved installation
    options.
5.  Installation is attempted only through a trusted, validated method.
6.  Privileged operations require explicit user involvement.
7.  The installed tool is validated before being registered as
    available.
8.  The engine resumes with the resolved capability or receives a clear
    blocked result.

The language model may recommend a tool, but it must not be allowed to
invent and execute arbitrary installation scripts.

------------------------------------------------------------------------

## 7. Execution, Scope, and Safety

All tool execution must go through a centralized execution boundary.

### 7.1 Execution responsibilities

-   Validate executable and arguments.
-   Enforce investigation scope.
-   Apply sandbox restrictions.
-   Control environment variables and working directories.
-   Enforce timeouts and resource limits.
-   Capture stdout, stderr, exit code, and execution metadata.
-   Support cancellation.
-   Associate execution records with task and investigation IDs.

### 7.2 Scope enforcement

Scope is a first-class object, not a prompt instruction.

It should describe:

-   Authorized targets.
-   Permitted protocols and operations.
-   Exclusions.
-   Time or rate constraints where applicable.
-   Approval requirements.
-   Scope provenance.

Any operation that cannot be proven to be within scope must be blocked.

### 7.3 Installation and privileged operations

The agent should prefer user-space installations where practical. When
an operation requires elevated privileges, it should present the exact
proposed command and reason, then wait for the user's action.

The agent must not silently elevate privileges or bypass
operating-system security controls.

------------------------------------------------------------------------

## 8. Evidence, Verification, and Review

This subsystem is a critical trust boundary.

### 8.1 Evidence categories

Evidence should distinguish at least:

-   **Observation:** Raw output or behavior captured from a source.
-   **Derived data:** Parsed or transformed information with a link to
    its source.
-   **Hypothesis:** A proposed explanation that has not yet been
    confirmed.
-   **Finding:** A conclusion supported by relevant evidence.
-   **Verification result:** The outcome of an explicit validation
    procedure.
-   **Research reference:** External information used for context.

### 8.2 Evidence provenance

Every evidence record should retain, where applicable:

-   Evidence ID.
-   Investigation and task IDs.
-   Source tool or source URL.
-   Execution ID or retrieval metadata.
-   Timestamp.
-   Original output reference or content hash.
-   Transformation or parser information.
-   Scope association.
-   Trust classification.

Derived evidence must link to the original observation. A script
printing a guessed value does not establish that the value is correct.

### 8.3 Verification rules

Verification must be specific to the claim.

Examples:

-   A CTF flag should be tested against the original challenge's
    validation logic or another independent, challenge-specific
    verification method.
-   A web vulnerability should be reproduced with a controlled request
    and response.
-   A binary behavior claim should be supported by a reproducible static
    or dynamic observation.
-   A research claim should retain its source and should not be
    represented as a locally verified finding.

### 8.4 Review and acceptance

The reviewer should assess:

-   Evidence relevance.
-   Provenance and integrity.
-   Whether the evidence supports the exact claim.
-   Whether the validation is independent enough.
-   Whether contradictory evidence exists.
-   Whether the result is in scope.

Unverified claims must remain explicitly unverified. Rejected evidence
must retain a rejection reason for debugging and auditability.

------------------------------------------------------------------------

## 9. Hypothesis and Adaptive Planning

The agent should use hypothesis-driven investigation rather than
treating the first plausible interpretation as fact.

A hypothesis record should contain:

-   Hypothesis ID.
-   Claim.
-   Supporting evidence references.
-   Contradicting evidence references.
-   Confidence or status.
-   Proposed test.
-   Test result.
-   Created and updated timestamps.

Example:

``` text
Hypothesis:
The program validates an input using a SHA-256 digest.

Supporting observations:
- Digest-related symbols or constants were identified.
- Input data appears to reach a comparison routine.

Next test:
Trace the comparison routine and inspect the values being compared.

Status:
Unconfirmed
```

After the test, the hypothesis can be confirmed, rejected, or left
unresolved.

The planner may replan when:

-   A hypothesis is rejected.
-   A required tool is unavailable.
-   An execution step fails.
-   New evidence changes the likely approach.
-   The current plan cannot meet its completion criteria.

Replanning must preserve the investigation history and explain why the
plan changed.

------------------------------------------------------------------------

## 10. Research and Knowledge Handling

Research should improve investigation quality without weakening evidence
standards.

### 10.1 Source handling

Each research result should retain:

-   URL and title.
-   Source type.
-   Retrieval timestamp.
-   Relevant extracted content.
-   Relevance to the investigation.
-   Reliability notes.

### 10.2 Knowledge versus evidence

The system must keep these concepts separate:

  -----------------------------------------------------------------------
  Record                              Meaning
  ----------------------------------- -----------------------------------
  Knowledge                           Reusable technical information

  Technique                           A method that may help solve a
                                      class of problems

  Research reference                  External source supporting
                                      contextual information

  Observation                         Data captured from the actual
                                      investigation

  Evidence                            A traceable observation or derived
                                      record

  Conclusion                          A claim assessed against its
                                      supporting evidence
  -----------------------------------------------------------------------

Research can suggest the next experiment. It cannot substitute for
verifying the actual target.

------------------------------------------------------------------------

## 11. Memory and Local Persistence

Memory should be local-first and separated by purpose.

### 11.1 Investigation memory

Stores the current investigation's:

-   Plan and task graph.
-   Events and execution references.
-   Observations and evidence.
-   Hypotheses and decisions.
-   Errors and retry history.
-   Final report metadata.

### 11.2 Knowledge memory

Stores reusable technical knowledge such as:

-   Tool usage patterns.
-   File-format notes.
-   Debugging techniques.
-   Analysis patterns.
-   Verified workflow improvements.

### 11.3 Failure lessons

A failure lesson should include:

-   Failure description.
-   Context and applicable task type.
-   Root cause, if established.
-   Attempted approaches.
-   Corrective technique.
-   Verification status.
-   Source and confidence.

Lessons should be retrieved as contextual suggestions, not blindly
executed as instructions.

### 11.4 Storage approach

Prefer simple local files and structured formats initially. Introduce a
database only if demonstrated requirements justify it.

A possible investigation layout:

``` text
investigations/
  <investigation-id>/
    investigation.json
    plan.json
    events.jsonl
    report.md
    evidence/
    executions/
    artifacts/
```

Reusable knowledge can live in a separate local knowledge directory.

------------------------------------------------------------------------

## 12. Event System and Terminal UX

### 12.1 Event-driven design

The application should emit structured events for meaningful state
changes.

Examples:

``` text
investigation.started
investigation.completed
phase.started
phase.completed
task.created
task.started
task.completed
task.failed
tool.started
tool.completed
analysis.updated
hypothesis.created
hypothesis.updated
evidence.recorded
evidence.accepted
evidence.rejected
verification.started
verification.completed
approval.required
```

Events should include stable identifiers, timestamps, source
information, and relevant task or investigation references.

### 12.2 Event consumers

The same event stream can serve:

-   Interactive TUI.
-   Structured investigation logs.
-   Progress tracking.
-   Report generation.
-   Debugging and observability.

UI rendering must not become a dependency of the execution engine.

### 12.3 TUI technology

Recommended Go libraries:

  Library      Purpose
  ------------ --------------------------------------------------------
  Bubble Tea   Interactive terminal application
  Lipgloss     Layout and styling
  Bubbles      Progress bars, tables, spinners, and common components
  Glamour      Markdown rendering

### 12.4 Output modes

-   **Normal:** Important progress, decisions, findings, and blockers.
-   **Verbose:** Tool invocations and relevant output summaries.
-   **Debug:** Detailed engine, execution, provider, and error
    diagnostics.

The UI should summarize large tool outputs while retaining access to raw
output. It must not hide failures, approval requirements, or evidence
rejection.

------------------------------------------------------------------------

## 13. Reporting

Reports should be generated from structured investigation data and
accepted evidence, not solely from a model's final narrative.

A report should include:

1.  Executive summary.
2.  Scope and limitations.
3.  Methodology.
4.  Investigation timeline.
5.  Findings and severity where applicable.
6.  Evidence and reproduction details.
7.  Verification status.
8.  Unresolved hypotheses.
9.  Tool and environment details.
10. Recommendations.
11. References.

The report generator must distinguish verified findings from unverified
observations and research context.

------------------------------------------------------------------------

## 14. Suggested Go Package Boundaries

The following is a target organization, not a mandate to move existing
code immediately.

``` text
cmd/
  osm/

internal/
  app/
  orchestrator/
    intent/
    planner/
    scheduler/
    task/
    registry/

  engines/
    recon/
    web/
    reverse/
    exploitation/
    research/
    ctf/

  runtime/
    tools/
    execution/
    sandbox/
    scope/
    events/
    context/

  evidence/
  verification/
  review/
  memory/
  research/
  reporting/
  coverage/
  attackgraph/

  providers/
  config/
  tui/
  storage/
```

Existing modules should be mapped to these responsibilities during the
architecture audit. Avoid duplicate packages that provide the same
service under different names.

### 14.1 Engine contract

A conceptual engine interface:

``` go
type Engine interface {
    Name() string

    Supports(ctx context.Context, task Task) bool

    Execute(
        ctx context.Context,
        task Task,
        runtime Runtime,
    ) (*EngineResult, error)
}
```

The final interface should be designed around the existing task,
runtime, cancellation, and result types discovered in the codebase.
Avoid introducing redundant abstractions solely to match this example.

### 14.2 Event contract

A conceptual event structure:

``` go
type Event struct {
    ID        string
    TaskID    string
    Type      string
    Source    string
    Message   string
    Timestamp time.Time
}
```

Production events may also need investigation IDs, structured payloads,
severity, correlation IDs, and schema versions.

------------------------------------------------------------------------

## 15. Reliability, Testing, and Evaluation

Each module requires unit tests, and cross-module behavior requires
integration tests.

### 15.1 Test layers

-   Unit tests for deterministic logic.
-   Interface contract tests for engines and runtime services.
-   Integration tests for orchestration and execution.
-   Sandbox and scope enforcement tests.
-   Evidence provenance and verification tests.
-   Provider failure and rate-limit tests.
-   TUI event rendering tests.
-   End-to-end tests against controlled local labs.

### 15.2 Capability benchmarks

  -----------------------------------------------------------------------
  Domain                              Example benchmark
  ----------------------------------- -----------------------------------
  Recon                               Authorized local or controlled lab
                                      target

  Web security                        DVWA and OWASP Juice Shop

  Reverse engineering                 Local ELF and PE crackmes

  .NET reverse engineering            Controlled obfuscated .NET
                                      challenges

  Binary exploitation                 Local intentionally vulnerable
                                      binaries

  Research                            Known technical questions with
                                      authoritative references

  Tool Manager                        Missing tool, incompatible version,
                                      and permission scenarios

  Verification                        Incorrect, fabricated, and
                                      partially supported results

  UX                                  Long-running investigations,
                                      errors, and approval flows
  -----------------------------------------------------------------------

### 15.3 Key metrics

The primary metric should be **Verified Task Completion Rate**: the
proportion of tasks completed correctly with appropriate independent
verification.

Other metrics:

-   Time to verified completion.
-   Tool calls per task.
-   Failed and retried executions.
-   Evidence acceptance and rejection rates.
-   False-positive rate.
-   Unresolved task rate.
-   Token consumption.
-   Recovery rate after tool or provider failures.
-   Scope and sandbox policy violations.

A task that prints a plausible answer without valid verification must
not count as a successful completion.

------------------------------------------------------------------------

## 16. Implementation Roadmap

The roadmap is incremental. UX and observability begin early and evolve
alongside capabilities rather than being postponed until the end.

### Phase 0 --- Architecture Audit

-   Inventory existing modules and interfaces.
-   Map existing code to target responsibilities.
-   Identify duplicated services and architectural gaps.
-   Review scope, sandbox, execution, evidence, verification, reporting,
    and provider boundaries.
-   Produce a migration plan that preserves working behavior.

**Exit criteria:** An agreed current-state map, target-state delta, and
prioritized implementation plan.

### Phase 1 --- Core and Orchestration

-   Stabilize task lifecycle and planning.
-   Improve intent and engine selection.
-   Add or standardize structured events.
-   Improve task recovery and cancellation.
-   Harden evidence provenance and independent verification.
-   Add baseline TUI event rendering.

**Exit criteria:** Multi-step tasks can be planned, executed, observed,
recovered, and verified without bypassing policy boundaries.

### Phase 2 --- Universal Tool Manager

-   Standardize tool registry and capability metadata.
-   Implement availability and version checks.
-   Add trusted installation strategies.
-   Handle user-space and privileged installation paths.
-   Validate installed tools.
-   Integrate tool resolution with the shared runtime.

**Exit criteria:** Engines can request capabilities and receive
validated tools or actionable blocked results.

### Phase 3 --- Specialized Engines

-   Improve Recon and Web Security workflows.
-   Build Reverse Engineering workflows.
-   Improve Exploitation workflows within authorized scope.
-   Add Research workflows.
-   Implement CTF orchestration across engines.

**Exit criteria:** Each engine passes domain-specific benchmarks and
uses shared runtime and evidence contracts.

### Phase 4 --- Adaptive Intelligence and Research

-   Add structured hypotheses.
-   Add evidence-aware replanning.
-   Improve source-backed technical research.
-   Add alternative strategy selection.
-   Track unresolved assumptions and contradictory evidence.

**Exit criteria:** The agent can respond to failed approaches with
traceable, evidence-informed alternatives.

### Phase 5 --- Memory and Learning

-   Persist investigation state.
-   Add local reusable knowledge.
-   Record failure lessons with provenance.
-   Retrieve relevant lessons safely.
-   Test resumption and recovery.

**Exit criteria:** Investigations can resume and useful lessons can be
reused without treating unverified history as fact.

### Phase 6 --- UX and Reporting Maturity

-   Complete interactive TUI workflows.
-   Add Normal, Verbose, and Debug modes.
-   Improve progress, approvals, and error presentation.
-   Improve report quality and evidence navigation.
-   Validate long-running and failure-heavy user journeys.

**Exit criteria:** Users can understand, control, inspect, and audit
investigations without reading unfiltered raw logs.

------------------------------------------------------------------------

## 17. Architectural Decisions

  -----------------------------------------------------------------------
  Decision                Direction               Rationale
  ----------------------- ----------------------- -----------------------
  Application structure   Modular monolith        Fits the local Go
                                                  application and avoids
                                                  premature distributed
                                                  complexity

  Agent structure         One orchestrator,       Shared lifecycle and
                          multiple engines        consistent policy
                                                  enforcement

  Engine integration      Explicit interfaces and Extensible without
                          registry                coupling the core to
                                                  engine internals

  Tool selection          Capability-based        Avoids hardcoded
                                                  assumptions about
                                                  installed tools

  Execution               Centralized runtime     Consistent scope,
                                                  sandbox, timeout, and
                                                  audit controls

  Communication           Structured events       Decouples UI, logging,
                                                  and reporting

  Verification            Independent and         Prevents self-authored
                          evidence-based          output from becoming
                                                  proof

  Persistence             Local-first             Supports privacy,
                                                  portability, and
                                                  offline investigations

  Provider integration    Replaceable             Avoids lock-in to one
                                                  model provider

  UX                      TUI developed           Keeps usability aligned
                          incrementally           with engine development
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 18. Non-Goals and Constraints

The architecture does not require:

-   Microservices or a distributed cluster.
-   A mandatory external database.
-   A single model provider.
-   Running every available tool for every task.
-   Treating model output as authoritative evidence.
-   Automatic privileged installation.
-   Unrestricted network or host access.
-   A separate full agent implementation for each engine.

The architecture must preserve explicit authorization, scope
enforcement, sandbox boundaries, and auditable execution.

------------------------------------------------------------------------

## 19. Immediate Next Step

The first implementation activity should be a **current-state
architecture audit** of the existing CAESAR OSM repository.

The audit should produce:

1.  Existing module inventory.
2.  Current dependency and execution flow.
3.  Existing interfaces and data contracts.
4.  Reusable components mapped to this document.
5.  Missing capabilities and architectural gaps.
6.  Risks and regression-sensitive areas.
7.  A concrete migration sequence with tests.

No large-scale refactor should begin before this audit. The target
architecture is a direction for evolution, not a reason to replace
working components unnecessarily.

------------------------------------------------------------------------

## 20. Success Definition

CAESAR OSM is successful when it can take an authorized security
objective, understand it, create and adapt a plan, select and validate
the required tools, execute through controlled infrastructure, preserve
traceable evidence, verify its conclusions, and communicate the result
clearly.

Its value should be measured by reliable, verified outcomes---not by the
number of tools installed, commands executed, tokens consumed, or claims
produced.
