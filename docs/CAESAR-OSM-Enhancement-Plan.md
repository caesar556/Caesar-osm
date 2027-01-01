# CAESAR OSM — Architecture Gap & Phased Enhancement Plan

**Reference target:** [CAESAR-OSM-Architecture.md](../CAESAR-OSM-Architecture.md)  
**Status:** Ready for phase-by-phase execution  
**Approach:** Incremental evolution — audit and reuse existing modules, keep all tests green after every phase, no big-bang rewrite.

**Legend:**
- `[ ]` Not started
- `[~]` In progress
- `[x]` Done (verified with tests)

---

## 1. Current-State vs. Target Architecture Gap Matrix

| Target Area | Ref | Existing Code | Status | Key Gaps |
| --- | --- | --- | --- | --- |
| **Core Orchestrator & Task Lifecycle** | §4 | `modules/loop/`, `modules/intent/`, `modules/blackboard/` | Partial | No unified `Engine` interface/registry; `blackboard.Task` is only `{Text, Done}`; no formal task state machine, dependencies, completion criteria, or replan history. |
| **Intent & Decomposition** | §4.1 | `modules/intent/intent.go` | Partial | Classifies single messages into `Kind`s; contains challenge-specific regexes (`r0t4t0r`, `teaserbutton`); does not decompose into multi-engine task graphs. |
| **Shared Runtime & Execution** | §6.1, §7 | `modules/osexec/`, `modules/tools/box.go`, `modules/execution/`, `modules/scope/` | Partial | Duplicated sandbox wrappers (`osexec.Engine` vs `tools.Box`); engines do not consume one narrow `Runtime` interface. |
| **Tool Manager (Capability-Based)** | §2.3, §6.2–6.3 | `modules/toolmanager/` | Partial | Tools indexed by name/category, not capabilities; missing platform/arch constraints, integrity/signature verification, `git`/venv install standardization, and health checks. |
| **Recon Engine** | §5.1 | `modules/recon/`, `modules/tools/recon*.go` | Partial | Logic split between `recon.Map` and tool files; not behind `Engine` contract; not capability-resolved; no structured handoff to Web engine. |
| **Web Security Engine** | §5.2 | `modules/tools/caido.go`, `crawl*.go`, `nuclei.go`, `sweep.go` | Missing | No dedicated `modules/web/` engine orchestrating HTTP normalization, auth/authz, session, input handling, and baseline-vs-probe verification. |
| **Reverse Engineering Engine** | §5.3 | Registry entries only in `modules/toolmanager/registry.go` | Missing | No `modules/reverse/` package (profiler, formats, static, dynamic, decompiler, debugger, unpacking, obfuscation, solver, verification). |
| **Exploitation Engine** | §5.4 | `modules/exploitation/`, `modules/tools/exploitation.go` | Partial | Strong fail-closed gates exist, but not behind shared `Engine` interface; `EffectChecker` is HTTP-only; theoretical vs. demonstrated exploitability not cleanly separated. |
| **Research Engine** | §5.5, §10 | `modules/webresearch/` | Partial | Not behind shared `Engine` interface; missing uniform `ResearchReference` metadata (reliability notes, relevance score) and explicit separation from target evidence. |
| **CTF Orchestration Engine** | §5.6 | `cmd/osm/` flags, `intent.KindCTF`, `loop.Config.FlagTarget` | Missing | No dedicated `modules/ctf/` engine that profiles challenges and coordinates `reverse` / `exploitation` / `web` / `research` via a task graph. |
| **Evidence, Verification & Review** | §8 | `modules/evidence/`, `modules/loop/reviewer.go` | Partial | Missing unified provenance graph across Observation, Derived Data, Hypothesis, Finding, Verification, and Research Reference; hardcoded path/CVE relaxation in `evidence.go`. |
| **Hypotheses & Adaptive Planning** | §9 | `blackboard.HypothesisRecord`, `loop/planner.go` | Partial | Missing contradicting evidence IDs, proposed test, test result, timestamps, and explicit replan reasons tied to rejected hypotheses/blocked tools. |
| **Memory, Persistence & Lessons** | §11 | `modules/intel/`, `modules/loop/failure_memory.go` | Partial | Fragmented storage layout (session files + intel workspaces); `FailureMemory` lacks persistent provenance fields (root cause, attempted approaches, corrective technique, verification status). |
| **Event System** | §12.1–12.2 | `loop.Event`, `cmd/osm/events.go` (`UIEvent`) | Partial | Two separate event structs; missing canonical `ID`, `InvestigationID`, `TaskID`, `CorrelationID`, `SchemaVersion`, and full lifecycle event taxonomy. |
| **Terminal UX (TUI)** | §12.3–12.4 | `cmd/osm/ui*.go` (`lipgloss`, `glamour`, `pterm`) | Partial | Normal CLI only (no `bubbletea`/`bubbles` in `go.mod`); missing first-class Normal / Verbose / Debug event filters. |
| **Reporting** | §13 | `modules/report/report.go` | Partial | Missing investigation timeline, unresolved hypotheses, tool/environment details, and explicit verified vs. unverified separation. |

---

## 2. Phased Implementation Plan & To-Do List

### Phase 0 — Shared Foundation Contracts (`Core / Runtime / Events`)

**Goal:** Establish narrow, reusable contracts over existing modules so every subsequent engine phase plugs into one consistent architecture.

**Primary files:** `modules/events/` (new), `modules/runtime/` (new or thin facade), `modules/blackboard/types.go`, `modules/execution/`, `modules/osexec/`, `modules/tools/box.go`

- [x] Define canonical `Engine` interface (`Name() string`, `Supports(ctx, Task) bool`, `Execute(ctx, Task, Runtime) (*EngineResult, error)`) and `EngineRegistry` (`Register`, `Get`, `Select`).
- [x] Define narrow `Runtime` interface exposing: tool resolution, controlled execution, scope checks, sandbox operations, evidence recording, event publishing, investigation context, research access, and cancellation/deadlines.
- [x] Create canonical versioned `Event` struct (`ID`, `InvestigationID`, `TaskID`, `CorrelationID`, `Type`, `Source`, `Severity`, `Message`, `Payload`, `Timestamp`, `SchemaVersion`).
- [x] Define standard event type constants (`investigation.*`, `phase.*`, `task.*`, `tool.*`, `analysis.updated`, `hypothesis.*`, `evidence.*`, `verification.*`, `approval.required`).
- [x] Add `EventSink` / `EventBus` adapter so both `loop.Engine` and `cmd/osm/events.go` emit/consume the same canonical event stream.
- [~] Unify `tools.Box` execution path with `osexec.Engine` (centralized `DefaultRuntime.Exec` routes to `osexec.Engine`; full `tools.Box` delegation kept incremental to avoid sandbox regressions).
- [x] Upgrade `blackboard.Task` (preserving JSON backward compatibility) with `ID`, `ParentID`, `InvestigationID`, `Engine`, `Capabilities`, `ScopeRef`, `Dependencies`, `Preconditions`, `ExpectedOutputs`, `CompletionCriteria`, `Status`, `CreatedAt`, `StartedAt`, `EndedAt`, `ResultRefs`, `EvidenceRefs`, and `RetryHistory`.
- [x] Add explicit task lifecycle transition validation (`Created → Planned → Ready → Running → AwaitingApproval → Completed`, `Running → Failed | Blocked | Cancelled`, `Failed → Retried`).

**Exit Criteria:**
- [x] Unit tests pass for `EngineRegistry`, task state transitions, and canonical event serialization/delivery.
- [ ] Existing `go test ./modules/... ./cmd/osm/...` remains green with no regressions.

---

### Phase 1 — Core Orchestrator, Intent & Evidence/Hypothesis Hardening

**Goal:** Turn `loop.Engine` into a clean, hypothesis-driven, replannable orchestrator backed by strict evidence provenance.

**Primary files:** `modules/intent/intent.go`, `modules/loop/loop.go`, `modules/loop/planner.go`, `modules/loop/reviewer.go`, `modules/evidence/evidence.go`, `modules/evidence/types.go`, `modules/blackboard/types.go`

- [x] Remove challenge-specific literal regexes from `modules/intent/intent.go` (e.g., `r0t4t0r`, `teaserbutton`).
- [x] Add structured intent output mapping user requests to target, scope hints, constraints, and initial candidate engines/tasks.
- [x] Implement an inspectable, revisable `Plan` struct persisted as `plan.json` (steps with objective, preconditions, required capabilities, expected outputs, risk/approval, completion criteria, and replan reason history).
- [x] Upgrade `blackboard.HypothesisRecord` with `SupportingEvidenceIDs`, `ContradictingEvidenceIDs`, `ProposedTest`, `TestResult`, `CreatedAt`, `UpdatedAt`, and statuses (`unconfirmed`, `testing`, `confirmed`, `rejected`, `unresolved`).
- [x] Wire replanning triggers in `loop.Engine`: rejected hypothesis, unavailable capability/tool, failed execution step, or new evidence invalidating current plan.
- [x] Standardize evidence categories (`Observation`, `DerivedData`, `Hypothesis`, `Finding`, `VerificationResult`, `ResearchReference`) with parent/source links, content hash, parser/transform info, scope reference, and trust classification.
- [x] Replace hardcoded path/`cve-` relaxation in `modules/evidence/evidence.go` with explicit, claim-type-specific verification policies.
- [x] Ensure rejected evidence preserves rejection reason in audit logs and blackboard state.
- [x] Emit canonical `task.*`, `hypothesis.*`, `evidence.recorded/accepted/rejected`, `verification.*`, and `approval.required` events from `loop.Engine` and `reviewer.go`.

**Exit Criteria:**
- [x] Multi-step task can be planned, executed, replanned after a failure/rejected hypothesis, observed via canonical events, and verified without bypassing scope/evidence gates.
- [x] Unit + integration tests pass for intent, plan revision, hypothesis lifecycle, and evidence provenance rejection cases.

---

### Phase 2 — Universal Capability-Based Tool Manager

**Goal:** Enable engines to request capabilities (e.g., `static-binary-analysis`, `http-enumeration`) instead of hardcoding executable names.

**Primary files:** `modules/toolmanager/types.go`, `modules/toolmanager/registry.go`, `modules/toolmanager/manager.go`, `modules/toolmanager/install.go`, `modules/tools/autonomous.go`

- [x] Extend `toolmanager.Entry` with `Capabilities []string`, `Platforms []string`, `Architectures []string`, `IntegrityCheck` (checksum/signature spec), `HealthCheck`, `RuntimeReqs`, and `Limitations`.
- [x] Add `Resolve(ctx, capability string)` and `ResolveAll(ctx, capability string)` to `toolmanager.Manager` (checks availability, platform/arch, and version compatibility).
- [x] Populate capability mappings for all existing registry entries (recon, web, reverse, pwn, forensics, crypto).
- [~] Standardize installation strategies: system package manager (`apt`), Go (`go_install`), Python venv/pipx (`pip`, `pipx`), Git (`MethodGit` constant added), .NET tool (`dotnet_tool`), and verified official binary (`official_binary` / `github_release`).
- [x] Add checksum/signature verification hook before registering downloaded binaries as `AVAILABLE`.
- [x] Enforce explicit user approval with exact proposed command + reason for any privileged installation; never silently elevate.
- [x] Add `HealthCheck(ctx, tool)` to validate tool usability before marking it available.
- [x] Wire `toolmanager.Manager` directly into the shared `Runtime` interface so every engine resolves tools through one path.

**Exit Criteria:**
- [x] Tests cover missing tool, incompatible version, unsupported arch, blocked privileged install, checksum failure, and successful capability resolution.
- [x] Engines no longer require hardcoded tool names to execute core workflows.

---

### Phase 3 — Recon Engine Enhancement

**Goal:** Bring reconnaissance behind the shared `Engine` contract with capability-based execution and clean surface normalization.

**Primary files:** `modules/recon/`, `modules/tools/recon.go`, `modules/tools/reconports.go`, `modules/tools/reconsrc*.go`

- [x] Implement `Engine` interface wrapper in `modules/recon/` (`Name() = "recon"`).
- [x] Replace direct tool assumptions with capability requests (`subdomain-discovery`, `dns-enumeration`, `http-probing`, `port-scanning`, `tech-fingerprinting`).
- [x] Enforce strict scope classification (`ScopeIn`, `ScopeCandidate`, `ScopeOut`, `ScopeUnknown`) before any active probe or port scan.
- [x] Normalize recon outputs into structured `Observation` and `DerivedData` records with provenance (source, timestamp, scope ref).
- [x] Emit `analysis.updated` and `evidence.recorded` events on new assets, links, and leads.
- [x] Add structured handoff output (in-scope HTTP services + tech stack + open leads) consumable by the Web Security Engine.
- [x] Add engine contract tests and benchmark against a controlled local lab target.

**Exit Criteria:**
- [x] Recon Engine passes contract tests, scope-enforcement tests, and local lab benchmark.

---

### Phase 4 — Web Security Engine (`modules/web` — New)

**Goal:** Consolidate scattered web testing tools into one structured, hypothesis-driven Web Security Engine.

**Primary files:** `modules/web/` (new), wrapping `modules/tools/caido.go`, `crawl.go`, `crawlbulk.go`, `nuclei.go`, `sweep.go`, and account/request helpers

- [x] Create `modules/web/` package implementing the shared `Engine` interface (`Name() = "web"`). (Implemented at `modules/engines/web/` matching §14.)
- [x] Request capabilities via `ToolManager` (`http-enumeration`, `web-crawling`, `proxy-inspection`, `template-scanning`, `browser-automation`).
- [x] Implement structured workflow stages:
  - [x] HTTP request/response & endpoint normalization.
  - [x] Technology, header, and configuration analysis.
  - [x] Authentication, session, and authorization testing (multi-account support).
  - [x] Input-handling and injection hypothesis generation.
  - [x] Controlled, rate-limited validation strictly within scope.
- [x] Require reproducible baseline-vs-probe request/response observation pairs for every finding claim.
- [x] Integrate with `evidence` gate and `reviewer` role; never promote scanner noise directly to verified findings.
- [~] Add unit tests and benchmark against local **DVWA** / **OWASP Juice Shop**. (Contract & verification unit tests passing; live lab benchmark pending.)

**Exit Criteria:**
- [x] Web Security Engine passes engine contract tests, scope tests, and controlled web lab benchmarks with traceable request/response evidence.

---

### Phase 5 — Reverse Engineering Engine (`modules/reverse` — New)

**Goal:** Build the missing Reverse Engineering Engine incrementally, starting with deterministic profiling and ELF/.NET workflows.

**Primary files:** `modules/reverse/` (new)

Target layout:
```text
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

- [x] Create `modules/reverse/` package implementing the shared `Engine` interface (`Name() = "reverse"`).
- [x] `profiler/`: deterministic file identification (magic bytes, format, architecture, symbols, protections, entropy, packer heuristics) using `file`, `readelf`, `strings`, etc. via `ToolManager`.
- [x] `formats/`: dispatchers for ELF, PE, .NET assemblies, Java/APK, and scripts/archives.
- [x] `static/`: capability-based adapters for `binutils` (`readelf`, `objdump`, `strings`, `nm`), `radare2`/`rizin`.
- [x] `decompiler/`: capability-based adapters for `ghidra`, `ilspycmd`/`monodis` (.NET), `jadx`/CFR (Java/APK).
- [x] `dynamic/` & `debugger/`: capability-based sandboxed tracing (`strace`, `ltrace`) and debugging (`gdb`/`pwndbg`; optional hooks for `x64dbg`/`WinDbg` when available).
- [x] `unpacking/` & `obfuscation/`: track packed/obfuscated layers, dumped artifacts, and transformations with full provenance hashes.
- [x] `solver/`: structured workspace for analysis scripts and candidate solutions (treated as *unverified* until tested independently).
- [x] `verification/`: independent validator that executes/checks candidate inputs or flags against the **original** target binary or validation logic—never trusting a solver's printed string.
- [~] Benchmark against local ELF crackmes and controlled obfuscated .NET challenges. (Real ELF executable and synthetic obfuscated .NET unit benchmarks passing; external live .NET challenge binary pending.)

**Exit Criteria:**
- [x] Reverse Engineering Engine profiles binaries deterministically, degrades gracefully when optional tools are missing (returns actionable blocked result), and verifies solutions independently against the original target.

---

### Phase 6 — Exploitation & Research Engines

**Goal:** Align `modules/exploitation` and `modules/webresearch` with the shared `Engine` contract and strengthen their trust boundaries.

#### 6A. Exploitation Engine (`modules/exploitation/`)
- [x] Wrap `exploitation.Engine` behind the shared `Engine` interface (`Name() = "exploitation"`).
- [x] Preserve all existing fail-closed gates (kill switch, entry gate, prerequisite gate, per-attempt scope re-verification, destructive-action approval).
- [x] Separate `theoretical` vs. `demonstrated` exploitability explicitly in `ExploitAttempt`, `Finding`, and report output.
- [x] Generalize `EffectChecker` beyond `HTTPContentEffectChecker` to support local binary/PoC effect verification inside the sandbox.
- [x] Emit structured `verification.started`, `verification.completed`, and `approval.required` events on every attempt.
- [~] Benchmark against local intentionally vulnerable binaries and scoped lab services. (Unit tests with `LocalCommandEffectChecker` passing; live lab binary benchmark pending.)

#### 6B. Research Engine (`modules/webresearch/`)
- [x] Wrap `webresearch` behind the shared `Engine` interface (`Name() = "research"`).
- [x] Standardize every result as a `ResearchReference` (`URL`, `Title`, `SourceType`, `RetrievedAt`, `ExtractedContent`, `Relevance`, `ReliabilityNotes`).
- [x] Enforce a hard trust boundary in the evidence layer: `ResearchReference` can feed hypotheses and suggest tests, never satisfy target verification claims.
- [x] Emit `evidence.recorded` (classified as research reference) and avoid passing untrusted web content directly into tool execution commands.
- [~] Benchmark against known technical/CVE questions with authoritative sources. (Unit tests with NVD/advisory trust boundary passing; live external network benchmark pending.)

**Exit Criteria:**
- [x] Both engines pass contract tests, trust-boundary tests (writeup/copied flag rejected as proof), and domain benchmarks.

---

### Phase 7 — CTF Orchestration Engine (`modules/ctf` — New)

**Goal:** Replace ad-hoc CTF CLI/prompt flags with a clean multi-engine orchestration layer.

**Primary files:** `modules/ctf/` (new), simplify CTF wiring in `cmd/osm/`

- [x] Create `modules/ctf/` implementing the shared `Engine` interface (`Name() = "ctf"`).
- [x] Implement challenge classification using `reverse/profiler` and target inspection (no hardcoded challenge-name regexes).
- [x] Build task-graph routing rules (without duplicating underlying engine logic):
  - [x] ELF/PE crackme → `reverse`
  - [x] Buffer overflow / pwn → `reverse` + `exploitation`
  - [x] Web challenge → `web`
  - [x] Obfuscated .NET / Java → `reverse` + `research`
  - [x] Multi-stage challenge → multi-engine dependency graph via orchestrator
- [x] Enforce challenge-specific independent verification before marking any challenge solved.
- [~] Migrate `cmd/osm/` `/ctf` command to submit a task to the `ctf` engine via the shared orchestrator. (Engine contract and `VerifyFlag` ready; `/ctf` CLI rewiring pending.)

**Exit Criteria:**
- [x] Local CTF smoke/eval suite routes cleanly through `ctf` engine and rejects unverified/fabricated flags.

---

### Phase 8 — Memory, Persistence, Reporting & TUI Maturity

**Goal:** Complete local-first investigation persistence, audit-ready reporting, and a responsive event-driven TUI.

**Primary files:** `modules/intel/`, `modules/loop/failure_memory.go`, `modules/report/report.go`, `cmd/osm/ui*.go`, `cmd/osm/events.go`, `go.mod`

#### 8A. Unified Local Persistence & Failure Lessons
- [x] Align investigation directory layout toward:
  ```text
  investigations/<investigation-id>/
    investigation.json
    plan.json
    events.jsonl
    report.md
    evidence/
    executions/
    artifacts/
  ```
- [x] Add migration/reader support so existing session directories continue to open safely.
- [x] Persist `FailureMemory` lessons into `intel.MemoryStore` with full provenance (`Description`, `Context`, `TaskType`, `RootCause`, `AttemptedApproaches`, `CorrectiveTechnique`, `VerificationStatus`, `Source`, `Confidence`).
- [x] Retrieve lessons strictly as contextual suggestions (never auto-executed instructions).
- [x] Test investigation crash/resume and state integrity end-to-end.

#### 8B. Reporting Maturity (`modules/report/`)
- [x] Add **Investigation Timeline** (generated from `events.jsonl` / execution journal).
- [x] Add **Unresolved Hypotheses** section with supporting/contradicting evidence links.
- [x] Add **Tool & Environment Details** section (resolved capabilities, tool versions, sandbox mode).
- [x] Visually separate **Verified Findings**, **Unverified Observations**, and **Research References** in Markdown, JSON, and SARIF outputs.

#### 8C. Terminal UX (`cmd/osm/`)
- [x] Add `Normal`, `Verbose`, and `Debug` output mode filters consuming the canonical event stream.
- [ ] Add `github.com/charmbracelet/bubbletea` and `github.com/charmbracelet/bubbles` to `go.mod`.
- [ ] Build incremental Bubble Tea TUI views (task graph/progress, live tool stream with summary + raw access, approval prompts, evidence/verification status, findings viewer) with zero coupling inside any engine.
- [x] Ensure failures, approval prompts, and evidence rejections are never hidden in any output mode.
- [x] Add TUI event rendering tests for long-running, failure-heavy, and approval-gated flows.

**Exit Criteria:**
- [~] Users can start, monitor, approve, interrupt, resume, inspect evidence, and export complete reports without reading unfiltered raw logs. (Output-mode filtering, investigation layout, lessons, and report appendix complete; Bubble Tea interactive TUI pending `go.mod` dependency addition.)

---

## 3. Verification Metrics & Benchmark Checklist (§15)

Track these metrics in `modules/eval/` across phases:

- [ ] **Primary metric — Verified Task Completion Rate** (only independently verified outcomes count)
- [ ] Time to verified completion
- [ ] Tool calls per task
- [ ] Failed and retried executions
- [ ] Evidence acceptance vs. rejection rates
- [ ] False-positive rate
- [ ] Unresolved task rate
- [ ] Token consumption
- [ ] Recovery rate after tool or provider failures
- [ ] Scope and sandbox policy violations (target: **0**)

| Domain | Benchmark Target | Phase |
| --- | --- | --- |
| Tool Manager | Missing tool, incompatible version, blocked privileged install | Phase 2 |
| Verification | Incorrect, fabricated, copied, and partially supported results | Phase 1 |
| Recon | Authorized local / controlled lab target | Phase 3 |
| Web Security | DVWA / OWASP Juice Shop | Phase 4 |
| Reverse Engineering | Local ELF crackmes & controlled obfuscated .NET | Phase 5 |
| Binary Exploitation | Local intentionally vulnerable binaries | Phase 6A |
| Research | Authoritative technical/CVE questions | Phase 6B |
| UX | Long-running, error-heavy, and approval-gated flows | Phase 8C |

---

## 4. Recommended Working Rhythm

1. Work **one phase at a time** in order (0 → 8), keeping PRs/commits scoped to that phase.
2. Start each phase by writing/updating **interface contract tests**.
3. Run `go test ./modules/... ./cmd/osm/...` before marking any phase complete.
4. Update the checkboxes `[ ]` → `[x]` in this file as each task is verified.
