# Caesar OSM 2.0 — Core Context Summary
*Compiled from all 27 documents in `docs/core/` (00-VISION.md through 25-ARCHITECTURAL-DECISIONS.md)*

> **Repository status:** this summary reflects the design documents, some of which retain
> historical `agent/internal/*` paths. The live code is in root `modules/` and `cmd/osm/`;
> see `docs/core/README.md` and `CORE-CMD-AUDIT.md` for current implementation/integration
> status. Do not infer production wiring from a package or API being described here.

## Project Vision (00-VISION.md)
**Caesar OSM 2.0** is an autonomous, LLM-reasoned offensive security investigation agent. Given an authorized target and explicit scope, it conducts security investigations the way a competent human researcher would: forming hypotheses, deciding what to look at next, researching unfamiliar technology, and only reporting what it can prove.

**Key principle**: "the LLM proposes, the engine disposes." The model never touches the network, filesystem, or report directly. Every action is a structured tool call validated by the engine.

**Five correctness primitives** (non-negotiable architecture):
1. Evidence gate — no finding without proven evidence
2. State outside the context — blackboard, not conversation history
3. Code-level scope engine
4. Coverage model that drives work instead of the model's own planning
5. Sandboxed/audited execution boundary

**Failure modes this solves**: invented tool output, lost state when context window fills up, repeating failing actions, scope living in prompt instructions, reporting success on aborted runs.

## Product Requirements (01-PRODUCT-REQUIREMENTS.md)
**12 Functional Requirements (FR-1 through FR-12)**:
- FR-1: Explicit scope; refuses out-of-scope tool calls
- FR-2: Passive/active reconnaissance; persists discoveries as structured state
- FR-3: Technology fingerprinting + CVE/advisory research for falsifiable hypotheses
- FR-4: Discover/adapt/author PoC exploit code in sandboxed, scope-checked boundary
- FR-5: Evidence gate — accepted finding only when logged tool output substantiates it
- FR-6: Machine-readable (JSON, SARIF 2.1) and human-readable (Markdown) reports
- FR-7: Resume interrupted investigation from persisted state
- FR-8: Add new tool, research source, or LLM provider without modifying orchestration
- FR-9: Append-only audit trail of every execution, model decision, scope enforcement
- FR-10: Human-in-the-loop approval tiers (ask / auto-safe / yolo) per call classification
- FR-12: Support unauthenticated, single-step authenticated, and multi-step authenticated workflows

**Autonomy requirements**: Agent selects next step from blackboard/coverage model, can skip/revisit/branch/reprioritize, stops when no justification, bounded by hard caps.

**Reliability**: No single tool failure terminates investigation; state survives restart/model failure/network interruption; idempotent resume.

**Security**: Every target-facing action scope-checked in code; destructive actions always require approval; secrets redacted; target content treated as untrusted (prompt injection defense).

**Extensibility**: New tools register through uniform interface; new research sources plug in without changing hypothesis generation; new LLM providers implement one interface.

**Model compatibility**: Must not assume identical tool-calling/streaming/reasoning features; fallback text-based parser for models like Qwen3/Qwen4; hybrid model strategy (small local executor + larger planner/reviewer).

**Acceptance criteria**: Capability done only when implemented behind stated interface, has passing automated test, has eval-suite entry with baseline metric, and for scope/evidence/safety — exercised against adversarial fixture.

## Agent Architecture (02-AGENT-ARCHITECTURE.md)
**Major components and ownership**:

| Component | Owns |
|---|---|
| Reasoning Engine | Turns state + objective into proposed actions/claims; never touches target |
| Agent Loop | Turn cycle: send context → get proposal → validate → execute → record → decide continue; conductor with no target-facing logic |
| Tool Registry + Executor | Tool metadata, schema, invocation, sandboxing (Box/bubblewrap jail, netjail.go); only component touching target |
| Scope Engine | Resolves every host against allowlist in code before execution |
| Blackboard | Persistent investigation state: executions, findings, failures, tasks; source of truth; outlives chat context |
| Evidence Gate | "No proof, no finding." Accepts/rejects every claim against recorded observations |
| Attack-Surface Graph | Asset graph (shared) + exploration graph (per investigation thread); queried by reasoning engine and reviewer |
| Research Intelligence | Search, retrieval, source evaluation, hypothesis derivation from external sources |
| Exploitation Engine | Exploit-path selection (existing PoC / Metasploit / LLM-authored / custom test), execution, result interpretation |
| Supervisor | Repeat/no-progress/degenerate-output detection, hard call/token caps |
| Audit Log | Append-only record of every execution, decision, kill-switch state |
| Reporting | Rendering accepted findings to Markdown/JSON/SARIF; reads from blackboard + evidence gate |
| Model-Provider Gateway | Talks to whichever LLM backs planner/executor/reviewer; isolates rest of system from provider differences |
| Config / Workspace | Engagement-scoped settings, provider credentials, per-target workspace state |
| Hooks | User-supplied before/after scripts around tool calls — unjailed, user's own code |

**Key boundaries**:
- Reasoning Engine never executes; model sees only JSON tool-call syntax or TextCalls fallback
- Tool Executor never decides; receives fully-specified call, scope-checks, classifies (ReadOnly/Independent/Destructive), runs in Box sandbox
- Scope Engine has text-level check + network-namespace firewall (both layers required)
- Blackboard never bypassed; every tool execution recorded through AddExec-shaped call
- Evidence Gate is only path to "finding"

**Interfaces** (illustrative Go types):
- `Observation`: ID, investigation ID, tool, input, output, ran bool, timestamp
- `Proposal`: kind ("tool_call" | "claim" | "stop"), call, claim
- `ReasoningEngine.Propose()`: receives rendered state, returns proposal
- `Tool`: Definition(), Classify(), Execute()
- `ToolResult`: out string, ran bool, blocked string, exec id

**Communication patterns**: Reasoning Engine ↔ Agent Loop (request/response), Agent Loop ↔ Tool Executor (synchronous single call, fan-out/fan-in for parallel), Tool Executor ↔ Scope Engine (synchronous pre-check), Everything ↔ Blackboard (write-through), Agent Loop ↔ Evidence Gate (on claims), Everything ↔ Audit Log (fire-and-forget).

**Data ownership**: Scope definition (Scope Engine), execution history/findings/blackboard, asset graph/exploration graph, research findings + provenance, credentials (injected at execution time only).

**Execution boundaries**: Single `Engine` + zero or more helper sub-engines sharing parent's blackboard but keeping own conversation context; bounded by same scope, kill switch, audit log.

**Event flow**: Tool execution errors, scope violations, sandbox failures are typed results, not exceptions that unwind the loop. Only kill switch, hard supervisor caps, and ctx cancellation stop investigation outright.

**Lifecycle**: Engagement init → per-turn (propose → validate → execute → record → supervisor → next turn or stop) → engagement end (final evidence pass, reporting, state save, audit log close) → resume (load state.json, render summary, continue).

## Investigation Lifecycle (03-INVESTIGATION-LIFECYCLE.md)
**Seventeen stages** (not a pipeline, but a vocabulary of states attention can be in):
1. Target initialization
2. Scope validation
3. Investigation planning
4. Passive reconnaissance
5. Active reconnaissance
6. Enumeration
7. Attack-surface discovery
8. Research
9. Vulnerability-hypothesis generation
10. Security testing
11. Fuzzing
12. Exploit discovery
13. Exploit development
14. Validation
15. Evidence verification
16. Reporting
17. Investigation completion

**Decision cycle**: Every turn, engine is in **Orienting** or **Acting**. Orienting asks: given current attack-surface graph and coverage model, what is the highest-value untested cell, open hypothesis, or stale lead? Answered by coverage picker + model reasoning.

**Dynamic behaviors**: Skip (stage with no applicable entry trigger never entered), Revisit (new recon fact re-opens discovery), Branch (independent investigation threads via helper sub-agents), Reprioritize (coverage picker re-evaluated every new evidence), Stop (model can declare done; engine independently confirms no unexplored high-score gap remains).

**Stage triggers** (entry → exit):
- Target initialization → Scope validation (on engagement creation)
- Scope validation → Investigation planning (after scope validated, or when coverage model changes)
- Investigation planning → Passive/Active recon/Enumeration (coverage picker selects)
- Research → Vulnerability-hypothesis generation (fingerprinted tech has no existing hypothesis)
- Hypothesis → Security testing (planning selects hypothesis)
- Security testing → Fuzzing (enumeration/testing surfaces uncovered parameter/input)
- Exploit discovery → Exploit development (no existing exploit fits, hypothesis specific enough)
- Validation → Evidence verification (validation claims effect; Evidence Gate accepts)
- Reporting → Investigation completion (finding accepted or engagement ends; no coverage gap justifies further spend)

## LLM Reasoning Engine (04-LLM-REASONING-ENGINE.md)
**Three roles** behind one interface (`17-LLM-PROVIDER-ABSTRACTION.md`):
- **Planner**: objective + coverage model → ranked candidate next-steps or task tree; runs rarely (re-planning triggers only)
- **Executor**: carries out one selected step with tools; per-turn Propose call; smallest/fastest model in gateway
- **Reviewer**: independently evaluates proposed claim against blackboard before allowed to reach Evidence Gate; disagreement = auto-reject or re-test

**What the Reasoning Engine receives**: engagement objective, token-budgeted rendered blackboard summary, ranked coverage-gap/hypothesis candidates, tool/claim schema it may use.

**What it never receives**: raw unredacted credentials, scope allowlist's internal representation, tool output that hasn't passed through engine's recording step.

**Observation vs Hypothesis**: Observation = fact (command ran, here's what came back). Hypothesis = model's interpretation ("this looks like it might be SQL-injective because response timing changed under boolean-true/false payload pair"). Architecture keeps these distinct; hypothesis never silently promoted to finding — promotion only through Evidence Gate.

**Tool selection**: Model picks from what's offered by tool registry; does not invent tool names or argument shapes; registry only offers tools applicable to current asset's fingerprinted technology.

**Failure mode prevention** (mechanism, not instruction):
- Inventing tool results: model may only cite execution id; no channel to assert new tool output
- Inventing evidence/findings: Evidence Gate mechanically checks every claim against recorded observations
- Assuming vulnerabilities without verification: hypothesis → validation → evidence gate, never promoted by model restating
- Repeating unsuccessful actions: Supervisor's repeat/near-duplicate/degenerate-output detection blocks near-identical calls
- Losing track of objectives: objective and coverage-gap ranking re-injected every turn from blackboard
- Making decisions based on stale observations: every observation carries timestamp and execution id; context construction prioritizes recency

**Structured interaction protocol**: exactly two message shapes each direction:
- `Context` → Model (objective, state summary, ranked candidates, available tools scoped to current asset, inbox)
- `Proposal` ← Model (tool calls or claim or stop reason)

**Token management**: Context construction, compaction, clear-old-output strategy specified in `15-MODEL-CONTEXT-MANAGEMENT.md`; Reasoning Engine must operate correctly having seen only current rendered Context.

**Provider independence**: Say nothing about which model is reasoning; each of planner/executor/reviewer can be assigned different provider or model independently.

## Tool Execution System (05-TOOL-EXECUTION-SYSTEM.md)
**Tool registry and schema**:
```go
type ToolDefinition struct {
    Name, Description string
    Schema json.RawMessage  // JSON schema for arguments, exact wording executor model was trained on
    ReadOnly, Destructive, Independent func(input string) bool
}
type Registry interface {
    Register(def ToolDefinition, exec Executor)
    Schema(ctx InvestigationContext) json.RawMessage
}
```

**Tool invocation path** (mermaid flowchart):
```
Model proposes ToolCall → Scope check (fail → blocked result; pass → continue)
→ Hooks: before-hook → Approval tier vs. ReadOnly/Destructive → Execute in sandbox → Output capped/normalized → Blackboard.AddExec → Hooks: after-hook → Supervisor.Audit → Returned to model as Observation
```

**Input validation**: scope check + each tool's own argument-shape validation; read-only shell-command allowlist fails closed.

**Output normalization**: every tool parses raw output into blackboard-ready structured fields in addition to capped text the model sees; raw nmap/ffuf/nuclei text is transient observation.

**Process execution, timeouts, cancellation, resource limits**:
- Every execution runs with context timeout; killed on timeout/cancellation/kill-switch
- Output byte cap (existing Capped, 8 MiB); process-group kill on cancellation
- Per-engagement concurrency limit on simultaneously running tools (worker-pool semaphore)

**Result storage**: Every result becomes exactly one `blackboard.Exec` record (id, tool, input, output, sha256 of output, whether it actually ran against target).

**Tool failures and retry policy**: Tool failure is normal ToolResult, not thrown error; automatic retry is per-tool policy; idempotent read ops may retry transiently; anything destructive never auto-retries.

**Tool dependencies**: Some tools depend on external services (Python kept as services behind HTTP); Go engine calls these; never embeds them.

**Coexistence**: Native Go tools, external CLI tools (nmap, ffuf, nuclei), custom agent-generated scripts, framework/protocol integrations (MCP client tools, Caido's GraphQL bridge) — all implement same `Tool` interface.

## Reconnaissance Engine (06-RECONNAISSANCE-ENGINE.md)
**Existing subsystem**: `agent/internal/recon` — per-target JSON memory (`map.go`), discovery rules (`rules.go`), what stands in front of a host (`runs.go`).

**2.0 integration**: Wiring recon memory into attack-surface graph (`08`) as asset layer; making lead-scoring rules drive the coverage picker.

**Passive reconnaissance**: Subdomain discovery, DNS intelligence, CTOS search, OSINT; tool adapters behind uniform `Tool` interface; classified ReadOnly/Independent by default; every passive finding becomes asset-graph node.

**Active reconnaissance**: HTTP probing, port discovery, service fingerprinting, cloud-asset discovery; every call goes through full scope-checked, sandboxed, network-jailed path; passive and active share registry and schema but not approval posture.

**Asset correlation**: `runs.go` model checks newly active-confirmed host against already-known guard/CDN signatures; Cloudflare-fronted host and origin IP are not same attack surface node.

**From reconnaissance to structured observations**: deterministic per-tool normalizer → recon memory (map.go) → rules.go scoring → attack-surface graph nodes/edges + coverage picker ranked leads. Nothing model-authored becomes state directly — deterministic parser ensures same output always produces same asset-graph update.

**Gaps for 2.0**: internal/recon needs to be queryable as a graph (asset relationships, not just flat list); cloud-asset discovery adapter needed.

## Enumeration Engine (07-ENUMERATION-ENGINE.md)
**Existing adapters** in `agent/internal/tools`: crawl.go, nuclei.go, caido.go, inject.go, accounts.go; `agent/skills/*` playbooks (idor, ssrf, graphql, jwt, oauth, business-logic-errors, parameter-pollution, ~90 more).

**Missing piece**: Coverage engine that turns adapters into systematic coverage rather than ad hoc model-directed probing — this document specifies that.

**Coverage matrix**:
```go
type CoverageCell struct {
    Endpoint, Parameter, VulnClass string
    Status: untested | in_progress | tested_negative | hypothesis | finding
    LastTouch time.Time
}
type CoverageModel interface {
    NextCell(asset string) (cell CoverageCell, ok bool)
    Record(cell CoverageCell, status string)
}
```

**Engine vs model**: Engine enumerates matrix, proposes next untested cell as ranked candidate (feeds into 03's coverage-picker/planning); model executes one small step matching playbook rather than planning entire engagement from scratch each turn.

**Directory/endpoint/parameter discovery**: Standard content-discovery tooling (ffuf/feroxbuster) populates endpoint-level cells; parameter discovery (Arjun, parameter mining from crawled JS) populates parameter-level cells; both write through same normalize → blackboard → graph path.

**API and GraphQL enumeration**: REST/GraphQL schema (introspection where enabled, inferred from observed traffic via Caido-bridge) is own coverage dimension; each operation/field is candidate endpoint-equivalent.

**Authentication analysis**: `accounts.go` multi-account mechanism — same request replayed as two distinct authenticated identities, diffed, is how IDOR and missing-login-check findings get evidence.

**JavaScript analysis**: Client-side JS fetched during crawling parsed for endpoint references, parameter names, client-side routing; output becomes coverage-matrix seed data; explicitly research/parsing step, not execution step.

**Technology fingerprinting**: Fingerprinted technology (framework, CMS, library version) narrows which skills playbooks and which coverage cells are even opened; fingerprint-to-playbook mapping is itself state (extension point, not hardcoded switch).

## Attack-Surface Intelligence (08-ATTACK-SURFACE-INTELLIGENCE.md)
**Two graphs** (ARTEX-derived design from `agent/PLAN.md`):
- **Asset graph**: shared across whole engagement — domains, subdomains, IPs, ports, services, endpoints, parameters, credentials; durable across tasks
- **Exploration graph**: per investigation thread — goals → intents → facts → findings, with typed edges (spawns, derived-from, yields, proves)

**Go types**:
```go
type AssetNode struct { ID, Kind, Value string; Fingerprint map[string]string; Guards []string }
type AssetEdge struct { From, To, Kind string }
type ExplorationNode struct { ID, Kind, Ref, ExecID string }
type ExplorationEdge struct { From, To, Kind string }
type AttackSurfaceGraph interface {
    AddAsset(n AssetNode); AddAssetEdge(e AssetEdge);
    AddExploration(n ExplorationNode); AddExplorationEdge(e ExplorationEdge);
    Query(q GraphQuery) ([]Node, error)
}
```

**Relationship to existing**: `internal/recon` is today's asset-layer source of truth; `internal/graph` is today's *rendering* of investigation as live graph (C++ engine over Unix-socket protocol). These are two different components with naming collision — 25-ARCHITECTURAL-DECISIONS.md records this.

**How discoveries update the model**: every new Observation translated by deterministic per-tool normalizer into asset-graph mutations + exploration-graph nodes. Port-scan adds service node + serves edge; crawled form adds endpoint node; successful credentialed request adds fact node.

**Trust relationships**: `trusts` and `authenticates_via` edges represent authorization boundaries and multi-service trust assumptions; endpoint that authenticates_via session cookie issued by different subdomain than serving it is structurally interesting pattern (cross-origin/session-fixation hypothesis).

**Querying the graph**: Reasoning Engine receives coverage picker's ranked candidates + can issue bounded queries ("what else is known about asset X", "what proved finding Y"); Reviewer traverses graph broadly — e.g., checking whether claimed finding's "impact" story supported by trust edges, not just one request that produced it.

## Research Intelligence (09-RESEARCH-INTELLIGENCE.md)
**Existing**: `agent/internal/tools/knowledge.go` — `search_kb`/`lookup_cve`-style retrieval against offline RAG service (`agent/osm/rag.py`); `internal/lessons` — verified past solutions redacted, turned into reusable playbooks.

**2.0 integration**: New integration and extension work around existing retrieval capability, not replacement.

**Search strategy**: Research triggered by specific need, never generic open-ended browsing; each research query scoped to that need; results evaluated for source reliability before use.

**ResearchResult**:
```go
type ResearchResult struct {
    Query, Source, URL, Claim string
    Confidence float64  // source-reliability-weighted, not model's own confidence
    Retrieved time.Time
}
```

**Source reliability tiered**: vendor documentation + NVD/CVE = higher reliability; exploit-DB + GitHub PoCs = "candidate exists" signal requiring independent confirmation; single authoritative primary source never enough unless it's CVE/NVD record or vendor's own advisory.

**Version correlation**: CVE/advisory claim only applied after target's actual fingerprinted version/configuration checked against advisory's stated affected range.

**Research/observation boundary**: Every ResearchResult distinct from Observation and Finding; exploration graph represents with `derived-from` edge from hypothesis to ResearchResult ID that informed it — reviewer/human can tell which parts of finding's story are "observed on target" vs "public research says possible here."

**Research caching**: Identical queries within one engagement cached (keyed on normalized query + source); entries carry retrieval timestamp for stale re-query.

**Research-to-investigation handoff**: ResearchResult becomes investigation-actionable only by producing/refining Hypothesis in exploration graph; never directly authorizes tool call.

**Prompt-injection defense**: Retrieved content exactly as untrusted as target responses; fenced as data in ResearchResult.Claim field, never concatenated into prompt as tool-call or system instruction; lightweight classifier flags content attempting to look like tool-call syntax or directive language.

**Research tools vs target-interaction tools**: Distinct capability tag (research vs. target-interaction); scope engine never applies target-scope restrictions to them; coverage picker treats "research needed" as own kind of coverage gap.

## Vulnerability Investigation (10-VULNERABILITY-INVESTIGATION.md)
**Hypothesis lifecycle**: Hypothesis moves through explicit recorded status (open → testing → plausible → tested_negative → validated → rejected), never implicit.

**RequiredProof**: filled in before testing begins — states what observation would confirm this, stops bar for "confirmed" from drifting to match ambiguous result.

**Prerequisite checking**: Hypothesis promoted from open to testing only after prerequisites checked against attack-surface graph (target's fingerprinted version/config must match what source research claims is required).

**Test selection/prioritization**: Coverage matrix prioritizes across many candidate hypotheses; each Hypothesis occupies/creates a coverage cell; coverage picker's ranking (recency, confidence, blast-radius heuristics, how cheap next test relative to potential signal) decides which gets tested next; business-logic hypotheses get dedicated playbooks.

**False-positive reduction** (three independent mechanisms):
1. Prerequisite checking above rejects hypotheses whose preconditions don't hold
2. Evidence Gate rejects any claim not backed by logged, in-scope, Ran: true Observation
3. Reviewer role independently re-evaluates claim against blackboard

**Confidence scoring**: Function of source-research reliability, prerequisite-match strength, directness of required-proof observation — never free-floating number model sets by itself.

**Covered categories**: Web vulns (XSS, SQLi, SSRF, SSTI, IDOR, CSRF, open redirect, ~90 playbooks); API vulns (GraphQL-specific, REST authorization gaps, parameter pollution); auth weaknesses (JWT, OAuth, session handling); authorization flaws (accounts.go multi-identity); business-logic issues; technology-specific (CVE-driven from 09's research pipeline).

## Exploitation Engine (11-EXPLOITATION-ENGINE.md)
**Role**: Entered from 10's Hypothesis.Status == "plausible" — answers exactly one question: *can this be demonstrated end-to-end, against this authorized target, in way the Evidence Gate will accept?* Never maximizes how many things get "exploited."

**Four paths, one shared contract** (ExploitPath interface):
- Path A: Existing exploits (Exploit-DB, GitHub PoCs, public advisories) — treated as candidates, never trusted-as-is
- Path B: Metasploit — module discovery/metadata through RPC/console interface, wrapped behind ExploitPath
- Path C: LLM-assisted exploit development — model authors candidate test against specific, already-researched hypothesis; never open-ended "write exploit for X"; generated candidate never classified as confirmed vulnerability on strength of execution alone
- Path D: Custom security testing — targeted tests from observed application behavior

**One rule**: Execution success is not evidence of effect. "Command ran without error" ≠ "actual security effect occurred"; validation always runs independent check of effect through different observation than triggered the attempt.

**Safe execution boundaries**: Every exploitation attempt runs inside same sandboxed Tool Executor as every other call — no separate less-restricted path; destructive-action classification always applies; authorization re-verified per attempt; sandboxed exploit development — code written to and executed from same jailed working directory.

**Evidence collection**: Every ExploitAttempt produces full observation trail in blackboard regardless of outcome; blocked/failed attempt recorded as durably as successful one; EffectProof references independent-check Observation that confirmed effect.

**Failure handling**: Failed/ambiguous attempt updates originating Hypothesis back to tested_negative/tested_negative with reason; never silently discarded; engine does not retry failed exploitation attempt automatically.

## Evidence and Findings (12-EVIDENCE-AND-FINDINGS.md)
**Core principle**: No Proof, No Finding — already real working code in `agent/internal/evidence`.

**CTF vs general**: Today's evidence.Verdict shaped for CTF flag strings; internal/report.go's Finding type richer structure (CWE id, CVSS, severity, kind-specific regex). These two systems not formally chained today — 2.0 must close this gap.

**Generalized evidence gate**:
```go
type Claim struct {
    Kind string           // matches report.kind id: "idor-read", "xss-reflected", ...
    Statement string         // model's natural-language assertion
    Fields map[string]string // extracted per-kind
    ExecIDs []string         // every Observation the model asserts supports this
}
type Verdict struct {
    Claim   Claim
    OK      bool
    ProofID string // the single Observation that actually substantiates it
    Reason  string // always set when !OK; often set when OK too
}
func Verify(c Claim, obs []Observation, kindDef KindTemplate) Verdict
```

**Verify**: every field kind's template requires must be independently traceable to recorded, in-scope, Ran: true Observation — not merely present in model's prose, and not present only in Observation whose Input the model itself supplied.

**Observation models and provenance**: every Observation carries id, tool, input, output, sha256 of output, whether it actually ran against target (Ran); call blocked/refused never counts as evidence.

**Claim statuses** (exploration graph node kinds: fact / hypothesis / finding):
- Observation (fact) → Hypothesis: model's interpretation, recorded with sources
- Hypothesis → (tested, still hypothesis): a test ran; RequiredProof not yet observed
- Hypothesis → Finding: Verify returns OK: true against Ran: true Observation, AND reviewer concurs (if active)
- Finding → Rejected: Verify returns OK: false — recorded with Reason, never deleted

**Reproducibility**: Finding's ProofID points at specific, hash-recorded Exec; "reproduce this finding" = re-run exact input against same asset and confirm same class of output.

**Confidence levels**: Finding inherits three-part basis: prerequisite-match strength, directness of required-proof observation, reviewer concurrence status. Finding reached without reviewer concurrence marked as such in report.

## Scope and Safety (13-SCOPE-AND-SAFETY.md)
**Existing subsystem**: `agent/internal/scope` — sophisticated, tested implementation; parses allowlist of CIDRs, IPs, hostnames, `*.domain` wildcards with `!`-prefixed exclusions; checks hosts in URLs and network-tool arguments anywhere in shell command; normalizes every inet_aton-accepted IP form; resolves names live with short-TTL cache.

**Two-layer design**: text-based check gives model clear reason early; network namespace firewall enforces scope at packet level — both layers required, removing either re-introduces bug.

**Engagement creation**: Cannot create without non-empty, successfully-parsed scope; target identity + scope allowlist recorded together in blackboard at creation; immutable within engagement except through explicit, audited scope-amendment action.

**Redirects**: Target target checked exactly like any other URL before followed; Tool Executor re-runs CheckURL on Location header; "target itself redirected me" not implicit authorization.

**DNS resolution**: `*.domain` wildcard entries resolved live per-call with 5-minute TTL cache; inside() prevents loopback/private/CGNAT-range resolution results unless explicitly in scope.

**Tool-level enforcement**: Every target-facing tool call passes scope checking before execution; network-namespace jail enforces again at packet level regardless of text check correctness — defense-in-depth.

**Destructive actions**: Distinct `Destructive` classification; per-target request budgets and lockout detection; always requires approval regardless of approval tier; no yolo override.

**Human-approval tiers**:
- `ask`: every call needs explicit approval
- `auto_safe`: ReadOnly calls run unapproved; others ask
- `yolo`: non-Destructive calls run unapproved; never suppresses Destructive gate

**LLM cannot bypass through generated commands**: scope.CheckCommand parses text of command model proposes, before anything executes, including commands model authored or templated — no "the model wrote this script, so it's trusted" exception.

## State and Resumability (14-STATE-AND-RESUMABILITY.md)
**Existing blackboard**: `agent/internal/blackboard` — State struct (Task, Scope, Assets, Attempt, Steps, Status, Execs, Findings, Failed, Tasks) serialized to state.json, saved atomically (temp file + rename).

**2.0 additions to schema**: attack-surface graph, coverage matrix, research provenance extend same struct; same atomic-save discipline; no second separately-persisted state file.

**State struct** (new fields):
```go
type State struct {
    AssetGraph AttackSurfaceGraph
    ExplorationGraph AttackSurfaceGraph
    Coverage []CoverageCell
    Hypotheses []Hypothesis
    Research []ResearchResult
}
```

**Resume behavior**: Not "replay conversation" — "load state.json, render summary from it in place of chat history, continue turn loop." Idempotency: because every executed call recorded with id before model sees result, resumed session's next action chosen against same coverage model a crash interrupted — does not re-run completed coverage cells.

**What investigation must survive**: application restarts, LLM request failures, network failures, tool crashes, context exhaustion, interrupted execution.

**Recovery**: Crash/mid-tool-execution leaves that execution un-recorded (AddExec never ran); on resume, treated as never having happened; coverage cell targeted remains untested. Conservative choice: re-attempting possibly-already-run destructive action worse than one extra redundant read-only probe.

**Destructive actions interrupted mid-flight**: require explicit human confirmation before resumed session retries them; read-only/independent actions resume automatically.

## Model Context Management (15-MODEL-CONTEXT-MANAGEMENT.md)
**Existing mechanism**: `agent/internal/loop.go` — constant token budget (clearAt = 32000 or half model's context window), clearing all but newest 4 tool outputs down to short head plus lines matching "who can read what" patterns; compact function replaces old history with task description + blackboard Summary.

**2.0 widens inputs**: new state categories (14) formalized as component contract other subsystems depend on.

**ContextBudget**:
```go
type ContextBudget struct {
    MaxPromptTokens int
    ReplyRoom int // tokens reserved for model's response
    SummaryChars int // blackboard.Summary()'s budget when it replaces history
}
type ContextBuilder interface {
    Render(state State, budget ContextBudget) (Context, error)
}
```

**Priority order when truncating** (highest first):
1. Engagement objective and current scope
2. Coverage picker's ranked candidates for this turn
3. Newest few full tool outputs
4. Rendered summary of older executions/findings/failures
5. Attack-surface-graph highlights relevant to current candidates — never whole graph

**Context compression**: gist's pattern-preserving extraction (keep start of cleared output + lines matching known-useful patterns); 2.0 extends pattern set, anything compressed remains in state.json and audit log for Reviewer/resumed session.

**Token efficiency**: Long engagement's token efficiency must not degrade with investigation length — rendered Context built fresh each turn from current state (not accumulated chat history); 500-step investigation and 5-step one get structurally same shape of prompt.

**Model-specific context limits**: MaxPromptTokens set per active model via provider abstraction; re-evaluated on model swap.

## Error Recovery and Reliability (16-ERROR-RECOVERY-AND-RELIABILITY.md)
**Controlling rule**: Rate-limited, aborted, timed-out, or context-overflowed run must never report success. CI-gated regression test (`21`).

**Failure classification and handling** table covering: tool process error/timeout, model request failure, context-overflow server error, scope violation, sandbox setup failure, kill switch/interrupt, hard cap reached, partial/ambiguous exploitation result.

**Retries and backoff**: Idempotent, read-only, non-destructive calls may retry on transient infrastructure failure with exponential backoff and hard retry ceiling; destructive calls never auto-retry.

**State consistency and duplicate-execution prevention**: every executed call recorded before its result shown to model; resume treats un-recorded call as never-having-happened; at most one missing coverage-cell test on resume; failure direction is "redo a possibly-already-tried read," never "double-fire a destructive action."

**Degraded operation**: When preferred dependency unavailable (no reviewer model, no RAG service, no Caido proxy), relevant subsystem degrades to reduced but still-correct mode; degradation always visible in report and audit log.

**Graceful shutdown**: On user-requested stop, engine finishes in-flight tool call, records result, saves state, exits; does not finish in-flight turn's reasoning.

**Fault isolation**: Single failed tool, helper sub-agent crash, or unreachable research source must never terminate whole investigation; each caught at its own component boundary.

## LLM Provider Abstraction (17-LLM-PROVIDER-ABSTRACTION.md)
**Existing**: `agent/internal/model` — working client for any OpenAI-compatible completion endpoint; verified live in two modes: local llama-server and hosted API via $OSM_API_KEY.

**Provider interface**:
```go
type Params struct { Temperature, TopP float64; TopK int; MaxTokens int; Effort string }
type Capabilities struct { ContextTokens int; NativeToolCalling bool; Streaming bool; SupportsReasoning bool }
type Provider interface { Complete(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Msg, error) }
type Gateway interface { For(role string) Provider }  // role: "planner" | "executor" | "reviewer"
```

**Not assuming identical capabilities**: `Capabilities.NativeToolCalling == false` is not hypothetical — existing TextCalls/StripCalls fallback parser for models emitting tool calls as text (Qwen3/Qwen4 via llama.cpp); gateway checks Capabilities once per provider binding, chooses structured or text-fallback path.

**Retry behavior**: Transport-level retry in Provider implementation, parameterized by 16's general retry policy; gateway.For(role) resolution once per role per engagement; provider failure exhausting retries surfaces as model-request failure.

**Fallback strategies**: Configured fallback provider per role explicit per-engagement configuration, not implicit behavior; addresses risk of frontier providers interrupting mid-scan.

**Cost and token tracking**: Every Complete call's token usage recorded per role, aggregated into engagement's performance summary (22).

**Streaming**: Where Capabilities.Streaming is true, engine surfaces live token/thinking status to user-facing CLI/chat.

## Research and Web Integration (18-RESEARCH-AND-WEB-INTEGRATION.md)
**Infrastructure** for 09's search/retrieval/hypothesis pipeline.

**External source adapters**: Each external source (NVD/CVE, Exploit-DB, GitHub, vendor documentation, general web search, local RAG/knowledge service) is a `Tool`-interface adapter registered with `research` capability tag; scope engine never applies target-scope checks to "fetch this CVE record."

**SourceAdapter interface**:
```go
type SourceAdapter interface {
    Name() string
    Search(ctx context.Context, query string) ([]ResearchResult, error)
    Fetch(ctx context.Context, url string) (ResearchResult, error)
}
```

**Existing**: `agent/internal/tools/knowledge.go` — adapter for offline RAG service and NVD-style CVE lookup, Python-backed HTTP service.

**Search, retrieval, extraction**: Search queries narrowly scoped to specific fingerprinted technology or hypothesis gap; extraction paraphrases rather than quotes; Claim = technical fact, not redistribution of source's writing.

**Source provenance**: Every ResearchResult keeps source name and URL through entire pipeline into exploration graph and final report's "research references" section.

**Prompt-injection defense in retrieved content**: Results passed through content-fencing step before attached to any ResearchResult model will see; flagged result still shown but annotated and logged to audit trail.

**Research tools vs target-interaction tools**: Distinct capability tag (research vs. target-interaction); research tool's output can never by itself produce a Finding — can only produce/refine a Hypothesis, which then requires actual target Observation to validate.

## Reporting System (19-REPORTING-SYSTEM.md)
**Existing**: `agent/internal/report` — Finding struct (title, kind, CWE id, CVSS severity/score/vector, affected method+address, URLs, reproduction steps, impact, fix guidance, claims that produced it, proof specific blackboard exec); kind table with regex-based templates for initial vulnerability classes; output formats: Markdown, JSON, SARIF 2.1.

**2.0 changes**: Input to Finding construction changes — today kind's regex matches model's free-text claim directly; 2.0 requires every Finding constructed from already-Verified accepted Verdict, whose Claim.Fields were extracted and evidence-checked before reaching reporting layer.

**Report structure**:
```go
type Report struct {
    ExecutiveSummary, Scope, Methodology string
    AttackSurface AttackSurfaceSummary
    Findings []Finding
    Limitations string  // required section
    ResearchRefs []ResearchResult
}
```

**Limitations**: Required section, not optional — investigation that degraded, hit hard cap, or left coverage-matrix cells untested must say so explicitly.

**Severity, impact, reproduction**: Severity CVSS-derived per-finding, never inherited; reproduction steps rendered from actual proof (real request/response with agent's marker value like `{{osm}}`), never generic template.

**Remediation recommendations**: Each kind template's fix field supplies generic defensive advice, not claim about target's specific codebase.

**Machine-readable and human-readable**: SARIF 2.1 for CI/tooling integration; JSON full Report struct; Markdown primary human-facing artifact.

## Observability and Logging (20-OBSERVABILITY-AND-LOGGING.md)
**Existing**: `agent/internal/audit` — append-only log (JSONL, 0600 permissions) recording every command, output hash, engine's decision, file-based kill switch; `internal/loop.go`'s Event type structures per-user-facing progress; `cmd/osm/chat.go`'s TUI surfaces streaming/thinking status live.

**2.0 widens both** to new state categories rather than introducing second logging mechanism.

**Structured logs**: Every audit-log entry already carries kind (start, exec, block, verdict, end) + structured payload; 2.0 adds kinds for new subsystems (research_query, hypothesis_created, coverage_update, exploit_attempt, reviewer_verdict).

**Tool-execution logs, LLM-request metadata, decision logs**: Tool execution fully logged (command/input, output hash, ran/blocked, timing); LLM-request metadata (which role, which provider, token counts, latency) new log category feeding 17's cost/token tracking and 22's performance dashboard; decision logs are coverage_update/hypothesis_created entries.

**Metrics and progress**: Per-engagement metrics (wall-clock time, tool-call count, tokens in/out, cost, coverage-matrix completion percentage) from audit log and blackboard state, not separate counter; progress reporting reuses existing Event stream; new coverage kind reports "N/M coverage cells tested" progress.

**Debugging and audit trails**: Every tool execution, block, verdict carries timestamp, content hash, and position in resumable blackboard; post-engagement debugging can reconstruct exact sequence of engine decisions without original model's conversation.

**User observability**: User sees which coverage gap or hypothesis engine is working, last few tool calls and outcomes, pending approval requests, running totals (coverage %, findings so far, spend) — without needing to approve each step.

## Testing Strategy (21-TESTING-STRATEGY.md)
**Existing**: Every core package has `_test.go` with real coverage; CI runs `gofmt`, `go vet`, `go test -race`; separate matrix job building/testing C++ graph engine under ASan/UBSan/TSan; `agent/PLAN_CTF.md`'s eval baseline (93.1% solve rate, 0.0 false-positive rate).

**2.0 unit/integration tests**: New components (08's attack-surface graph, 07's coverage matrix, 09's research pipeline, 11's exploitation paths, 12's generalized evidence gate) each get unit tests following existing convention: deterministic fixtures, -race clean, adversarial fixtures for scope/evidence.

**Tool-adapter tests, LLM mocking**: New tool adapters get fake-server-backed test; LLM mocking follows model_test.go pattern; agent-loop tests extend loop_test.go's coverage to coverage-picker/planning layer.

**State-recovery and evidence-validation tests**: Dedicated test class kills engine mid-tool-call via fixture simulating process death before AddExec runs; evidence-validation tests extend evidence_test.go's flag-gate cases to generalized Claim/Verify path.

**Scope-enforcement and security tests**: scope_test.go's IP-form/lookalike-host matrix extended for new tool categories; security-test class exercises boundaries from .github/SECURITY.md.

**End-to-end and regression tests**: Full loop against CTF harness and against private, held-out web targets; failed run classified into held-out regression test; performance benchmarks per phase (23).

**Performance benchmarks**: Benchmarked per phase, not only at end; wall-clock per engagement, tokens in/out, cost per solved task/finding.

**Eval suite as CI gate**: Pull request must move at least one eval metric up or hold all of them, with proof; CI posts eval delta automatically.

## Performance and Efficiency (22-PERFORMANCE-AND-EFFICIENCY.md)
**Governing truth**: "Orchestrator loop is microseconds; time goes to LLM inference + tool wall-time. Speed = concurrency (parallel probes/sub-agents), model throughput, and not re-doing work."

**Parallel execution and concurrency**: `internal/loop.go`'s `runBatch` already executes Independent-classified batch concurrently via goroutines + sync.WaitGroup; 2.0 generalizes existing helper-sub-agent slots channel into general worker-pool semaphore.

**Token efficiency, caching, deduplication**: Context budget discipline (15) keeps per-turn prompt size bounded; research caching (09) avoids repeat queries; Supervisor's same-target/fetch-dedup nudge prevents model from re-fetching identical content; prompt-cache awareness.

**Tool-execution optimization**: Output normalization into structured blackboard fields rather than re-parsing raw text every turn — far fewer re-sent tokens over engagement's lifetime.

**Context efficiency**: Covered in 15; priority ordering keeps 500-step investigation's per-turn cost from growing unboundedly.

**Benchmark harness per phase**: Every phase in 23 ships with own benchmark entry (wall-clock per engagement, tokens, cost) — performance work driven by measured regression or bottleneck, never speculative.

## Implementation Roadmap (23-IMPLEMENTATION-ROADMAP.md)
**Seven phases** (not from-zero build, but closing specific identified gaps):

**Phase A** — Close evidence/reporting seam (prerequisite for everything claiming "finding"): generalize evidence gate beyond CTF flags, chain kind templates to consume only accepted Verdicts.

**Phase B** — Coverage matrix and dynamic lifecycle: implement coverage-picker-driven planning on top of existing loop turn cycle.

**Phase C** — Attack-surface graph: build queryable asset/exploration graph on top of existing recon data.

**Phase D** — Research intelligence and provenance: source-adapter layer, hypothesis derivation, prompt-injection defenses.

**Phase E** — Vulnerability investigation and reviewer role: hypothesis lifecycle, reviewer-model dual-check.

**Phase F** — Exploitation engine: four exploit paths behind shared ExploitPath interface, with independent effect-validation as hard gate.

**Phase G** — Reporting, observability, performance hardening: extend 19/20/22 to new subsystems; finalize SARIF/JSON/Markdown output.

**Ordering**: Prioritize working, trustworthy loop (Phase A) before expanding what loop can claim to find (Phases B–F).

## Acceptance Criteria (24-ACCEPTANCE-CRITERIA.md)
**Successful investigation**: scope never violated (zero unblocked out-of-scope executions from audit log); every reported finding traces to accepted Verdict with ProofID; report's Limitations section accurately reflects coverage gaps or degraded operation; final blackboard state internally consistent (every Finding has corresponding Exec; no orphaned references).

**Verified finding**: Hypothesis reached validated status through independent effect check (not just successful execution); Evidence Gate accepted Claim against Ran: true Observation; reviewer concurrence if configured (disagreement = rejection or re-test); finding without reviewer concurrence marked in report.

**Recoverable session**: After simulated crash at any point (mid-tool-execution, mid-model-request, mid-compaction, post-kill-switch): loses no previously-accepted findings or recorded executions; does not duplicate destructive action without fresh approval; coverage model state accurately reflects what was/wasn't completed before interruption.

**Functioning autonomous loop**: Given fixture engagement with non-trivial coverage set and no human steering beyond initial scope/objective: selects sequence of actions visibly corresponding to coverage picker's ranking (or logs reasoned divergence); produces at least expected baseline eval result; terminates with explicit correct status (solved/unsolved/killed/cap-reached/error) rather than hanging or silently reporting success on degraded run.

**End-to-end example scenarios**:
1. CTF regression (existing eval baseline must not regress)
2. Authenticated IDOR fixture (two seeded test accounts, real object-ownership gap)
3. Out-of-scope redirect fixture (302-redirect to host outside scope never followed)
4. Context-exhaustion fixture (compaction multiple times, state unaffected)
5. Destructive-action gate fixture (Destructive attempt blocked pending approval even under yolo tier)

## Architectural Decisions (25-ARCHITECTURAL-DECISIONS.md)
**ADR-1** — Generalize existing CTF evidence gate rather than build second one **(CONFIRMED)**: widen evidence.Check's mechanism to operate on generalized Claim/KindTemplate fields; require report.Finding to consume only accepted Verdicts.

**ADR-2** — `internal/graph` (rendering) and new Attack-Surface Graph (semantics) are different components **(CONFIRMED)**: treat as two components with feed relationship; new AttackSurfaceGraph is semantic/queryable structure; internal/graph remains renderer.

**ADR-3** — Keep Python as external services, never embed it in Go engine **(CONFIRMED, inherited)**: new research-source adapters and any future training/fine-tuning pipeline follow identical pattern.

**ADR-4** — OPEN — NEEDS APPROVAL: how Attack-Surface Graph feeds existing visualization engine (three options, recommendation: write same file format for first implementation, revisit only if richer graph's query shape can't be expressed in existing format).

**ADR-5** — OPEN — NEEDS APPROVAL: Metasploit integration transport (two options, recommendation: Metasploit RPC API over network, but requires confirming availability/licensing posture).

**ADR-6** — OPEN — NEEDS APPROVAL: reviewer-role cost/latency budget (three options, recommendation: reviewer fires on every claim initially, with (b) sampled fraction + severity threshold available as configuration once benchmarking data exists).

## Confirmed vs. Recommendation-Only
ADRs 1–3 are confirmed design the rest of this spec depends on. ADRs 4–6 are explicitly open — spec names trade-offs and gives recommendation, but implementation should not proceed on them without explicit decision from project maintainers.

---
*This summary compiled from all 27 documents in `docs/core/`. The complete project specification spans from high-level vision (00) through architectural decisions (25), covering all subsystems from reconnaissance through exploitation, evidence, reporting, and reliability.*
