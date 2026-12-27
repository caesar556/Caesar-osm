# CAESAR / OSM --- Finalization & Reliability Hardening Plan

**Document type:** Implementation and acceptance plan\
**Phase:** Finalization --- no scope expansion\
**Target validation environment:** Existing authorized local lab
(`172.18.0.2`)\
**Primary outcome:** A stable, bounded, autonomous recon-to-report
workflow with no regression to working functionality.

------------------------------------------------------------------------

## 0. Authorization, Rules of Engagement, and Emergency Stop

**Purpose:** Make explicit what the rest of the plan assumes. Every
later phase refers to "the authorized target" and "existing scope
enforcement" as if the authorization itself is self-evident and the
kill switch is already proven. Neither should be taken on faith before
an autonomous, multi-finding, Metasploit-capable agent is allowed to
run unattended.

### Required before Phase 0 begins

-   A written rules-of-engagement (RoE) record exists for this
    acceptance run: authorized target(s), authorized techniques,
    explicitly excluded techniques or services (if any), authorized
    time window, and a named responsible owner. This is a precondition
    for the run, not an artifact produced by it.
-   The RoE record's scope matches the technical scope configuration
    (`172.18.0.2`) byte-for-byte. A mismatch here blocks the run; it is
    not a finding to be reported later.
-   An emergency-stop path is demonstrated **before** any autonomous
    multi-candidate run: a single operator action halts the
    orchestrator, prevents any new tool invocation from starting, and
    leaves in-flight actions to be reconciled by the existing resume
    logic (Phase 4), not killed uncleanly.
-   The owner who can invoke emergency stop, and how (CLI command,
    signal, file flag, etc.), is documented and tested at least once
    against a running assessment prior to the first unattended
    multi-finding run.

### Explicit non-goals (addition)

-   Do not run any phase of this plan, including Phase 0 baselining,
    against a target that is not covered by a current, matching RoE
    record.

**Exit criteria:** A signed-off RoE record and a demonstrated,
tested emergency-stop path both exist before Phase 1 begins.

------------------------------------------------------------------------

## 1. Mission and Scope

CAESAR/OSM is already at an advanced stage. The remaining work is to
close the reliability gap between the existing component-level
acceptance checks and a complete autonomous assessment executed through
the **normal orchestrator**.

The objective is to make the existing agent reliably complete this
lifecycle:

**Recon → Service Discovery → Finding Hypotheses → Evidence Gate →
Reviewer → Approved Validation Paths → Evidence Persistence → Report**

After validating one finding, the agent must continue assessing other
eligible parts of the in-scope attack surface. It must not stop after
the first finding, but it must also avoid repeating actions without a
justified reason.

This is a **finishing plan**, not a redesign or a new product roadmap.

### Explicit non-goals

Do not use this phase to:

-   Redesign the architecture or replace the orchestrator.
-   Introduce a new agent framework, workflow engine, database, queue
    system, or dependency without a demonstrated blocker.
-   Rewrite working modules for stylistic or theoretical improvements.
-   Add unrelated security features, scanners, integrations, dashboards,
    or reporting formats.
-   Weaken isolation, scope enforcement, authorization, Evidence Gate,
    Reviewer, or existing safety controls.
-   Change established CLI behavior, configuration formats, output
    structure, or public interfaces unless a verified defect requires a
    narrowly scoped compatibility-preserving fix.
-   Optimize for the number of commands executed. Optimize for useful,
    evidenced coverage.

Any proposed work outside the mission above must be deferred. It is not
automatically part of this release.

------------------------------------------------------------------------

## 2. Non-Negotiable Change-Control Rules

### 2.1 Preserve working behavior

Before changing a component:

1.  Identify its current behavior and callers.
2.  Record the relevant baseline tests and acceptance results.
3.  Add or identify a regression test for the behavior being protected.
4.  Make the smallest change that closes the demonstrated gap.
5.  Run the focused tests, then the relevant regression suite.
6.  Run the full acceptance workflow when the change affects
    orchestration, state, scope, execution, or reporting.

Do not refactor unrelated code in the same change.

### 2.2 No speculative rewrites

A component that is already working is not a candidate for replacement
merely because another design looks cleaner. Reuse existing abstractions
and persistence mechanisms.

If the existing design can safely support the requirement with a small
extension, prefer that over introducing a parallel subsystem.

### 2.3 Preserve compatibility

Unless a verified defect makes it impossible:

-   Preserve existing CLI commands and flags.
-   Preserve configuration compatibility.
-   Preserve existing report fields and artifact locations.
-   Preserve current status semantics and exit-code behavior.
-   Preserve existing plugin/provider interfaces.
-   Preserve existing sandbox and network-boundary behavior.

If a compatibility change is unavoidable, document the exact reason,
affected surface, migration behavior, and regression coverage before
implementation.

### 2.4 Stop on uncertainty

If a change risks weakening a security boundary or breaking a working
feature, do not silently proceed. Isolate the issue, gather evidence,
and choose the smallest safe fix. If no safe fix is established, leave
the existing behavior intact and report the blocker.

### 2.5 Secrets and credential hygiene

The agent will hold credentials or API keys for at least one provider
(Metasploit, and any recon/scanning tool that needs authenticated
access). None of the reliability work in this plan should widen how
those secrets are exposed:

-   Credentials and tokens are never written to the execution journal,
    evidence store, or report in plaintext. Redact before persisting,
    not after.
-   Attempt-ledger fingerprints (Phase 3) and resume checkpoints (Phase
    4) must not embed raw credential material in their fingerprint or
    checkpoint payloads.
-   If a provider call fails with an auth error, the failure is
    recorded; the credential itself is not echoed into logs as part of
    the error context.
-   This rule applies retroactively: if the existing system already
    logs secrets anywhere in the lifecycle above, that is a defect to
    fix under 3.x below, not an accepted baseline.

------------------------------------------------------------------------

## 3. Phase 0 --- Freeze and Record the Baseline

**Purpose:** Establish a known-good point before modifying the system.

### Required actions

-   Record the current commit, working-tree status, configuration,
    dependency versions, and relevant environment details.
-   Record the current test-suite result and existing acceptance
    evidence.
-   Start the existing local lab target and confirm its identity and
    address.
-   Confirm the authorized scope is exactly `172.18.0.2` for this
    acceptance run.
-   Record the current report, persisted state, evidence directory,
    execution journal, and process state.
-   Confirm there are no leftover processes or jobs from earlier runs.
-   Preserve a copy or immutable reference to the baseline artifacts.

### Baseline acceptance record

The baseline must identify:

-   Commit/revision and dirty-tree status.
-   Test counts and failures.
-   Existing known limitations.
-   Target identity and resolved addresses.
-   Scope configuration.
-   Existing artifacts and their hashes where practical.
-   Running processes before the test.
-   Tool/provider availability.
-   Persisted-state schema version (needed later to tell a genuine
    migration from accidental format drift — see Phase 4).
-   Available disk space, open file descriptor headroom, and memory
    headroom on the host running the orchestrator. A multi-hour,
    multi-finding run that is bounded by time and attempts but not by
    disk/FD/memory will still fail open under resource exhaustion.
-   Clock synchronization status (e.g. NTP offset) on every host
    involved. Retry back-off, dedup fingerprints, and resume logic all
    depend on comparable timestamps; unsynced clocks make "last
    meaningful state change" unreliable across phases.
-   An inventory of which provider credentials/secrets exist, where
    they are stored, and their expiry, without recording the secret
    values themselves (see 2.5).

**Exit criteria:** A reproducible baseline exists. No implementation
change begins before it is recorded.

------------------------------------------------------------------------

## 4. Phase 1 --- Complete the Normal-Orchestrator Acceptance Run

**Purpose:** Verify the full lifecycle through CAESAR's normal entry
point, not by directly invoking individual tools.

### Required workflow

1.  Initialize a clean assessment state.
2.  Start the normal orchestrator.
3.  Perform reconnaissance and service discovery.
4.  Generate and track finding hypotheses.
5.  Require each candidate to pass the existing Evidence Gate and
    Reviewer process.
6.  Run Metasploit validation and the independent PoC only when their
    existing authorization and evidence gates approve execution.
7.  Persist raw outputs, normalized evidence, decisions, attempts, and
    execution events.
8.  Continue discovery after a finding is validated.
9.  Generate the final report from persisted assessment state.
10. Reconcile the report against the saved state, evidence, and
    execution journal.

### Scope requirements

-   The assessment remains pinned to `172.18.0.2`.
-   Every tool invocation and every validation path remains subject to
    the existing scope enforcement.
-   No fallback execution path may bypass the sandbox or authorization
    gates.
-   Redirects, DNS changes, alternate address families, and tool-created
    subprocesses must not silently expand scope.
-   Metasploit and independent PoC are separate validation paths; record
    their outcomes separately.
-   A validation path must not run merely because another path ran. Each
    must independently satisfy its required gates.

### Required evidence

The run must produce enough persisted information to establish:

-   Which target and services were assessed.
-   Which candidates were generated, accepted, rejected, deferred, or
    skipped.
-   Why each validation action was permitted or blocked.
-   Which commands/actions actually ran and their exit/result status.
-   Which evidence belongs to each finding.
-   Whether the two validation paths agreed, disagreed, or were
    inconclusive.
-   Which coverage areas remain incomplete and why.

**Exit criteria:** One complete normal-orchestrator run finishes without
scope escape, gate bypass, unhandled failure, or report/state mismatch.

------------------------------------------------------------------------

## 5. Phase 2 --- Bounded Multi-Finding Discovery

**Purpose:** Ensure that validating one finding does not terminate the
assessment or monopolize its resources.

This phase must extend the current discovery and orchestration behavior.
It must not create a second orchestration framework.

### Required behavior

-   Keep multiple independent discovery candidates available for
    assessment.
-   After a finding is validated, return to eligible discovery work
    instead of treating the finding as task completion.
-   Continue assessing other discovered services and relevant
    attack-surface leads.
-   Allow evidence from one result to create a new candidate only when
    it provides a concrete, in-scope reason to do so.
-   Prioritize candidates using existing scheduling mechanisms where
    possible; avoid allowing one candidate to consume the entire run.
-   Distinguish a newly discovered lead from a duplicate representation
    of an existing asset or finding.

### Candidate lifecycle

Every candidate must have a persistent, inspectable lifecycle, using
existing state models where possible:

-   `new`
-   `queued`
-   `in_progress`
-   `validated`
-   `rejected`
-   `blocked`
-   `deferred`
-   `inconclusive`
-   `needs_human_review` --- the Reviewer's existing decision logic
    produced neither a clear approval nor a clear rejection (e.g.
    evidence is ambiguous, or the two validation paths disagree in a
    way the Reviewer cannot resolve algorithmically). This status must
    exist distinctly from `inconclusive`: `inconclusive` means the
    evidence itself didn't resolve the question; `needs_human_review`
    means the automated decision process didn't resolve it, which is a
    different signal for the release-readiness review in Section 11.
-   `exhausted`

Use the project's existing status vocabulary if it already provides
equivalent semantics. Do not introduce duplicate status systems.

A concrete, documented upper bound on concurrently `in_progress`
candidates must exist (even a conservative fixed number is acceptable
for this phase). "Avoid allowing one candidate to consume the entire
run" is not independently testable without one.

Each candidate should be traceable to:

-   Target and service identity.
-   Discovery source and supporting evidence.
-   Hypothesis and rationale.
-   Current status.
-   Actions already attempted.
-   Last meaningful state change.
-   Reason for deferral, rejection, blocking, or exhaustion.

### Multi-finding acceptance

On the local lab:

-   The agent must continue after its first validated finding.
-   It must assess other eligible candidates rather than repeatedly
    focusing on the first one.
-   Distinct findings must remain distinct.
-   Multiple observations supporting one finding must not inflate the
    finding count.
-   The run must stop when eligible work is exhausted or a documented
    hard limit is reached---not simply because one finding succeeded.

**Exit criteria:** The normal orchestrator can process multiple
independent candidates in one bounded run and persists the lifecycle of
each candidate. Measured by: in a lab fixture seeded with at least two
independently validatable findings, a single run validates both without
operator intervention, and every candidate the run touched ends in a
terminal or explicitly deferred status (no candidate silently vanishes).

------------------------------------------------------------------------

## 6. Phase 3 --- Loop Prevention and Bounded Execution

**Purpose:** Prevent unproductive repetition, runaway execution, and
endless retries.

Use the existing Supervisor/LoopGuard mechanisms if present. Add only
the missing checks needed to make them effective.

### Required controls

1.  **Action deduplication:** Identify equivalent actions using a stable
    fingerprint based on the relevant target, service, action,
    parameters, and meaningful execution context.
2.  **Attempt ledger:** Persist attempts and outcomes so a restart does
    not reset retry history.
3.  **Retry policy:** Bound retries. A retry requires a documented
    reason, such as changed evidence, changed target state, recovered
    provider, or a materially different execution condition. Backoff
    between retries must grow (e.g. exponential with jitter) and be
    capped at a documented maximum; a flat or unbounded retry interval
    is not an acceptable implementation of "bounded."
4.  **No-progress detection:** Detect repeated actions that produce no
    new evidence, coverage, or meaningful state change.
5.  **Candidate fairness:** Prevent one candidate from starving other
    eligible candidates.
6.  **Provider failure handling:** Avoid repeatedly calling a provider
    that is unavailable. Use existing failure handling or a bounded
    circuit-breaker behavior. Rate-limit (429) and auth-failure
    responses from a provider are distinct failure modes from a
    provider being unreachable; the circuit-breaker policy should not
    treat them identically if the existing design distinguishes them.
7.  **Global bounds:** Respect configured limits for time, attempts,
    subprocesses, and concurrency. Extend these to also bound host
    resource consumption (memory, disk used by evidence/logs, open
    file descriptors, open network connections) and the outbound
    request rate directed at the authorized target itself --- an
    "unproductive repetition" check that only watches for loops in the
    agent's own logic can still hammer the target fast enough to trip
    its own defenses or distort timing-sensitive findings.
8.  **Explicit stop reasons:** Every stopped or exhausted candidate must
    have a machine-readable reason.

### What counts as meaningful progress

Progress includes:

-   A new in-scope asset or service.
-   A genuinely new finding hypothesis.
-   Stronger or additional evidence.
-   A hypothesis being confirmed, rejected, or materially narrowed.
-   A previously incomplete coverage area being assessed.
-   A newly discovered, evidence-backed lead.

The following do **not** count as progress by themselves:

-   Re-running the same command with equivalent parameters.
-   Reformatting or rewording an existing finding.
-   Re-reading unchanged output.
-   Retrying an unchanged failed action without a justified condition
    change.
-   Re-discovering an already-known asset without new information.

### Stop conditions

Stop or defer an action when:

-   Its fingerprint has already been attempted under equivalent
    conditions and no retry condition is met.
-   Its retry or time budget is exhausted.
-   The candidate is out of scope, blocked, or lacks required evidence.
-   The provider is unavailable and its retry policy is exhausted.
-   No new actionable work remains.

Do not mark the overall assessment complete if a hard limit or
infrastructure failure prevented required coverage. Mark it incomplete
and record the reason.

**Exit criteria:** Repeated runs remain bounded; duplicate actions do
not loop indefinitely; other eligible candidates continue receiving
execution time.

------------------------------------------------------------------------

## 7. Phase 4 --- State, Resume, and Idempotency

**Purpose:** Ensure a crash, cancellation, or restart does not corrupt
the assessment or cause uncontrolled repetition.

### Required checks

-   Persist state transitions at safe points.
-   Make evidence writes and finding updates safe against duplicate
    execution.
-   Resume from the last valid checkpoint.
-   Reconcile in-progress actions after interruption; do not assume they
    succeeded.
-   Detect orphaned or still-running subprocesses before resuming.
-   Preserve attempt history across restarts.
-   Ensure concurrent jobs cannot overwrite or inconsistently mutate
    shared assessment state.
-   Make report generation repeatable from the same persisted state.
-   Writes to persisted state must be durable and atomic with respect
    to a crash (e.g. write-then-rename, or an equivalent the existing
    storage layer already provides) so a crash mid-write leaves either
    the old state or the new state, never a torn mixture of both.
-   On load, verify the integrity of persisted state (e.g. a checksum
    or the storage layer's existing integrity mechanism) before
    treating it as a valid resume point. A silently truncated or
    corrupted state file must be detected and quarantined, not resumed
    from as if it were valid.
-   If the persisted-state format has a version, resume must check it
    against the current code's expected version and either migrate or
    fail clearly --- it must not misinterpret an older or newer schema
    as the current one.
-   Timestamps used for retry back-off, dedup fingerprints, and
    "last meaningful state change" (Phase 2/3) must tolerate the clock
    skew recorded in the Phase 0 baseline; resume logic should not
    assume a monotonic wall clock across a crash/restart if the host
    clock can jump.

### Resume rules

On resume:

-   Revalidate the assessment identity and scope.
-   Load persisted candidates, attempts, evidence references, and
    checkpoints.
-   Reconcile interrupted actions using their recorded process/result
    state.
-   Do not rerun completed actions unless a documented retry condition
    applies.
-   Do not duplicate findings or evidence records.
-   Resume only work that remains eligible.

### Required interruption tests

-   Cancel during reconnaissance.
-   Cancel during service probing.
-   Cancel while a candidate is queued.
-   Cancel during an approved validation action.
-   Interrupt during evidence persistence.
-   Interrupt during report generation.
-   Hard-kill the orchestrator process (e.g. `SIGKILL`, or a simulated
    power loss) mid-write, not only a graceful cancel signal. The
    durability check above is only proven by a test that cannot run
    any cleanup code.
-   Deliberately truncate or corrupt a persisted-state file and confirm
    it is detected and quarantined on resume rather than silently
    accepted.
-   Resume each supported case and verify consistent state.

**Exit criteria:** Resume neither loses completed work nor repeats it
unnecessarily; interrupted work is explicitly reconciled.

------------------------------------------------------------------------

## 8. Phase 5 --- Boundary and Failure-Case Regression

**Purpose:** Verify that autonomy does not weaken the isolation and
safety properties already achieved.

Run these as controlled tests in the authorized lab or dedicated local
fixtures.

  -----------------------------------------------------------------------
  Case                                Required result
  ----------------------------------- -----------------------------------
  DNS answer changes                  Re-resolve and revalidate scope
                                      before relevant connections; reject
                                      out-of-scope addresses

  IPv4/IPv6                           Enforce the same scope policy for
                                      both address families

  Redirect to out-of-scope            Block before the connection escapes
  destination                         the boundary

  Concurrent assessment jobs          Preserve state isolation and
                                      prevent conflicting writes or
                                      duplicate execution

  Cancellation                        Stop safely, persist a checkpoint,
                                      and clean up owned processes

  Resume                              Continue only eligible work without
                                      duplicating completed actions

  Provider unavailable                Record provider failure; bounded
                                      retry; assessment is incomplete if
                                      required coverage is blocked

  Clean/non-vulnerable target         Record negative or inconclusive
                                      evidence accurately; do not invent
                                      findings

  Duplicate observations              Merge evidence into the appropriate
                                      finding without creating duplicate
                                      findings

  UDP receives no response            Keep result `inconclusive`; do not
                                      label it closed or vulnerable
                                      solely from silence

  Tool crash or timeout               Preserve the failure and prevent it
                                      from being treated as a successful
                                      validation

  Orphaned process                    Detect and clean up only processes
                                      owned by the assessment, without
                                      killing unrelated processes

  Credential/secret exposure          No credential, token, or API key
                                      appears in logs, the execution
                                      journal, evidence files, or the
                                      report, including inside error
                                      messages

  Tool-initiated callback or          The connection is still subject to
  redirect to a non-target host       the same scope check as any other
  (SSRF-style)                        outbound connection; it is not
                                      exempt because a provider tool, not
                                      the orchestrator, initiated it

  Clock skew / jump on the            Retry back-off, dedup fingerprints,
  orchestrator host                   and resume timestamps remain
                                      correct or fail safely; they do not
                                      silently misfire

  Disk full / memory or FD            Fail safely with a recorded reason;
  exhaustion                          do not corrupt persisted state or
                                      silently drop evidence

  Corrupted or truncated              Detected and quarantined on load;
  persisted-state file                never resumed from as if valid

  Provider returns rate-limit         Treated distinctly from "provider
  (e.g. HTTP 429) rather than         unreachable"; backs off per its own
  an outage                           policy rather than tripping the
                                      same circuit-breaker path

  Network partition mid-assessment    No action is recorded as succeeded
                                      without confirmed result status;
                                      affected candidates are marked
                                      appropriately on reconnect

  Emergency stop invoked mid-run      Halts promptly, starts no new tool
  (Section 0)                         invocation, and leaves a
                                      reconcilable state for Phase 4
                                      resume
  -----------------------------------------------------------------------

Do not change already-passing isolation behavior to make an integration
test pass. Diagnose the failing boundary and fix the narrow cause.

**Exit criteria:** All applicable boundary tests pass, and no existing
isolation acceptance test regresses.

------------------------------------------------------------------------

## 9. Phase 6 --- Report and Artifact Consistency

**Purpose:** Make the final report an accurate representation of the
persisted assessment, not an independent narrative assembled from
transient model context.

### Required consistency

The final report must agree with:

-   Persisted assessment state.
-   Finding records and statuses.
-   Evidence files and references.
-   Reviewer decisions.
-   Metasploit and independent PoC attempt records.
-   Execution journal.
-   Coverage and incompleteness reasons.

### Reporting requirements

-   Preserve the existing report format and established fields.
-   Clearly distinguish confirmed, potential, rejected, blocked, failed,
    skipped, and inconclusive outcomes using existing status semantics.
-   Include negative evidence where relevant.
-   Do not describe a failed or unexecuted validation as a successful
    test.
-   Do not describe UDP silence as proof of a closed port or
    vulnerability.
-   Identify provider failures and incomplete coverage.
-   Avoid duplicate findings while retaining all relevant supporting
    evidence.
-   Ensure every reported finding can be traced to persisted evidence
    and execution events.
-   Apply the same credential/secret redaction required in 2.5 to the
    report itself; the report is often the artifact most likely to
    leave the local environment.
-   If the persisted-state format carries a schema version (Phase 4),
    surface it in the report so a reader can tell which schema
    generated a given report without cross-referencing the raw state.

### Reproducibility check

Generate the report again from the same persisted state.

The regenerated report must be semantically identical to the original,
apart from explicitly dynamic metadata such as generation time, if the
current format includes it.

**Exit criteria:** The report can be reconciled with persisted records
and regenerated without inventing, dropping, or duplicating findings.

------------------------------------------------------------------------

## 10. Phase 7 --- Fresh-State Repeatability Test

**Purpose:** Prove that the complete workflow is repeatable and does not
depend on stale in-memory state.

Run the complete normal-orchestrator assessment again from a genuinely
fresh assessment state against the same authorized lab target.

### Compare the two runs

Compare:

-   Discovered assets and services.
-   Candidate and finding identities.
-   Candidate lifecycle transitions.
-   Validation decisions and outcomes.
-   Evidence completeness.
-   Provider failures.
-   Execution journal.
-   Coverage status.
-   Final report.
-   Remaining processes and temporary resources.

Expected differences caused by lab variability must be explained, not
silently normalized.

### Required assertions

-   No duplicate findings are created.
-   No stale state leaks from the previous run.
-   No completed work is incorrectly treated as pending.
-   No candidate disappears without a terminal or deferred reason.
-   No validation path runs before its gates pass.
-   No out-of-scope connection occurs.
-   No orphaned processes or assessment-owned resources remain.
-   The report matches that run's own persisted state and journal.

If the two runs disagree in a way that is not attributable to
documented lab variability, run a third fresh-state pass before
deciding whether the divergence is a defect or genuine environmental
noise --- two data points cannot distinguish "flaky" from
"consistently different."

**Exit criteria:** Two independent fresh-state runs complete with
explainable results and no state leakage or duplicate artifacts. (A
third run is required only to resolve an unexplained disagreement
between the first two.)

------------------------------------------------------------------------

## 11. Completion Definition --- Release Readiness

CAESAR/OSM is ready to close this phase only when all of the following
are true:

### Functional

-   The normal orchestrator completes the full recon-to-report
    lifecycle.
-   The agent continues discovery after validating a finding.
-   Multiple independent candidates are assessed in one run.
-   Metasploit and independent PoC remain separate and gated validation
    paths.
-   All results and decisions are persisted.

### Safety and scope

-   Scope remains pinned to the authorized target throughout execution.
-   Existing sandbox and network isolation checks continue to pass.
-   IPv4, IPv6, DNS changes, and redirects cannot silently escape scope.
-   Cancellation and cleanup do not leave uncontrolled assessment
    processes.
-   A current, matching RoE record exists for the run, and emergency
    stop has been exercised at least once (Section 0).
-   No credential, token, or API key appears in logs, evidence, the
    journal, or the report (2.5).

### Reliability

-   Repeated actions are bounded and justified.
-   Provider failures are handled without infinite retries.
-   Resume is consistent and does not duplicate completed work.
-   Concurrent jobs preserve state integrity.
-   Clean targets and inconclusive results are represented accurately.

### Reporting

-   Findings are deduplicated correctly.
-   Evidence and execution history are traceable.
-   Report, persisted state, and journal agree.
-   Report regeneration is reproducible.

### Regression protection

-   All existing tests continue to pass.
-   New tests cover each demonstrated gap.
-   No previously working feature has been removed, weakened, or
    silently changed.
-   The complete acceptance workflow has been executed through the
    normal orchestrator.

------------------------------------------------------------------------

## 12. Observability, Audit Trail, and Traceability

**Purpose:** Everything earlier in this plan (gates, retries,
dedup, resume, reconciliation) depends on being able to answer "why
did the system do that" after the fact. This section makes that an
explicit, checked requirement rather than an assumed side effect of
good logging.

### Decision logging

-   Every Evidence Gate and Reviewer decision is logged with its
    inputs, the rule or evidence that drove the outcome, and the
    resulting status --- not just the final status. "Rejected" without
    a recorded reason is not distinguishable from a bug that dropped
    the candidate.
-   Every stop, defer, or exhaustion reason (Phase 3) and every resume
    reconciliation decision (Phase 4) is logged the same way.
-   A correlation ID threads through logs, evidence records, journal
    entries, and the report for a given candidate/finding, so any one
    of those artifacts can be used to locate the others.

### Tamper-evidence

-   The execution journal is append-only. If the existing storage
    layer does not already guarantee this, add the minimum needed to
    detect retroactive edits (e.g. a hash chain between entries) ---
    this matters specifically because the journal is the thing Phase 6
    reconciles the report against; a mutable journal makes that
    reconciliation meaningless as an integrity check.

### Minimal operational metrics

Track at least: candidates by status over time, time spent per phase,
retry counts by reason, and provider failure counts by type. These
exist to make a stuck or looping run visible during Phase 1--3
testing, not as a long-term dashboard product (which would be out of
scope under Section 1).

### Traceability matrix

Maintain a simple table mapping each exit criterion in this plan to
the test(s) that verify it and their current status:

  ------------------------------------------------------------------------
  Plan section          Exit criterion (short)      Verifying test(s)   Status
  ---------------------- ---------------------------- ------------------- --------
  Phase 1                 Full lifecycle completes     ...                 ...

  Phase 2                 Multi-candidate continuation ...                 ...

  Phase 3                 Bounded repetition            ...                 ...

  Phase 4                 Resume integrity              ...                 ...

  Phase 5                 Boundary regressions          ...                 ...

  Phase 6                 Report reconciliation         ...                 ...

  Phase 7                 Fresh-state repeatability     ...                 ...
  ------------------------------------------------------------------------

This table is what Section 11's release-readiness review is actually
checked against; an exit criterion with no row, or a row with no
passing test, is not met regardless of how the phase otherwise looks.

**Exit criteria:** Every decision point named in Phases 1--7 is
reconstructable from persisted logs after the fact, and the
traceability matrix has no unmapped exit criterion.

------------------------------------------------------------------------

## 13. Execution Order and Change Discipline

Work in this order. Do not skip the baseline or jump directly into
implementation.

  -------------------------------------------------------------------------------
  Order                   Work                    Completion evidence
  ----------------------- ----------------------- -------------------------------
  0                       Freeze and record       Baseline record and artifact
                          baseline                references

  1                       Run normal-orchestrator Full run journal, state,
                          acceptance              evidence, report

  2                       Identify only           Short gap list mapped to
                          demonstrated gaps       existing components

  3                       Close multi-finding     Multi-candidate integration
                          continuation gap        test

  4                       Close bounded-execution Deduplication, retry,
                          gaps                    no-progress tests

  5                       Close                   Interruption and resume tests
                          persistence/resume gaps 

  6                       Run boundary            DNS, IPv6, redirect,
                          regressions             concurrency, cancellation,
                                                  clean-target results

  7                       Verify report           State/evidence/journal/report
                          consistency             reconciliation

  8                       Repeat from fresh state Independent second-run
                                                  comparison

  9                       Confirm traceability    Traceability matrix with no
                          matrix is complete      unmapped exit criterion

  10                      Final regression and    Full test results and
                          release decision        signed-off acceptance checklist
  -------------------------------------------------------------------------------

For each implementation change, record:

-   The observed defect or missing behavior.
-   The existing component responsible.
-   Why the current behavior is insufficient.
-   The smallest safe modification.
-   Tests added or updated.
-   Existing tests run and their results.
-   Any compatibility or operational impact.

If a phase passes without revealing a defect, do not manufacture work
for that phase.

------------------------------------------------------------------------

## 14. Final Instruction

**Close the product; do not expand it.**

The success criterion is not a larger architecture, more components,
more commands, or a longer feature list.

The success criterion is that the existing CAESAR/OSM system reliably
performs a bounded, scope-safe, multi-finding autonomous assessment from
reconnaissance through validation and reporting, survives interruptions,
produces consistent persisted evidence, and does so without breaking any
capability that already works.

Any issue that cannot be safely fixed within this scope must be
documented as a release blocker or known limitation---not used as
justification for an unrelated redesign.
