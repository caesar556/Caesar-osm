# Reliability hardening traceability

**Release decision: NOT READY.** Unit and component regressions pass, but the plan requires a normal-orchestrator run, a live stop demonstration, complete multi-candidate acceptance, full artifact reconciliation, and two fresh-state runs. These are not established by this worktree.

## Baseline and verification on 2026-12-27

- Baseline details, environment limits, provider-secret inventory (without values), prior target evidence, and artifact locations are recorded in [reliability-hardening-baseline-2026-12-27.md](docs/reliability-hardening-baseline-2026-12-27.md).
- `GOMAXPROCS=1 GOCACHE=.codex-validation-cache GOTMPDIR=.codex-validation-tmp TMPDIR=.codex-validation-tmp go test -p 1 ./... -count=1` passed all packages with localhost fixture binding enabled. The opt-in target-facing acceptance test was not part of this command. The task-specific cache/tmp directories were removed after verification.
- `GOMAXPROCS=1 GOCACHE=.codex-validation-cache GOTMPDIR=.codex-validation-tmp TMPDIR=.codex-validation-tmp go build -p 1 ./...` passed; the task-specific cache/tmp directories were removed afterward.
- `git diff --check` passed.
- Focused tests for kill-file cancellation, batch dispatch stop, state integrity/quarantine, interrupted-job reconciliation, journal hash-chain verification, candidate correlation, candidate persistence, report status rendering, secret redaction, and target request-rate defaults passed as part of the full suite.

## Exit-criterion matrix

| Plan section | Exit criterion | Verifying tests or evidence | Status |
|---|---|---|---|
| 0 | Matching signed-off RoE and demonstrated emergency stop | RoE record pins `172.18.0.2`; fixture tests `TestWatchCancelsRunningAssessmentOnKillFile`, `TestKillSwitchDuringBatchPreparationPreventsDispatch`, and `TestKillSwitchStopsRun` pass. The user approved the single-finding component acceptance and both gated paths passed. No live normal-orchestrator stop demonstration. | PARTIAL |
| Phase 1 | Complete lifecycle through normal orchestrator | Fresh scoped component acceptance `r4` passed service discovery, Evidence Gate, Reviewer concurrence, Metasploit, and the independent PoC. The results are persisted. No complete normal-orchestrator recon-to-report run. | PARTIAL |
| Phase 2 | Multiple independent candidates validated and persisted in one normal run | `TestRecordPersistsTwoIndependentCandidateLifecycles` checks two distinct validated candidates, evidence links, correlation IDs, and reload persistence. No normal-orchestrator integration fixture proves continuation and terminal/deferred status for all touched candidates. | PARTIAL |
| Phase 3 | Repetition, retries, provider failure, resource use, and target rate are bounded | Existing Supervisor/LoopGuard, concurrency, timeout, process, output, and tool rate tests pass. Runtime now defaults scoped traffic to 10 requests/packets per second when no positive rate is configured. No persistent dedup/attempt ledger, justified exponential-jitter retry policy, provider breaker distinction, disk quota, or assessment-wide time/attempt budget. | PARTIAL |
| Phase 4 | Resume preserves work and reconciles interruptions safely | Blackboard state writes schema 1 with checksum and atomic fsync/rename; malformed or corrupt state is quarantined. Hash-chained journal verification and idempotent unknown-outcome reconciliation are tested. Candidate links are appended to the journal. Hard-kill fault injection, clock-jump matrix, owned-process reconciliation, concurrent open-session locking, and cancellation at every listed phase remain untested. | PARTIAL |
| Phase 5 | Boundary and failure regression cases pass | Existing tests cover scope, IPv4/IPv6 checks, redirects, DNS, UDP silence, timeout, and network jail fail-closed behavior. The complete plan matrix, live concurrent jobs, callback isolation, disk/memory/FD exhaustion, network partition, clock skew, and orphan-process cases are not all covered. | PARTIAL |
| Phase 6 | Report, state, evidence, and journal reconcile and regeneration is semantic-identical | Reports are built from persisted Blackboard findings, redact common credential shapes, include schema version and correlation IDs, and expose unresolved candidate counts in limitations. No full artifact reconciler or same-state reproducibility acceptance test. | PARTIAL |
| Phase 7 | Two fresh normal-orchestrator runs agree with no state leakage | No two independent fresh-state full runs were performed. | NOT MET |
| Section 12 | Decisions reconstructable; journal tamper-evident; metrics and matrix complete | Reviewer/Evidence Gate decisions carry reasons, evidence IDs, candidate status, and correlation IDs; candidate-to-job links are hash-chained. Candidate state retains target/service, status, evidence, reason, and last-change time. Phase timing, retry/provider metrics, and complete exit-criterion coverage are still missing. | PARTIAL |

## Implemented reliability changes

- Blackboard state persists schema version 1 and a SHA-256 integrity value through the existing atomic write. Legacy unversioned state is still readable; unsupported newer versions fail clearly; malformed or checksum-invalid files are quarantined. Legacy records are sanitized on load.
- The execution journal is append-only and hash-chained. Resume verifies the journal before loading state, records interrupted jobs as unknown/incomplete, and does not duplicate that reconciliation on later opens.
- The audit watcher cancels a live context after the kill file appears, and tool dispatch checks again immediately before each prepared batch call starts.
- Credential-like headers, bearer/basic values, password/token/secret assignments, and related common forms are redacted before persistence or report output. Blackboard sanitization covers executions, verdicts, hypotheses, coverage, graph, research, and pending destructive actions. This is targeted coverage, not a complete audit of arbitrary provider-specific secret formats.
- Evidence Gate and Reviewer decisions now persist a stable SHA-256-based correlation ID, candidate lifecycle status, decision reason, linked evidence ID, target/service identity, and last meaningful change time. Reviewer indecision remains distinct as `needs_human_review` while the existing `retest` Reviewer status is preserved.
- Reports carry persisted-state schema version and correlation ID; limitations count candidates needing human review, deferred/inconclusive/exhausted candidates, and blocked candidates. The same report output path sanitizes Markdown and JSON values.
- When a tool job has a persisted execution ID, the execution journal receives an append-only candidate-link event. Unfinished-job reconciliation ignores link-only events when determining the latest lifecycle state.
- A configured positive target request rate is respected. An unset rate now uses a shared default of 10 requests/packets per second; the limit is documented in `docs/network-isolation.md`.
- The opt-in target acceptance test requires a fresh output directory and remains pinned to `172.18.0.2`; ordinary full-suite tests do not activate it. Its Metasploit timeout is 60 seconds so first-run metadata setup can finish before session detection; report text now reflects actual path outcomes.

## Not demonstrated or blocked

- The prior gated component run `r2` found `vsftpd 2.3.4`, but its Reviewer response was unparseable, so both paths stayed blocked. The first explicitly approved run `r3` received Reviewer concurrence; the 20-second Metasploit cap ended during first-run initialization while its independent PoC succeeded. Fresh run `r4` passed both gated paths after the timeout was increased to 60 seconds.
- Automatic approval review initially rejected the target test because plan implementation did not explicitly authorize the concrete exploit side effect. The owner then approved the exact single-finding, scoped acceptance; runs `r3` and `r4` persisted their outcomes. No workaround was used.
- A live emergency-stop demonstration, complete normal-orchestrator lifecycle, two-candidate normal run, persistent retry/dedup policy, every Phase 5 fault case, report-to-journal reconciler, fresh-state repeatability, and complete metrics remain release blockers or unverified limitations.
- The general OSM configuration currently names `hiss.edu.eg`; it was not used for the `172.18.0.2` acceptance runs. Those runs construct a separate exact target scope.
