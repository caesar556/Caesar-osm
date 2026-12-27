# Rules of engagement: local Metasploitable acceptance

**Record date:** 2026-12-27  
**Responsible owner:** Bilal (requesting workspace owner)  
**Authorization source:** User instruction in this session to perform active and passive assessment, including attack features, against the local Metasploitable target.

## Scope

- Authorized target, exact configured scope: `172.18.0.2`
- No redirects, callbacks, DNS results, secondary addresses, or alternate address families may extend this scope.
- This authorization applies only to the local Metasploitable lab instance at that address.

## Authorized techniques

- Passive analysis of locally available service and tool metadata.
- Active TCP and UDP service discovery and version identification, subject to existing scope enforcement and rate limits.
- Evidence-gated vulnerability validation, including Metasploit and an independently authored PoC, only after the existing Evidence Gate and Reviewer independently approve each path.
- Existing CAESAR/OSM assessment features when their current authorization, scope, sandbox, and safety controls allow them.

## Exclusions

- Any destination other than `172.18.0.2`, including tool callbacks, redirects, DNS answers, or subprocess connections.
- Any action that bypasses the existing Evidence Gate, Reviewer, sandbox, network scope enforcement, or tool authorization flow.
- No service on `172.18.0.2` is excluded from assessment. This record does not waive existing approval or destructive-action controls.

## Time window

The current user-authorized acceptance session on 2026-12-27, ending when the acceptance run finishes, is canceled, or the owner invokes emergency stop.

## Emergency stop

- **Operator:** Bilal (requesting workspace owner).
- **Action:** Create the session's `kill` file (`touch <session-run-directory>/kill`). The normal runtime's audit watcher checks this file and cancels the active run; the loop checks the stop before model/tool dispatch, including a final recheck before dispatching each prepared batch call.
- **Expected behavior:** No new tool invocation starts after the stop is observed. In-flight work is recorded as uncertain and reconciled on resume; it is not inferred successful.
- **Required demonstration:** Run and pass the local fixture kill-switch test before the first target-facing command.

## Demonstration record

On 2026-12-27, `go test ./modules/audit ./modules/loop -run 'Test(WatchCancelsRunningAssessmentOnKillFile|KillSwitchDuringBatchPreparationPreventsDispatch|KillSwitchStopsRun)$' -count=1` passed. The audit watcher observed a created `kill` file and canceled its active context; the loop fixture observed the stop during batch preparation and started no prepared call. This was a localhost fixture demonstration, not a target-facing emergency-stop run.

## Acceptance authorization addendum

On 2026-12-27, the owner explicitly approved one single-finding gated acceptance run against `172.18.0.2` through the scoped jail. The existing Evidence Gate and independent Reviewer had to pass before Metasploit or the separate PoC could run. The approval covered fresh run artifacts under `/tmp`; it did not authorize out-of-scope destinations. The completed result is recorded in `docs/network-isolation.md` and `/tmp/caesar-osm-local-acceptance-20261227-r4`.
