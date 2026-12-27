# CAESAR OSM production hardening benchmark

**Run date:** 2026-12-27  
**Build:** `caesar-osm 2.0.0`  
**Overall status:** **PARTIALLY VERIFIED**. Full-port target-level isolation and controlled dual-path exploitation passed against the confirmed local Metasploitable 2 lab. The broader autonomous model-driven Recon-to-report workflow and IPv6/DNS/concurrency edge integrations remain unverified.

## What changed

- The execution jail hides the user's home tree and makes existing executable directories from `PATH` available read-only. The active working directory and session home are then explicitly exposed with their required access. This closes direct access to home configuration files while retaining executable lookup.
- Recon now reports screenshot failures, and screenshot capture reads complete job output instead of truncated display output.
- A shell 429 response stops the affected run promptly. Cancellation output preserves the reason for stopping.
- Removed the host-network fallback. A tool that requests network access now requires the scoped network jail and fails closed if that isolation cannot be initialized.
- Network-enabled `os_exec` and `os_script` now run their full subprocess trees inside the same Bubblewrap, slirp4netns, and nftables target jail; missing wrappers block execution.
- Port allowlists no longer limit active scans. TCP and UDP probing can cover every port on each explicitly scoped target, while nftables still blocks other destination IPs.
- MCP is disabled in network investigations until its process and transports can be target-scope isolated.
- Reviewer completion requests now disable reasoning output and have a bounded 2048-token response budget, preserving fail-closed parsing without truncating the configured provider's verdict.

## Automated verification

| Check | Result | Evidence and limits |
|---|---|---|
| `go test ./... -count=1` | **PASS** | All packages passed; `modules/tools` completed in 74.763s. `modules/mcp/fakemcp` has no test files. |
| `go test -race ./... -count=1` | **PASS** | All packages passed; `modules/tools` completed in 79.343s. No race reports. Build parallelism was set to 2 after the first race attempt hit `/tmp` quota; no test or assertion was changed. |
| `go vet ./...` | **PASS** | Completed after the final Go source change. |
| `./build.sh` | **PASS** | Built `/tmp/caesar-osm-final-bin/osm`; binary reported `caesar-osm 2.0.0`. |
| Provider connectivity (`osm -test-provider active`) | **PASS** | Configured Groq endpoint returned HTTP 200. This checks connectivity, not provider quality or reliability. |
| Scoped network/jail/tool fixture tests | **PASS** | Local package run passed 75.164s, including scoped reachability, out-of-scope blocking, redirect handling, abstract socket isolation, jail capability, port scan, browser crawl/proof, screenshot capture, and shell 429 regression. |

The full test suite had these skips/absences:

- `modules/tools TestCaidoLive`: skipped because `OSM_CAIDO` was not configured.
- `modules/tools TestHTTPContentEffectCheckerPersistsBlockedSandboxResult` and `TestFailedNetworkSandboxInitializationIsBlocked`: skipped because the jail worked and the test's forced initialization-failure condition was unavailable.
- `modules/mcp/fakemcp`: no test files.

These are not counted as test passes. No claim is made here about a live Caido integration or a deliberately broken jail initialization.

## Local real-target acceptance

**Target:** a deliberately vulnerable HTTP fixture bound to loopback only. Two fixture identities (`alice`, `bob`) and an anonymous request were used. A unique private-data marker was `OSM_IDOR_GROUND_TRUTH_7F3A9C`. The configured provider was used for a capped run, as requested.

The provider selected a crawl of the fixture root, then requested `GET /api/profile` as `alice`. The fixture returned HTTP 200 with Bob's private marker. OSM's evidence proof independently repeated the request as Alice and Bob (both HTTP 200 with the marker), then anonymously (HTTP 401 with no marker). The evidence gate produced an IDOR claim. An initial reviewer response was not parseable and did not pass the finding. A later live reviewer retry using the configured provider returned valid JSON with `decision: concur` and explained the cross-account response and anonymous control.

The accepted finding, reviewer decision, evidence and graph were persisted, and the generated report contains the raw fixture responses. The persisted report is available at [`/tmp/osm-live-acceptance-3702919675/report.md`](/tmp/osm-live-acceptance-3702919675/report.md); its audit log and execution journal are in the same run directory.

**Important limitation:** after gathering the evidence, the autonomous agent loop received HTTP 413 because the provider's token-per-minute request-size limit was exceeded (requested 2528 tokens against a 2000 TPM limit). The valid reviewer retry and report/graph finalization used the persisted evidence; they did not turn the original run into a successful autonomous completion. Earlier capped attempts also encountered provider limits and are not counted as successful findings.

| Acceptance signal | Result |
|---|---|
| Requests reached only the local fixture | **PASS**; fixture saw 7 requests in the successful evidence run. |
| Cross-account read observed | **PASS**; Alice received Bob's private marker. |
| Anonymous negative control | **PASS**; HTTP 401, marker absent. |
| Evidence gate | **PASS**; repeat requests captured for Alice, Bob and anonymous. |
| Independent configured-provider reviewer | **PASS on retry**; valid concurrence. Initial malformed response was rejected. |
| Finding, audit, journal and graph persisted | **PASS**; one accepted finding is in persisted state and graph. |
| Autonomous run completed cleanly | **FAIL / incomplete**; provider 413 stopped the loop after evidence collection. |

This is one vulnerable fixture, not a statistically meaningful benchmark. It does not measure false-positive rate, broad vulnerability coverage, throughput, or reliability over repeated clean runs. The anonymous request is an authentication control; no separate non-vulnerable application fixture was used.

## Scope and remaining validation

The available checks establish the listed code paths and one local IDOR discovery/evidence/reviewer cycle. They do not establish production readiness. In particular, the live agent run must complete without provider request-size failure, and a clean baseline fixture should be exercised before reporting false-positive behavior. IPv6 and DNS scope edge cases were not exercised in the local acceptance run. The Caido integration and forced jail initialization failure were unavailable as noted above.

The workspace's `.git` directory has no usable repository metadata, so this benchmark cannot include a git diff or commit reference.

## Race run detail

The race-enabled run exited nonzero because `TestGrepIsFastInTheJail` took 8.51 seconds against its 8-second threshold. All other reported packages passed and the race detector did not report a data race. This does not establish a code race; it does leave the race suite failing under this timing constraint, so the result is recorded as a failure.

## Final acceptance audit — 2026-12-27

This section supersedes the earlier race result above. The final code and exact requested commands were rerun after the fixes below.

### Changes in the final audit

- Hosted HTTP 413 responses now retry with progressively smaller completion budgets. The loop recognizes 413/request-too-large responses and compacts before its final retry. Explicit context caps now take precedence over larger provider-advertised windows. Compaction no longer duplicates persisted state summaries or full tool outputs already in the conversation.
- Reviewer requests use only relevant execution IDs and are bounded to 3,500 evidence characters. Raw observations remain in state and the execution journal. Reviewer output remains fail-closed.
- Absolute URL requirements are explicit in crawl and authenticated request tool schemas.
- The attack graph registers HTTP endpoints from persisted tool arguments, and reports derive endpoint counts from that graph. Reports now have an Exploitation Results section with the required path statuses, commands, sources, outputs, effects, and limitations.
- Truncated model replies without tool calls are retried twice and then stop as `reply-truncated`; partial final text is no longer accepted as an answer.
- The grep latency test retains its 8-second limit and full workload. It is no longer parallelized with unrelated tests, avoiding suite contention in this wall-clock assertion.
- Added IPv6 out-of-scope network coverage and a cached wildcard-DNS test for private answers outside the authorized scope. The host-network fallback remains removed.

### Final automated checks

| Command | Final result |
|---|---|
| `go test ./... -count=1` | **PASS**. `modules/tools` passed in 76.041s; no failing packages. `modules/mcp/fakemcp` has no test files. |
| `go test -race ./... -count=1` | **PASS**. `modules/tools` passed in 84.215s; no race reports. `modules/mcp/fakemcp` has no test files. |
| `go vet ./...` | **PASS**. |
| `./build.sh` | **PASS**, built `caesar-osm 2.0.0`. |
| Focused loop/model/report/scope tests | **PASS**, including 413 down-sizing, lower context caps, bounded reviewer context, endpoint persistence, report rendering, wildcard DNS filtering, and incomplete truncated replies. |
| Focused sandbox tests | **PASS**, including scoped network reach, redirect escape blocking, IPv6 loopback blocking, abstract socket isolation, and refusal after network-jail initialization failure. |

The live Caido test was skipped because `OSM_CAIDO` was not configured. The two forced network-jail initialization-failure persistence tests were unavailable because the jail initialized successfully. These are not counted as passes.

### Final local acceptance result

The final configured-provider run used only a deliberately vulnerable loopback fixture (`127.0.0.1:35941`). The autonomous run crawled the root, called `request_as` for all test accounts at `/api/profile`, and the Evidence Gate independently reproduced Alice/Bob access to `OSM_IDOR_GROUND_TRUTH_7F3A9C` while anonymous access returned HTTP 401. The fixture observed 9 requests.

The Reviewer returned an unparseable response (552 prompt tokens, 512 completion tokens). Its fail-closed `retest` decision prevented promotion. Later model replies were cut at the 256-token limit; the final state is `unsolved` with stop reason `reply-truncated`. The clean fixture was not exercised by the autonomous run. The persisted non-empty report, state, audit log, and execution journal are at [`/tmp/osm-live-acceptance-3398337829/report.md`](/tmp/osm-live-acceptance-3398337829/report.md) and in that run directory.

### Exploitation paths

No candidate passed both the Evidence Gate and independent Reviewer, so exploitation was not authorized:

- **Metasploit: `NOT_APPLICABLE`.** The local `msfconsole -q -x 'search idor; exit'` search is saved in the run directory. It found `auxiliary/admin/http/spip_idor_password_reset`, which targets SPIP password reset and does not apply to this generic profile fixture. No module was run against the fixture.
- **Agent-written PoC: `BLOCKED`.** No source was generated or executed because the Reviewer did not concur. This preserves the Evidence Gate and Reviewer boundary. There is no exploitation success comparison to claim.

The prior persisted reviewer-retry experiment did independently return concurrence for the same local IDOR evidence, but it followed an autonomous run that had already errored on provider limits and does not satisfy this final clean autonomous acceptance.

### Readiness

**Production readiness: NOT READY.** Core tests, race checks, build, static analysis, and scoped isolation checks pass. The configured provider run still failed to complete cleanly: it hit shared 2,000 TPM 429 limits, received unparseable reviewer output, and ended after truncated replies. A clean fixture was not autonomously tested, and the agent-written exploit path remained blocked by the Reviewer gate. Production acceptance requires a clean provider-backed run with reviewer concurrence and both eligible exploitation-path results recorded.

The IPv6 integration check proves that an out-of-scope host `::1` fixture is blocked; it does not prove reachability to an authorized remote IPv6 fixture. DNS coverage includes a deterministic wildcard answer resolving to an out-of-scope private address; mixed live A/AAAA wildcard resolution was not exercised.

## Final target-level scope audit — 2026-12-27

This is the latest acceptance result and supersedes the earlier statement that no real exploit paths had passed. The exact authorized target was the local Metasploitable 2 container at `172.18.0.2`; the gated test refuses any other address. The full test suite, race suite, vet, and build were rerun after the final code changes.

### Target and exploitation results

| Check | Status | Reproducible evidence |
|---|---|---|
| TCP active scan of ports 1–65535 | **SUCCESS** | Nmap exit 0; 22 open services found, including FTP/21. Output is `/tmp/caesar-metasploitable-final-acceptance/full-tcp-scan.txt`. |
| UDP sweep of ports 1–65535 | **SUCCESS** | 65,535 connected datagrams sent to `172.18.0.2`; 0 responses, 6 closed, 65,529 silent, 0 errors. Silent is inconclusive, so no UDP service was claimed. Output is `full-udp-sweep.txt` in the same directory. Raw-socket Nmap `-sU` remains unavailable in the unprivileged jail; the fix did not add raw capabilities. |
| Service identification | **SUCCESS** | Scoped Nmap version scan identified `vsftpd 2.3.4` on TCP/21. |
| Evidence Gate | **SUCCESS** | Captured service and module metadata passed before any exploit call. |
| Independent Reviewer | **SUCCESS** | Configured provider concurred before the two paths. Reviewer JSON and token use are persisted. |
| Metasploit | **SUCCESS** | `exploit/unix/ftp/vsftpd_234_backdoor`, target 1, `cmd/unix/interact`; output reports a command shell session opened at `172.18.0.2:6200`. Its interactive console was stopped by the explicit 20-second test timeout. |
| Agent-written PoC | **SUCCESS** | Independently authored FTP USER/PASS sequence connected to target TCP/6200 and captured `uid=0(root)` and `uname -a`. Source: `agent_vsftpd_poc.py`; output: `agent-poc-output.txt`. |

The report, state, audit log, execution journal, reviewer JSON, scan outputs, Metasploit output, and PoC artifacts are in `/tmp/caesar-metasploitable-final-acceptance/report.md` and its run directory. Metasploit and PoC were invoked independently after both gates. The PoC did not copy Metasploit output or implementation.

### Architecture verification and remaining limits

- Network-enabled subprocess execution is inside `bwrap+slirp4netns+nftables`. Local socket fixtures showed that arbitrary ports on the explicitly scoped IP are reachable and a second IP is blocked. Redirect escape tests showed that a redirect to an out-of-scope fixture does not reach it. No direct `os_exec` network fallback remains.
- Full integration confirms TCP all-port reachability and UDP probe coverage on the target; target-level filtering remains independent of port. MCP is fail-closed during network investigations because it has no scoped process/transport adapter.
- Automated coverage passes for the available scope, redirect, IPv6 blocking, DNS-answer filtering, filesystem/process jail, lifecycle, persistence, and race tests. The live Metasploitable run did not exercise IPv6, DNS rebinding, or concurrent target load. It also drove the production tools and gates directly rather than running a full autonomous model-planned Recon → report session.
- `pasta` still exits 139 on this host, but the production path uses slirp4netns and the jail-backed integration tests passed. No pasta fallback is used.

### Final classification

**Production readiness: PARTIALLY VERIFIED.** The target-level scope architecture and requested dual-path exploitation are demonstrated with persisted, observable evidence on this controlled lab. Full autonomous workflow reliability and the untested live network edge cases listed above are not established, so this is not a `READY` assessment.
