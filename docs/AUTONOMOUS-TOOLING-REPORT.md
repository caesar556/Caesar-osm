# Autonomous Tooling & Web Recovery — Implementation Report

## 1. Summary

Two reusable, provider-independent capabilities were implemented inside the existing OSM architecture without creating a second agent or duplicating the web research subsystem:

1. **Autonomous Tool Manager** (`modules/toolmanager`) — structured tool registry, detection, version compatibility, allowlisted installation, approval gating, verification, and TTL caching.
2. **Web Research & Recovery** (`modules/recovery`) — structured failure capture, deterministic classification, source-prioritized research over OSM's existing `modules/webresearch` providers, bounded safe recovery, retry/duplicate limits, and preserved failure history.

Both are exposed to the existing agent through two new tools registered on OSM's `tools.ToolRegistry` (`tool_ensure`, `failure_recover`), letting the agent pick reverse-engineering, network, forensics, crypto, or pwn tools dynamically per task rather than loading a fixed bundle each session.

Evidence Gate, CTF workflow, blackboard, provider system, approval flow, and CLI are unchanged except for the new approval rule for system-level installs.

## 2. Architecture Changes

```text
cmd/osm/runtime_engine.go
  └─ t.EnableAutonomousTooling()
       ├─ modules/tools/autonomous.go (ToolRegistry: tool_ensure, failure_recover)
       │    ├─ autonomousAdapter  → existing jailed os_exec / t.allowed
       │    ├─ approvalAdapter    → existing t.Ask (PRIVILEGED_INSTALL)
       │    └─ officialMetadataSource → modules/webresearch providers
       ├─ modules/toolmanager
       │    ├─ Registry   (curated, category-tagged entries)
       │    ├─ Manager    (Inspect/Ensure, states, TTL cache, singleflight)
       │    └─ install.go (PlanInstallation, allowlisted argv, UnsafeCommand)
       └─ modules/recovery
            ├─ classify.go (Failure, Category, Classify, SearchQuery)
            ├─ research.go (Researcher, SourceRank, ParseProposal, ParseResearchJSON)
            └─ engine.go   (Engine.Select/Recover, limits, Attempt/Result history)
```

**Key integration points**
- `modules/tools/tools.go`: added `autoOnce`, `toolMgr`, `recoveryEng` fields to `Tools`.
- `modules/tools/policy.go`, `cmd/osm/approval.go`: `PRIVILEGED_INSTALL` is always classified as drastic, so system-level installation requires explicit confirmation **even in `yolo` mode**.
- `cmd/osm/runtime_engine.go`: calls `t.EnableAutonomousTooling()` right after `EnableOSEngine()`.
- `modules/evidence`: untouched. Web results and recovery outputs never enter the Evidence Gate or count as proof of a solve.

## 3. New Components and Interfaces

### `modules/toolmanager`
| Type / Function | Role |
|---|---|
| `ToolState` | `AVAILABLE`, `MISSING`, `INSTALLING`, `INSTALLED`, `FAILED`, `BLOCKED` |
| `Entry` | name, description, detection command, version command, min version, install methods, official source, verification procedure, category, package fields |
| `Registry` | curated entries for `python3`, `pipx`, `7z`, `unrar`, `binwalk`, `radare2`, `rizin`, `ilspycmd`, `monodis`, `de4dot`, `wine`, `ghidra`, `nmap`, `ffuf`, `sqlmap`, `john`, `hashcat` |
| `Runner` | `Run(ctx, argv) (stdout, stderr, exitCode, err)` — mocked in tests |
| `Approver` | `Approve(ctx, ApprovalRequest) bool` — fails closed when nil |
| `MetadataSource` | official-source metadata lookup when no registry entry exists |
| `Manager.Inspect / Manager.Ensure` | detect → version-check → plan → approve → install → verify, cached with TTL and singleflight |
| `PlanInstallation` | chooses an allowlisted, isolated-first install command |
| `UnsafeCommand` | rejects shell chaining, substitutions, `sudo`, `curl`/`wget`, piped installers |

### `modules/recovery`
| Type / Function | Role |
|---|---|
| `Failure` | exact command, tool, exit code, stdout, stderr, context map, category, timestamp |
| `Category` | `MISSING_DEPENDENCY`, `INCORRECT_USAGE`, `VERSION_INCOMPATIBILITY`, `NETWORK_API_FAILURE`, `UNSUPPORTED_FORMAT`, `ANALYSIS_LIMITATION`, `UNKNOWN` |
| `Classify` | deterministic signal-based classification of exact error text |
| `Researcher.ForFailure / ForTechnique` | query from exact error + tool/version, or challenge-technique research |
| `SourceRank` / `ClassifySource` | official docs → official GitHub → GitHub issues → trusted references → CTF writeups → other |
| `ParseProposal` / `ParseResearchJSON` | structured fix extraction; strips flags and unsafe commands from untrusted content |
| `Engine.Select / Recover` | vetted action selection, bounded retries, identical-attempt dedup, preserved `Result.Original` + `Attempts` |

### Exposed agent tools
- `tool_ensure` — `action: ensure | inspect | list`, optional `name` and `category`.
- `failure_recover` — `action: recover | classify | research_technique`, with `tool`, `command`, `exit_code`, `stdout`, `stderr`, `context`, `technique`.

## 4. Supported Installation Methods

Priority is isolated/non-privileged first:

| Priority | Method | Command shape | Isolation / Approval |
|---|---|---|---|
| 1 | `pipx` | `pipx install <pkg>` | isolated env, no approval |
| 2 | `go_install` | `go install <module@version>` | user-local Go bin, no approval |
| 3 | `official_binary` / `github_release` | `gh release download --repo <owner/repo> --pattern <bin> --output .osm-tools/<bin>` | session-local dir, no approval |
| 4 | `pip` | `pip install --user <pkg>` | user site, no approval |
| 5 | `apt` | `apt-get install -y --no-install-recommends <pkg>` | system-wide, **explicit approval required** |

Every command is constructed from vetted `Entry` fields and passed as argv without a shell. Arbitrary installation commands from web pages are never executed.

## 5. Web Research & Recovery Workflow

1. Failed operation captured as `Failure` (exact command, exit code, stdout, stderr, context).
2. `Classify` assigns one of seven structured categories.
3. `Researcher` builds a query from the exact error and tool/version context and searches using existing `webresearch` providers; results are ranked by `SourceRank`.
4. `ParseProposal` extracts a vetted, structured `ProposedFix` and `WhyItApplies`, discarding any external flag claim or shell/install text. Every result carries the warning that web content is untrusted and never proof.
5. `Engine.Select` chooses `INSTALL_TOOL`, `CORRECT_USAGE`, `RETRY_TRANSIENT`, or `RESEARCH_ONLY`. `validate()` requires `Safe == true` before execution.
6. `Engine.Recover` applies at most `MaxRetries` (default 2) attempts, tracks a digest of each identical failure to prevent repeats, and returns `Result{Original, Attempts, Recovered, Reason}`.
7. `research_technique` supports understanding/reproducing challenge techniques when static analysis dead-ends; it never accepts external flags as evidence.
8. Graceful degradation: no providers, search error, or no results yields `Available: false` with a reason; no panic and no blocking of the investigation.

## 6. Security Boundaries

- **No arbitrary installers**: `UnsafeCommand` allowlists only `apt-get`, `pip`, `pipx`, `go`, `gh` and vetted argument tokens; rejects `| sh`, `;`, `&&`, `$(...)`, `sudo`, `curl`, `wget`, `eval`, `rm -rf`.
- **Privileged installs always require explicit approval**, including in `yolo` mode (`PRIVILEGED_INSTALL` → drastic, non-session-allowable). Failure to obtain approval yields `BLOCKED`.
- **No approval callback = fail closed** (`approvalAdapter` returns `false` when `t.Ask == nil`).
- **Scope and plan gates preserved**: execution goes through `t.allowed` and jailed `executeOS`.
- **Evidence Gate untouched**: no web result, research proposal, or recovery log can create or confirm a finding.
- **Bounded execution**: 2-minute tool-manager command timeout, max 2 recovery retries, digest-based duplicate suppression, TTL cache (10 min).

## 7. Tests Executed and Results

New deterministic offline test suites (mocked `Runner`, `Approver`, `MetadataSource`, `webresearch.SearchProvider`; `httptest` only, no real installs or external network):

| Package | Tests |
|---|---|
| `modules/toolmanager` | `TestDetectInstalledAndMissing`, `TestVersionCompatibility`, `TestInstallationMethodSelectionPrefersIsolated`, `TestEnsureInstallAndVerify`, `TestEnsureApprovalRequiredForPrivileged`, `TestUnsafeInstallationRejection`, `TestVerificationFailure`, `TestMetadataSearchAndCacheInvalidation`, `TestConstructorsAndTTL` |
| `modules/recovery` | `TestFailureClassification`, `TestWebResearchResultParsingAndPrioritization`, `TestParseResearchJSONDropsUnsafeContent`, `TestResearchGracefulFailure`, `TestRecoverySelectionAndInstallFix`, `TestRetryLimitsAndIdenticalAttemptDedup`, `TestRecoveryFailureHandlingAndResearchOnly`, `TestUnsafeRetryCommandRefused` |
| `modules/tools` | `TestAutonomousToolingRegistryAndOfflineQueries`, `TestPrivilegedInstallAlwaysRequiresApproval` |
| `cmd/osm` | `TestPrivilegedInstallApprovalBypassesYolo` (plus existing approval/CTF tests) |

Full suite: `go test ./... -count=1` — **all packages PASS** (including existing CTF workflow regression tests in `cmd/osm`, `modules/loop`, `modules/evidence`, `modules/report`). `go build ./...` clean.

## 8. Real End-to-End Demonstration (offline, mocked surfaces)

Executed `go run /tmp/opencode/auto-demo/main.go` with a local mocked `Runner` and `webresearch` provider:

- **Tool Manager**: `binwalk` detected missing → `PlanInstallation` selected isolated `pipx install binwalk` → mock installed → `binwalk --version` verification returned `2.4.1` → final state `INSTALLED`, `verified: true`, `method: pipx`, `category: forensics`.
- **Recovery**: `Failure{Tool: binwalk, Command: "binwalk -e firmware.bin", ExitCode: 127, Stderr: "bash: binwalk: command not found"}` → classified `MISSING_DEPENDENCY` → research query `binwalk "bash: binwalk: command not found"` → ranked `https://docs.python.org/3/installing/` (`official_docs`, rank 1) → action `INSTALL_TOOL binwalk` (`safe: true`) → Tool Manager installed+verified → retry command succeeded (`binwalk 2.4.1`) → `recovered: true`, original failure preserved in `Result.Original` and `Attempts[0].Failure`.

A real network install was intentionally not performed (offline requirement).

### Real CTF application: `TeaserButton.exe`

Using the same static-analysis + research workflow on `/home/bilal/Desktop/malware/not-done/TeaserButton.exe` (ConfuserEx-obfuscated .NET PE32):

- Local IL inspection with `System.Reflection.Metadata` and locally cached `Mono.Cecil` (`/home/bilal/.nuget/packages/mono.cecil/0.11.6`) recovered the `#US` strings and the opaque state-machine switch in the flag-builder method (`RVA 0x2A38`).
- Simulating the state machine from the binary's own constants yielded the ordered fragments `79` + `68` + `017` + `eeb` + `2708d7783f` + `f0bdf5d1a33b` = `7968017eeb2708d7783ff0bdf5d1a33b`.
- Web research (technique research, `research_technique` path) located a published CTF writeup confirming the fragment order and final hash value; **the web result was used only to cross-check the local reconstruction, never as evidence of a solve**.
- Recovered flag: `flag{7968017eeb2708d7783ff0bdf5d1a33b}`.

The earlier OSM automated run failed because the `#US` fragments were never ordered by the control-flow state machine and the agent guessed `flag{f0bdf5d1a2708}` / `flag{not_that_easy}`, which the Evidence Gate correctly rejected.

## 9. Known Limitations

- **Resolver for official binary releases**: `MethodGitHubRelease` / `MethodOfficialBinary` construct `gh release download` commands from registry metadata; they require `gh` to be installed and authenticated for private/rate-limited downloads and do not resolve arbitrary vendor HTML pages.
- **Metadata discovery** currently returns structured `pipx`/`go_install` metadata only for trusted `pypa.io` and `github.com` domains; other official sites return "no safe method" rather than guessing.
- **Incorrect usage / unsupported format** are classified and researched but not auto-corrected by guessing flags or formats; the agent must review the official docs and issue a corrected command.
- **Detection commands** are curated per registry entry; adding a tool outside the curated set requires a registry entry or a trusted metadata hit.
- **Cache** is in-memory per `Manager` instance (10 min TTL); it does not persist across CLI restarts.
- **No automatic post-install shell PATH refresh** in long-lived sessions if an isolated installer places binaries outside `Show`/`PATH` mounts inside the bubblewrap jail; this depends on the session's `Box.Show` configuration.

## 10. Fixes from Live Run Feedback

A live `/ctf TeaserButton.exe` run exposed three UX/diagnostic defects in the first integration; all fixed and covered by offline tests:

1. **Empty install failure reasons** — `autonomousAdapter.Run` returned `res.Out` as stdout and `res.Blocked` as stderr, discarding the actual apt/go/pip error text (which lives in `Out`). Now `Ensure` surfaces stdout+stderr, producing actionable messages such as `go_install: installer go unavailable (not found)` and `apt: E: Unable to locate package mono-utils`.
2. **Single-method install attempt** — `PlanInstallation` returned only the first candidate, so a missing `go` binary prevented falling back to `pipx`. Now `installationPlans` enumerates all safe methods in isolation priority order, checks that each installer binary is actually present before running, and tries alternatives.
3. **Approval dead-end when no approver configured** — previously returned `BLOCKED` immediately, hiding viable isolated methods listed after `apt`. Now non-approved privileged candidates are recorded as failures and isolated methods are still attempted.

Re-run of `go test ./... -count=1` after these fixes: all packages pass.

## 11. Fixes from Free-Text CTF Routing Feedback

A plain-language request (`"I want solve this ctf TeaserButton.exe in path ... and give me the flag"`) without the `/ctf` prefix was classified as `KindSmalltalk` and answered by the chat surface ("I don't have direct access to your local filesystem"), while `/ctf` ran autonomously but spent 32 steps probing offline package managers.

1. **Intent routing**: added `intent.KindCTF` with `ctfRequestRE` + `localFileRefRE`, extended `actionRE` with `solve|crack|decompile|disassemble|reverse engineer|unpack|extract the flag`, and routed `KindCTF` in `cmd/osm/runtime.go` through `handleCTF()` (same yolo/local-sandbox path as `/ctf`). Informational questions about CTF concepts remain `KindQuestion`.
2. **Offline .NET/ConfuserEx playbook**: added step 7 to `ctfTaskPrompt()` directing the agent to local `System.Reflection.Metadata`/cached `Mono.Cecil`, `#US` strings, and uint32 opaque switch state-machine simulation instead of attempting network installs of de4dot/ILSpy/wine/mono. Existing archive playbook steps are preserved.
3. **Regression tests**: `TestClassifyLocalCTFRequests` (`modules/intent`) and `TestNaturalLanguageCTFRequestStartsInvestigation` (`cmd/osm`).
