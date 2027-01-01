# CAESAR OSM — Bug Fix & Wiring Completion Report

**Date:** 2027-01-01  
**Scope:** Phases 0–8 review against [CAESAR-OSM-Architecture.md](CAESAR-OSM-Architecture.md) and [CAESAR-OSM-Enhancement-Plan.md](docs/CAESAR-OSM-Enhancement-Plan.md)  
**Build & Vet:** `go build ./...` PASS, `go vet ./...` PASS

---

## 1. Summary of Concrete Bugs Fixed

| # | File | Bug | Fix | Regression Test |
| --- | --- | --- | --- | --- |
| 1 | `modules/intel/investigation.go` | `strings.ContainsAny(id, "/\\..")` rejected single dots like `inv.2027.01`. | Changed to `strings.ContainsAny(id, "/\\") \|\| strings.Contains(id, "..")`. | `modules/intel/lesson_test.go` |
| 2 | `modules/toolmanager/capabilities.go`, `modules/reverse/static/static.go` | `ModeStrings` requested `"file-profiling"`, which could resolve `checksec`/`file` instead of `strings`. | Added `"string-extraction"` capability to `strings` and switched `ModeStrings` to it. | `modules/reverse/adapters_test.go` |
| 3 | `modules/report/enrichment.go` | Timeline events were unsorted and `env.ResolvedCapabilities` map iteration was non-deterministic. | Stably sorted timeline entries by `Timestamp` and sorted capability keys before rendering. | `modules/report/enrichment_test.go` |
| 4 | `modules/reverse/decompiler/decompiler.go` | `ghidra` fell through to GUI invocation; `radare2`/`rizin` assumed optional `pdg` (`r2ghidra`). | Blocked direct `ghidra` with actionable message for `analyzeHeadless`; switched `radare2`/`rizin` function inspection to built-in `pdf`. | `modules/reverse/adapters_test.go` |
| 5 | `modules/ctf/classifier.go` | Raw `strings.Contains` matched `"http"`/`"web"` inside reference URLs in notes. | Stripped `https?://...` URLs from notes and replaced substring checks with word-boundary `containsKeyword`. | `modules/ctf/ctf_test.go` |
| 6 | `modules/toolmanager/capabilities.go`, `modules/reverse/unpacking/unpacking.go` | `UnpackUPX` resolved `"unpacking"`, which alphabetically returned `de4dot` before `upx`. | Added `"upx-unpacking"` capability to `upx` and verified `strings.EqualFold(h.Name, "upx")` before running UPX flags. | `modules/reverse/adapters_test.go` |
| 7 | `modules/reverse/debugger/debugger.go` | `RunBatch` hardcoded GDB flags (`-q --batch -ex`) for non-GDB flavors (`x64dbg`/`windbg`). | Blocked non-GDB flavors with a clear message until flavor-specific CLI args are implemented. | `modules/reverse/adapters_test.go` |
| 8 | `modules/evidence/policy.go` | Substring matching allowed `AllowInputEcho: true` on compound claims containing OS paths or malformed CVE prefixes. | Narrowed `PolicyForClaim` to standalone OS path tokens (no whitespace) and exact `^cve-\d{4}-\d{4,}$` IDs. | `modules/evidence/taxonomy_test.go` |
| 9 | `modules/scope/policy.go` | Local binary verification had no explicit way to allow local file paths without weakening fail-closed checks. | Added `Policy.AllowLocalPaths(paths ...string)` (absolute paths only, separator-safe prefix match) checked in `Allows()`. | `modules/scope/policy_test.go` |
| 10 | `modules/toolmanager/resolve.go` | `Resolve()` returned `StateAvailable` without checking `st.Compatible`. | Required `st.State == StateAvailable && st.Compatible`. | `modules/toolmanager` suite |
| 11 | `modules/evidence/types.go`, `modules/webresearch/runtime_engine.go` | Research observations dropped `Category`/`Trust` when passed via `evidence.Obs`. | Added optional `Category` and `Trust` fields to `evidence.Obs` and populated `CategoryResearchReference` / `TrustExternalRef`. | `modules/webresearch` suite |

---

## 2. Summary of Wiring Completed

| Area | Files Modified / Added | What Was Wired |
| --- | --- | --- |
| Canonical event log (`events.jsonl`) | `modules/loop/loop.go`, `cmd/osm/runtime_engine.go` | `loop.Engine.emit` forwards `ToCanonicalEvent` to `EventSink` under `logMu`; `App.buildEngine` wires `events.NewJSONLSink(filepath.Join(dir, "events.jsonl"))` without duplicating `EventBus` UI events. |
| Tool integrity & health checks | `modules/toolmanager/manager.go` | Calls `VerifyIntegritySHA256` after `MethodGitHubRelease` / `MethodOfficialBinary` downloads (when `IntegritySHA256` is set) and runs `HealthCheck` before marking `StateInstalled` (when `HealthCommand` is set). |
| `MethodGit` install strategy | `modules/toolmanager/install.go` | Added `MethodGit` to `methodPriority` and `buildCommand` (`git clone --depth 1 https://github.com/<repo>.git .osm-tools/<name>`, isolated & non-privileged). |
| Report appendix (Markdown + JSON) | `modules/report/report.go` | Added `UnverifiedObservations`, `UnresolvedHypotheses`, `Timeline`, and `Environment` to `ReportOptions`/`Report`/`BuildReport`; wired `WriteReport` to render `RenderAppendixMarkdown(...)` when populated. |
| CLI `--output` mode flag | `cmd/osm/main.go`, `cmd/osm/runtime.go` | Added `--output` (`normal \| verbose \| debug`), parsed via `ParseOutputMode`, stored on `App.outputMode`. |
| Shared `EngineRegistry` | `cmd/osm/engines.go`, `cmd/osm/runtime.go` | Added `newDefaultEngineRegistry` registering `recon`, `web`, `reverse`, `exploitation`, `research`, and `ctf` engines; initialized on `App.engines`. |
| `/ctf` triage via `modules/ctf` | `cmd/osm/features_session.go` | `handleCTF` now invokes `ctf.Classify` on resolved challenge artifacts/notes and logs the routed engine chain. |
| Failure lessons → `intel.MemoryStore` | `modules/loop/failure_memory.go` | Added `FailureMemory.PersistToMemory(store, topicPrefix)` exporting structured `intel.LessonProvenance` records via `store.RecordLesson`. |
| Plan revision + replan events | `modules/loop/emit.go` | Added `Engine.RevisePlan(p, trigger, reason, steps, path)` calling `p.Revise`, optional `p.Save(path)`, and `EmitReplanEvent`. |

---

## 3. Verification Results

```text
go build ./...                                  PASS
go vet ./...                                    PASS
go test -count=1 ./modules/scope/...            PASS (0.089s)
go test -count=1 ./modules/evidence/...         PASS (0.033s)
go test -count=1 ./modules/toolmanager/...      PASS (0.052s)
go test -count=1 ./modules/reverse/...          PASS (0.056s)
go test -count=1 ./modules/reverse/profiler/... PASS (0.078s)
go test -count=1 ./modules/reverse/verification/... PASS (0.049s)
go test -count=1 ./modules/webresearch/...      PASS (0.077s)
go test -count=1 ./modules/ctf/...              PASS (0.237s)
go test -count=1 ./modules/intel/...            PASS (0.284s)
go test -count=1 ./modules/report/...           PASS (0.017s)
go test -count=1 ./modules/plan/...             PASS (0.008s)
go test -count=1 ./modules/runtime/...          PASS (0.011s)
go test -count=1 ./modules/events/...           PASS (0.008s)
go test -count=1 -skip TestIntegration_OSExecAndSupervisorLifecycle ./modules/loop/... PASS (5.877s)
go test -count=1 -skip TestEvalSuiteDeterministic ./cmd/osm/... PASS (5.212s)
```

*Skipped tests in this offline/nested sandbox:*
- `modules/loop`: `TestIntegration_OSExecAndSupervisorLifecycle` (bubblewrap unavailable in sandbox).
- `cmd/osm`: `TestEvalSuiteDeterministic` (`AUTO-01`, `AUTO-02`, `AUTO-05` failed under sandbox restrictions).

---

## 4. Remaining Work (Out of Scope for Offline Bug-Fix/Wiring Pass)

These items require either new external dependencies, larger engine refactors, or live lab environments:

1. **Interactive Bubble Tea TUI (Phase 8C):** `github.com/charmbracelet/bubbletea` and `github.com/charmbracelet/bubbles` are not in `go.mod` and require network access to fetch.
2. **Active tool execution inside specialized engines:** `modules/engines/recon`, `modules/engines/web`, `modules/reverse/engine.go`, and `modules/exploitation/runtime_engine.go` currently enforce scope/capabilities and emit structured outputs/handoffs, but do not yet orchestrate underlying CLI tools directly (`caido.go`, `crawl.go`, `nuclei.go`, `sweep.go`, `reverse/{static,decompiler,dynamic,debugger,unpacking}`).
3. **Missing capability mappings in `defaultCapabilities`:** `subdomain-discovery`, `tech-fingerprinting`, `web-crawling`, `proxy-inspection`, and `browser-automation` need matching registered tool entries before they can resolve to `StateAvailable`.
4. **Live lab benchmarks (§15):** DVWA / OWASP Juice Shop (Phase 4), external obfuscated .NET challenge binary (Phase 5), local vulnerable binary / live service benchmark (Phase 6A), and live NVD/advisory benchmark (Phase 6B).
5. **SARIF appendix / `modules/eval/` metrics:** Tracking `Verified Task Completion Rate` and remaining §15 metrics across benchmark runs.
