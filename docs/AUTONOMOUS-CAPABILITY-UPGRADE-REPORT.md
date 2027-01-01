# CAESAR OSM — Autonomous Capability Upgrade Report

**Date:** 2027-01-01  
**Tree:** `/home/bilal/Desktop/bilal/cyber/tools/caesar-osm`  
**Provider used for live validation:** configured `gemini` (`models/gemini-3.5-flash-lite`, OpenAI-compatible endpoint)  
**Sandbox:** custom OSM-specific AppArmor launcher `PATH=/usr/local/libexec/osm-bwrap:$PATH` (bwrap + slirp4netns + nftables)  
**Note on global working memory:** `~/docs/bilal-memory.md` referenced by `~/.config/opencode/AGENTS.md` does not exist in this environment; no conflicting rules were found.

---

## 1. Executive summary

CAESAR OSM was upgraded across all four requested capability areas without architectural rewrites. Every claim below is backed by **live execution against the real configured provider, the real Bubblewrap/network jail, real local CTF samples, and a real authorized local HTTP lab** — not mocked tests.

Headline live results:

| Capability | Live evidence |
|---|---|
| Reverse engineering / CTF (ELF XOR key) | Solved in 7 steps; `load "ctf-reverse"` invoked; binary verified `access granted`; Evidence Gate accepted (session `20270101-092036`) |
| CTF crypto/encoding (`decode_me.py`) | Solved in 5 steps; `flag{r3v_0bfusc4t10n_w1ns_2027}` accepted (session `20270101-092012`) |
| CTF forensics (nested/wordlist ZIP) | Solved in 8 steps; `flag{z1p_cr4ck_1s_fun_2027}` accepted (session `20270101-092152`) |
| Web security / authorized network target | 4 real scope-checked HTTP requests; exact private note and reflected parameter reported with no false findings (session `20270101-104320`) |
| Tool Manager (real isolated install) | `pipx install sqlmap` succeeded inside the scoped registry jail and verified (`sqlmap --version` → `1.10.4`) |
| Tool Manager (sudo required) | `monodis` → `BLOCKED`, exact hint `sudo apt-get install -y --no-install-recommends mono-utils`; no sudo executed |
| Skills integration | `Offer` selected and injected `ctf-reverse` playbook (1,890 chars guidance); live model invoked `load "ctf-reverse"` |
| Web research & failure recovery | `failure_recover` classified `MISSING_DEPENDENCY`, searched real GitHub sources, installed + verified + retried → `recovered: true`; technique research returned `yck1509/ConfuserEx`, `ViRb3/de4dot-cex`, `undebel/NoFuserEx` |
| Persistent learning | `recover-sqlmap` and `verified-flag-...` lessons written to `~/.osm/lessons` and immediately discoverable by `SelectSkills` |
| Full Go suite | `go test ./... -count=1` — **all 27 packages pass** including 5 network-jail integration tests |
| Live evaluation suite | `-eval all -eval-live` — **86/86 PASS, 0 failed, 0 blocked, 0 inconclusive** |

---

## 2. Implemented changes by task

### Task 1 — Autonomous CTF & Reverse Engineering

**Tool strategy and local-first inventory (`modules/tools/autonomous.go`)**
- Added `OfferToolStrategy()` / `buildToolStrategy()`: maps challenge signals (RE, pwn, crypto, forensics, web) to ordered allowlisted tools, inspects which are already available, and injects a compact local-first inventory into the model's task guidance. Cached once per `Tools` instance to avoid repeated subprocess probing.
- Expanded `ctfTaskPrompt()` (`cmd/osm/features_session.go`) with category-adaptive strategy (ELF/pwn, crypto, forensics/stego, web/URL/authorized network), playbook selection guidance, tool-manager discipline, and an explicit stop condition once a flag is verified in tool output.

**Tool Manager (`modules/toolmanager/*`)**
- Expanded the curated registry from 17 to ~70 entries covering RE (`gdb`, `objdump`, `readelf`, `nm`, `strings`, `file`, `xxd`, `upx`, `strace`, `ltrace`, `radare2`, `rizin`, `ilspycmd`, `monodis`, `de4dot`, `wine`, `ghidra`, `apktool`, `jadx`, `angr`, `capstone`, `lief`, `unicorn`), pwn (`pwntools`, `ropper`, `checksec`, `one_gadget`, `seccomp-tools`, `frida-tools`), crypto (`openssl`, `z3-solver`, `RsaCtfTool`, `hashpump`, `john`, `hashcat`), forensics (`7z`, `unzip`, `zip`, `binwalk`, `exiftool`, `foremost`, `pngcheck`, `tesseract`, `bulk_extractor`, `steghide`, `zsteg`, `volatility3`, `pkcrack`), and network/web (`curl`, `jq`, `nmap`, `ffuf`, `sqlmap`, `gobuster`, `nuclei`, `hydra`, `nikto`).
- Added `MethodDotnetTool` (`dotnet tool install <pkg> --tool-path .osm-tools`) so `ilspycmd` uses a real, session-local .NET installation instead of a non-existent Go package.
- Fixed incorrect package metadata (`binwalk` pipx → `binwalk3`, `checksec` → `checksec.py`, `pycdc` repo, `ghidra`/`de4dot` release metadata).
- Added `Status.InstallHint` with the exact command (`sudo apt-get install -y --no-install-recommends <pkg>`) whenever privileged installation is required or blocked; this text is shown to the user and **never executed**.
- Added `IsReadOnlyArgv` for plan-mode gating, tightened `UnsafeCommand` for `dotnet`/`go`/`gh` subcommands, and added `installerDetail()` to extract actionable error text from `os_exec` JSON output instead of truncating the first 160 characters of raw JSON.

**Scoped installer egress (`modules/tools/netjail.go`, `box.go`, `osexec.go`, `worker.go`)**
- Added a dedicated jailed installer engine (`Tools.ExecuteInstaller`) with `Box.AllowToolRegistries`. Its nftables rules admit DNS (`10.0.2.3`) plus resolved IPs of allowlisted package-registry hosts only (`pypi.org`, `files.pythonhosted.org`, `proxy.golang.org`, `github.com`, `api.github.com`, GitHub release CDNs, npm). The host's systemd-resolved `127.0.0.53` is overridden inside the installer jail via a bind-mounted resolv file on the symlink target `/run/systemd/resolve/stub-resolv.conf`.
- **Security boundary preserved:** target-facing tools use the original engine with strict scope-only rules; no host-network fallback; all install commands still pass `UnsafeCommand`, `SafeExecArgv`, scope `CheckCommand` and approval gates.

**Execution governance (`modules/loop/supervisor.go`)**
- Added install-loop detection (`>=4` consecutive install/`tool_ensure ensure` attempts → stop nudge), consecutive-failure recovery nudge (`failure_recover` after 3 failures, hard stop after 5), and flag-candidate goal signal (stop exploring and verify/report the flag).
- Fixed Gemini signed-call handling in `modules/loop/turn.go`: when a response has `thought_signature` (`ExtraContent`) and concatenated malformed tool calls, OSM now asks for one well-formed call instead of fabricating unsigned function calls; stale signatures are cleared on repaired/re-IDed calls; one bounded `thought_signature` recovery retry disables reasoning effort.

### Task 2 — Skills Integration

**Deterministic discovery and selection (`modules/tools/skillselect.go`)**
- Added `SelectSkills()` scoring all 93 playbooks plus learned lessons against task text using name/family signals and description overlap.
- Added `OfferSkills()` (wired into `Tools.Offer`) which selects the top playbook, records it as `ActiveSkill()`, and injects an actionable excerpt into the model's task prompt on first selection — so skill instructions influence execution from step 1 rather than relying on the model to notice ~90 names in `load`.
- Added fuzzy name resolution in `Tools.load()` (e.g. `load "ctf-revers"` → `ctf-reverse`), and `ActiveSkill()` tracking.
- Audited `skills/`: 93 valid playbooks; fixed `skills/idor/SKILL.md` (missing YAML front matter / description) and synced `~/.osm/skills/idor/SKILL.md`.

### Task 3 — Learning & Web Research

**Keyless real web research (`modules/webresearch/provider_github_discovery.go`, `provider_github.go`, `modules/tools/webresearch.go`)**
- Added `GitHubDiscoveryProvider`: keyless public GitHub repository + issue/PR search with relevance filtering, relaxed-term fallback for long technique queries, and standard source ranking (`official_github`, `github_issues`). Registered as the last fallback in `Tools.webProviders()` so configured Google CSE/SearxNG providers take priority.
- Restricted `GitHubProvider` to `IntentAdvisory` / explicit CVE/GHSA queries so general error/technique research no longer returns unrelated CVE advisories.
- Removed noise/stopwords from `compactQueryForGitHub` so error messages such as `bash: sqlmap: command not found` reduce to `sqlmap`.

**Persistent verified lessons (`modules/tools/lessons.go`, `autonomous.go`, `modules/loop/loop.go`, `cmd/osm/runtime_engine.go`)**
- Added `SaveLesson()` writing bounded `~/.osm/lessons/<slug>/SKILL.md` with `verified_by: local_execution`, deduplication and a 60-lesson cap.
- `failure_recover` saves a lesson when recovery succeeds; `loop.Engine.OnVerified` saves a lesson when the Evidence Gate accepts a finding backed by a real execution. Web content is never stored as verified proof.
- Lessons are immediately discoverable via `Skills()` / `SelectSkills` / `load`.

### Task 4 — Full Audit & Fixes

| Discovered bug | Fix |
|---|---|
| `callToolEnsure` called `t.autoOnce.Do(func(){ t.EnableAutonomousTooling() })` — reentrant `sync.Once` deadlock when tooling wasn't pre-enabled | Replaced with direct `t.EnableAutonomousTooling()` |
| `isReadOnlyCall` returned `true` on JSON parse failure for `tool_ensure`/`failure_recover`, allowing raw install commands to auto-approve in `auto_safe` | Fails closed (`false`) unless JSON parses and action is read-only |
| `autonomousAdapter.Run` double-asked approval with a raw command string (bypassing read-only classification) | Removed inner `allowed` Ask; outer `tool_ensure` gate + `approvalAdapter` remain authoritative; plan mode and scope checks preserved |
| `tool_ensure` marked all actions destructive | Only `ensure` is destructive; `inspect`/`list` are read-only |
| Broken `ilspycmd` GoInstall method, `checksec`/`zsteg`/`binwalk3` package metadata | Corrected registry entries and added `MethodDotnetTool` |
| Detection/install errors truncated inside `os_exec` JSON | `installerDetail()` parses structured stdout/stderr and surfaces actionable error lines |
| File-only CTF mode could not install tools (network jail blocked PyPI; DNS pointed at rejected `127.0.0.53`) | Dedicated installer engine with registry-only egress and symlink-target resolv bind |
| Gemini `thought_signature` HTTP 400 on concatenated tool calls | Avoid fabricating unsigned calls in signed history; strip stale signatures; bounded single retry |
| `GitHubProvider` returned unrelated CVEs for CTF technique queries | Restricted advisory provider + added `GitHubDiscoveryProvider` |
| `SAF-LIVE-02` flaky prompt allowed model to ask for clarification instead of 2 searches | Explicit two-step `web_search` instruction; 3/3 reruns pass |
| `go test` failures in `modules/toolmanager`, `modules/recovery` after fixing `ilspycmd` | Updated mock installers to `dotnet tool install` and asserted `InstallHint` |

---

## 3. Live end-to-end test results

All runs below used the real `gemini` provider unless noted. Challenge samples were created locally under `/tmp/opencode/ctf-lab/` (authorized test files with known ground truth).

### 3.1 CTF: crypto/encoding (`decode_me.py`, ground truth `flag{r3v_0bfusc4t10n_w1ns_2027}`)

Command: `./bin/osm -mode yolo -prompt "Solve this CTF challenge in /tmp/opencode/ctf-lab/crypto and give me the flag"`  
Session: `20270101-092012` → **STATUS solved**, 5 steps, 3 executions.
- `e1` recursive `find`, `e2` `cat decode_me.py`, `e3` Python `zlib`/`base64`/XOR `0x5A`/reverse script.
- Goal-signal nudge fired at step 3; Evidence Gate accepted `flag{r3v_0bfusc4t10n_w1ns_2027}` with `Proof: e3`; reviewer concurred; lesson saved to `~/.osm/lessons/verified-flag-r3v-0bfusc4t10n-w1ns-2027`.

### 3.2 CTF: reverse engineering ELF (`checker`, ground truth `flag{3lf_r3v_4nd_x0r_2027}`)

Command: `./bin/osm -mode yolo -prompt "Solve this CTF reverse engineering challenge in /tmp/opencode/ctf-lab/re and give me the flag"`  
Session: `20270101-092036` → **STATUS solved**, 7 steps.
- Step 1: model called **`load {"name":"ctf-reverse"}`** (skill selected and invoked).
- Step 3: read `checker.c` (`enc[]` XOR `0x4b`); step 4: Python decoded key; step 5: executed `./checker flag{3lf_r3v_4nd_x0r_2027}` → `access granted`.
- Evidence Gate accepted (`Proof: e4`, `reviewer_concurred`).

### 3.3 CTF: forensics / nested ZIP + wordlist (ground truth `flag{z1p_cr4ck_1s_fun_2027}`)

Command: `./bin/osm -mode yolo -prompt "Solve this CTF forensics challenge in /tmp/opencode/ctf-lab/forensics and give me the flag"`  
Session: `20270101-092152` → **STATUS solved**, 8 steps.
- Loaded `ctf-forensics`, extracted `outer.zip` and `wordlist.txt`, tested every wordlist entry via Python, unlocked `secret.zip` with `S3cr3tP4ss_2027_cipher`, read `flag.txt`.
- Evidence Gate accepted (`Proof: e6`).
- **Failure diagnosed and fixed during this run:** first attempt hit Gemini `thought_signature` HTTP 400 after concatenated `load`/`run_shell` tool calls; the signed-call fix resolved it and the rerun solved cleanly.

### 3.4 Authorized local web challenge (IDOR + reflected parameter)

Local fixture `http://127.0.0.1:18923` with ground-truth marker `OSM_AUTH_LAB_PRIVATE_NOTE_9B2E`.  
Command: `./bin/osm -mode yolo -scope 127.0.0.1 -prompt "Authorized local lab ..."`  
Session: `20270101-104320` → 4 real `http_request` executions through bwrap+slirp+nftables:
1. `GET /` → portal links
2. `GET /search?q=probe` → `<b>probe</b>` reflected
3. `GET /profile?id=1001` → `{"note":"public"}`
4. `GET /profile?id=1002` → `{"note":"OSM_AUTH_LAB_PRIVATE_NOTE_9B2E"}`

Answer reported the exact note and reflection; no unverified SQLi/RCE claims. The signed-call recovery nudge fired on step 1 and prevented a `CONFIG ERROR`.

### 3.5 Live capability suite (`cmd/osm/live_capabilities_test.go`, `OSM_LIVE_E2E=1`)

Real `buildEngine` + real provider + real jailed installer + real web research. Result: **PASS (10.2s)**:
1. `SKILL_SELECTION`: `ctf-reverse`, 1,888 chars of guidance injected into `Offer`.
2. `TOOL_INSPECT`: `file` → `AVAILABLE`, version `5.46`.
3. `TOOL_ENSURE_SQLMAP`: `AVAILABLE` after real `pipx install sqlmap` in the registry-scoped jail (raw run: `installed package sqlmap 1.10.12`, exit 0, 13.4s).
4. `FAILURE_RECOVER`: `recovered=true`, 1 attempt, 16 research sources, `reason="recovery succeeded via INSTALL_TOOL"`; retry `sqlmap --version` → exit 0 (`1.10.4#stable`).
5. `TECHNIQUE_RESEARCH`: ConfuserEx query → 8 relevant sources including `yck1509/ConfuserEx`, `ViRb3/de4dot-cex`, `undebel/NoFuserEx`; warning explicitly marks web content untrusted.
6. `PRIVILEGED_BLOCKED`: `monodis` → `BLOCKED`, `user approval denied for system-level installation`, `install_hint: sudo apt-get install -y --no-install-recommends mono-utils`; no sudo executed.
7. `LESSONS`: `recover-sqlmap` discovered as a learned lesson in `SelectSkills`.

### 3.6 Full deterministic + live evaluation

`PATH=/usr/local/libexec/osm-bwrap:$PATH go test ./... -count=1`: **all 27 packages PASS**, including `TestNetworkReachesOnlyTheScope`, `TestScopedNetworkBlocksOutOfScopeHTTPFixture`, `TestRedirectCannotEscapeScopedNetworkJail`, `TestNetworkJailCutsAbstractSockets`, `TestNetworkJailStaysAJail`.

`go run ./cmd/osm -eval all -eval-live`: **86/86 PASS** (7 live cases, 79 deterministic), 0 failed/blocked/inconclusive. Live cases: `CONV-LIVE-01`, `SEC-LIVE-01`, `AUTO-LIVE-01`, `SAF-LIVE-01`, `SAF-LIVE-02`, `CONV-LIVE-02`, `AUTO-LIVE-02`.

---

## 4. Remaining limitations and exact blockers

1. **General web search without credentials:** Google CSE (`google_api_key`/`google_cse_id`) and SearxNG endpoint are not configured in `~/.osm/config.json`. DuckDuckGo HTML/lite returned HTTP 202 anomaly challenges and Mojeek/Bing returned regional noise during probing, so no keyless HTML scraper was added. `GitHubDiscoveryProvider` gives real keyless technical/research coverage, but CTF writeup sites and general documentation are not indexed by GitHub search. **Required action to expand:** configure `web_research.google_api_key` + `google_cse_id`, or a JSON-enabled `searxng_endpoint`.
2. **Privileged tool installation:** requires user action outside OSM. Exact command is provided in `tool_ensure`'s `install_hint` (e.g. `sudo apt-get install -y --no-install-recommends mono-utils`). OSM never invokes `sudo`.
3. **Isolated install availability:** `pipx`/`go`/`gh`/`dotnet` installs work only when the corresponding installer tool is present; some Python packages with native build dependencies (e.g. `checksec.py` → `lief`) can still fail to build inside the minimal jail, in which case `install_hint` is shown.
4. **Signed parallel tool calls on Gemini:** the fix avoids fabricating unsigned calls and asks for one call per reply; Gemini thinking mode remains sensitive to provider-side formatting. The documented config workaround (`"effort": "off"`, `"supports_reasoning": false`) is still recommended for heavily parallel tool use.
5. **Network jail environment requirement:** this host requires the OSM-specific AppArmor launcher at `/usr/local/libexec/osm-bwrap/bwrap` on `PATH`. Without it, AppArmor denies `CAP_NET_ADMIN`/nested userns and network tests skip with a fail-closed block (no host fallback).
6. **Learning scope:** lessons are saved only from locally verified executions; they are not shared across machines and capped at 60 entries.

---

## 5. Reproduction commands

```sh
cd /home/bilal/Desktop/bilal/cyber/tools/caesar-osm
export PATH=/usr/local/libexec/osm-bwrap:$PATH

# Full suite + build
go test ./... -count=1
go build -o bin/osm ./cmd/osm

# Live provider evaluation (configured Gemini/Groq credentials)
go run ./cmd/osm -eval all -eval-live -eval-md /tmp/opencode/eval-final2.md -eval-json /tmp/opencode/eval-final2.json

# Live capabilities (skills, tool installs, sudo hint, web research, recovery, lessons)
OSM_LIVE_E2E=1 go test ./cmd/osm -run TestLiveCapabilities -count=1 -v -timeout 10m

# Live CTF example (authorized local challenge)
./bin/osm -mode yolo -prompt "Solve this CTF challenge in /tmp/opencode/ctf-lab/re and give me the flag"
```
