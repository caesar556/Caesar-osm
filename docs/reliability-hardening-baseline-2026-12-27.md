# Reliability hardening baseline

Captured on 2026-12-27 before the implementation changes in the current work session.

## Repository and environment

- Revision: `50373c5525c985b330ec2a58dfc518c24ede7cae` (`first commit`).
- The worktree was already dirty at capture: 17 tracked files modified and three untracked paths (`docs/roe-metasploitable-local-2026-12-27.md`, `modules/secrets/`, and `reliability-hardening-traceability.md`). These changes were preserved.
- Go: `go1.26.8 linux/amd64`; dependency versions remain pinned in `go.mod` and `go.sum`.
- Host workspace disk: 97 GiB available; `/tmp`: 839 MiB available at the later verification snapshot.
- Open-file soft limit: 524288. Host memory available: approximately 2.1 GiB at the later snapshot.
- `timedatectl` could not read NTP state because the system scope bus is unavailable. Clock synchronization remains unverified.
- `nmap`, `msfconsole`, `slirp4netns`, and `nft` are installed. The scoped wrapper is `/usr/local/libexec/osm-bwrap/bwrap`.
- No OSM, Metasploit, or Nmap assessment process was present in the process snapshot after local verification.

## Existing assessment evidence

- The written RoE pins the acceptance target to `172.18.0.2`; the environment-gated component test also constructs a policy for exactly that address.
- `/home/bilal/.osm/config.json` has the general OSM scope `hiss.edu.eg`, so it is not suitable for the target acceptance run. No secret values were copied into this record. The active provider is Groq; configured API-key fields exist for Groq and OpenRouter, but expiry information is not recorded.
- Existing scoped scan evidence identified `172.18.0.2` and 22 open TCP ports; the all-port UDP sweep returned no responses, with silent ports kept inconclusive. A separate TCP/21 run identified `vsftpd 2.3.4`.
- The most recent gated component acceptance recorded an unparseable Reviewer response. Metasploit and the independent PoC remained blocked and did not run.
- SHA-256 references for that run: `audit.jsonl` `f3bb3bf49e82c07d13f8c8e1262259160daeac055a1efa10df777ec0be4519e1`; `execution-journal.jsonl` `52c6d1bbd5936170dd4e7313022af589cc325a646cd527eabd9e3b18cf61af76`; `report.md` `8af7d937375caa41f85c53630004358e39a824680512d9076ecebd95595c1cca`; `reviewer.json` `720e62ee519b50d3e4398a60a78127fe856b496a9c7cbc97733f0276298821d6`; `state.json` `744cde1dd76ecc40d5d93d28e91cc2e4cf02f32530f95e508d23663c9dd99285`.
- SHA-256 references for the scoped full-port scan evidence: TCP `c17f99781e4480ce56f5c883c985daa34eda333008b7f10e69ebe32173172788`; UDP `2a5572a0bbd83ea897de95e7b390852bdf8f803e172d07db177211e5749556fd`.
- After explicit user approval, fresh `r4` component acceptance passed both Reviewer-gated paths. SHA-256 references: `audit.jsonl` `b1c707c19a4830d6f486acf9ac5e9544e31da7f1cf26f3b18bd1b5746fceadb1`; `execution-journal.jsonl` `6a64da1bc63d6def24a42bfa7921b208410a9e1aa498100a65359c93c70079f1`; `report.md` `67e5b99d18ff2e11403af617db1823117def9b1b25b2d9ef741edde3d3bd80cd`; `reviewer.json` `0acb30254c3dc939e64faef1f0fc6f4e09a618f20eac9a4bbd946858d75a6345`; `state.json` `791a99f3f56debb01cdb482c4f20f701d487e431acaf2ffc1739365ba56cf74`; `agent_vsftpd_poc.py` `3ca02bbaa3c4b76e71a38797f37e3d37f6926b991ce54b7fccbd2850037be0b0`; PoC output `6d6eef152ee6534560d45009937a5351cc84420a7a632b8cf36a573848691c80`; Metasploit output `48ebab2f301ab79b69e243c21138633ed526a3908cb5c5659a25a9453768b8ac`.
- The local kill-file watcher and batch-dispatch stop fixtures passed. No live normal-orchestrator stop demonstration was present.

## Baseline verification

- `GOCACHE=/tmp/caesar-osm-hardening-cache go test ./... -count=1` passed with permission to bind localhost fixture listeners. The target-gated integration test was not enabled.
- `GOCACHE=/tmp/caesar-osm-hardening-cache go build ./...` passed on the completed implementation tree.
- `git diff --check` passed on the completed implementation tree.
- The first parallel baseline test/build attempt exhausted the runner's `/tmp` quota. Sequential use of the already-warmed cache succeeded; no existing cache or artifact was removed.

## Acceptance limits

The target-facing Metasploit/PoC acceptance command was submitted for sandbox approval. Automatic approval review rejected that concrete exploit side effect because the current user request asked to implement the plan but did not explicitly authorize executing the target exploit. No command was launched and no target packets were sent by that attempt. A fresh explicit approval is required before rerunning that acceptance command.
