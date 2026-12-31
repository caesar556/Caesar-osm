# Caesar OSM 2.0

Caesar OSM is an autonomous, LLM-reasoned offensive security investigation agent written in Go. Given an authorized target and an explicit scope, it runs a security investigation the way a competent human researcher would: it forms hypotheses, decides what to examine next, researches unfamiliar technology, and reports only what it can prove with recorded evidence.

The core rule of the architecture is **the LLM proposes, the engine disposes**. The model never touches the network, the filesystem, or the report directly. Every action is a structured tool call that the engine validates, scope-checks, runs in a sandbox, and records.

> **Authorized use only.** Caesar OSM is built for engagements where you have explicit permission to test the target. Scope is enforced in code, not in prompts, and the agent refuses out-of-scope actions — but running it against systems you do not own or are not authorized to assess is your responsibility, and outside this project's intent.

## What makes it different

Five correctness primitives shape the whole engine:

1. **Evidence gate** — no finding exists without recorded, in-scope tool output that substantiates it. A model restating a claim is never evidence.
2. **State outside the context** — investigation state lives in a persistent blackboard, not in the chat transcript, so nothing is lost when the context window fills or the session restarts.
3. **Code-level scope engine** — the allowlist is parsed and enforced by the engine (text-level check plus a per-job network firewall), never by instructions in a prompt.
4. **Coverage model** — a coverage matrix over endpoints, parameters, and vulnerability classes drives what gets tested next, instead of relying on the model's own planning.
5. **Sandboxed, audited execution** — every target-facing tool runs inside a Bubblewrap filesystem jail plus a scoped network jail, and every execution, decision, and scope enforcement event lands in an append-only audit log.

These primitives target the classic agent failure modes directly: invented tool output, lost state, repeated failing actions, scope drift, and reporting success on aborted runs.

## Repository layout

```
cmd/osm/        CLI entrypoint: chat UI, commands, runtime, evaluation harness
modules/
  loop/         agent turn loop: propose → validate → execute → record → supervisor
  model/        provider gateway and model catalog (planner / executor / reviewer roles)
  scope/        scope allowlist parsing and enforcement
  osexec/       sandboxed process execution engine
  tools/        native tool adapters (recon, accounts, autonomous tooling, ...)
  toolmanager/  external tool installation and registry
  blackboard/   persistent investigation state and snapshots
  audit/        append-only audit trail and kill switch
  evidence/     evidence gate: claim verification against recorded observations
  coverage/     coverage matrix and next-cell picker
  attackgraph/  asset graph and exploration graph
  recon/        reconnaissance memory, discovery rules, lead scoring
  webresearch/  external research with source-reliability weighting
  intel/        research intelligence storage and policy
  exploitation/ exploit paths: existing PoCs, Metasploit, agent-authored tests
  recovery/     failure classification and recovery planning
  report/       Markdown / JSON / SARIF report rendering
  secrets/      secret redaction
  hooks/        user before/after hooks around tool calls
  mcp/          MCP server integrations
  caido/        Caido bridge
  config/       configuration loading and defaults
  eval/         evaluation suite reporting
skills/         ~90 shipped playbooks (see skills/README.md)
docs/core/     the 2.0 architecture specification (00–25)
docs/          benchmarks, audits, network-isolation and hardening records
memory-ai/     compiled core-context summary for AI assistants
```

## Requirements

- Go 1.22+ (the checkout targets Go 1.26.8)
- Linux with unprivileged user/network namespaces
- `bubblewrap` (or the OSM-specific launcher at `/usr/local/libexec/osm-bwrap/bwrap`, or set `OSM_BWRAP`)
- Network jail dependencies: `slirp4netns`, `nftables` (`nft`), and `iproute2` (`ip`). Network-capable tools fail closed without them; there is no host-network fallback.
- An LLM provider: a local `llama-server`, or an OpenAI-compatible / Anthropic / OpenRouter / Groq endpoint

## Build and setup

```sh
./setup.sh    # verifies Go, structure, sandbox deps, scoped network jail; initializes config
./build.sh    # builds ./cmd/osm into bin/osm
```

`setup.sh` ends with the same end-to-end scoped-jail self-check the application runs, and stops with the specific missing dependency if the jail cannot start. You can repeat the check at any time:

```sh
./bin/osm -check-network-sandbox
```

## Configuration

Configuration lives at `~/.osm/config.json` and is initialized by `./setup.sh` (or `osm -init-config`) without overwriting an existing file. Key sections:

- **providers** — one entry per LLM endpoint: `type` (`llama-server`, `openai-compatible`, `openai`, `openrouter`, `anthropic`, ...), `base_url`, `api_key` (literal or `env:OSM_API_KEY` reference), model parameters, and capability flags (`native_tool_calling`, `streaming`, `supports_reasoning`) for models without native tool calling.
- **roles** — planner, executor, and reviewer can each point at a different provider/model.
- **approval_mode** — `ask` (confirm classified actions), `auto_safe` (default; read-only actions run, destructive ones ask), or `yolo`.
- **workspaces / scope / accounts / rules / mcp / hooks / web_research** — engagement-scoped settings; see `modules/config/config.go` for the full schema.

Provider connectivity can be tested with `osm -test-provider <name>` (or `active`), and `osm -providers` lists configured providers and role assignments.

## Usage

Interactive session:

```sh
./bin/osm
```

Non-interactive single prompt with an explicit scope:

```sh
./bin/osm -scope 172.18.0.2 -prompt "Investigate the FTP service on this host and report what you can prove."
```

Scope accepts comma-separated hosts, CIDRs, IP ranges, and wildcard domains such as `*.example.com`, with `!`-prefixed exclusions. A scoped hostname or IP authorizes all TCP and UDP ports on that target; per-port allowlists are deliberately not applied.

Other useful flags: `-mode` (override approval mode), `-resume <session-id|state.json>`, `-sessions`, `-work-dir`, `-eval`, `-version`.

Inside the interactive session, slash commands cover the whole lifecycle, including `/scope`, `/target`, `/plan`, `/tools`, `/skills`, `/recon`, `/findings`, `/report`, `/sessions`, `/resume`, `/compact`, `/mode`, `/model`, `/providers`, `/hooks`, `/mcp`, `/install-tools`, `/ctf`, `/writeup`, and `/help` for the full list.

## Skills and playbooks

`skills/` ships roughly ninety playbooks: web and API bug classes (SQLi, XSS, IDOR, SSRF, SSTI, GraphQL, request smuggling, ...), method playbooks (fuzzing, WAF bypass, CVE exploitation), recon methodology, exploit development, and a full CTF set. `setup.sh` copies them to `~/.osm/skills/` without overwriting your edits, and the agent loads a playbook when the current work fits one. See `skills/README.md` for the catalog, sources, licenses, and how to write your own.

## Security model

- **Two-layer scope enforcement.** The command gate rejects statically visible out-of-scope targets; nftables inside each job's network namespace drops traffic to any destination outside the resolved scope snapshot. Redirects, raw sockets, subprocesses, and alternate interfaces stay behind the same destination-IP firewall.
- **Fail-closed execution.** If the jail cannot start, the operation is blocked and the session latches the failure. There is no host-network fallback path.
- **Approval tiers.** Every tool call is classified read-only / independent / destructive; destructive actions always require approval regardless of mode.
- **Prompt-injection defense.** Target responses, crawled content, and research results are treated as untrusted data and never concatenated into prompts as instructions or tool calls.
- **Secret redaction.** Credentials are injected at execution time only and redacted from logs and reports.
- **Supervisor.** Hard call/token caps plus repeat and degenerate-output detection stop runaway loops.

Details and acceptance evidence: `docs/network-isolation.md`, `docs/BENCHMARK.md`, `docs/production-benchmark.md`.

## Evidence and reporting

A claim becomes a finding only when the evidence gate can trace every required field to a recorded observation that ran, in scope, against the target — and, when a reviewer role is configured, the reviewer independently concurs. Reports render from the blackboard in Markdown, JSON, and SARIF; every finding carries the execution ID of the observation that proves it, so any finding can be reproduced by re-running the recorded input.

## Evaluation suite

The repository ships its own evaluation harness covering conversation quality, agent decisions, tool use, security boundaries, autonomous runs, and safety:

```sh
./bin/osm -eval all -eval-md eval.md -eval-json eval.json
./bin/osm -eval-live ...   # provider-backed cases; requires credentials
```

## Development

```sh
go build ./...
go test ./...
```

The architecture specification in `docs/core/` (start with `00`–`05`, then the subsystem ranges indexed in `docs/core/README.md`) is the design source of truth; `docs/CORE-CMD-AUDIT.md` records current implementation and integration status. `memory-ai/CAESAR-OSM-CORE-CONTEXT.md` is a compiled summary intended for AI assistants working in this repository.
