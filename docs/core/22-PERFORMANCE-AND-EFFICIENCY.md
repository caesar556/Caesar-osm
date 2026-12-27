# 22 — Performance and Efficiency

## The governing truth

`agent/PLAN.md` states this plainly and 2.0 does not revisit it: "orchestrator loop is
microseconds; time goes to LLM inference + tool wall-time. Speed = concurrency (parallel
probes/sub-agents), model throughput, and not re-doing work." Every item below is in
service of one of those three levers — it is not a general performance-tuning exercise
disconnected from where the actual cost sits.

## Parallel execution and concurrency control

`internal/loop.go`'s `runBatch` already executes an `Independent`-classified batch of
tool calls concurrently via goroutines + `sync.WaitGroup`, preserving sequential
recording order so exec ids and the audit log stay deterministic regardless of which
goroutine finished first. 2.0 generalizes the existing helper-sub-agent `slots` channel
into a general worker-pool semaphore (`05`) so any independent batch — not only helper
dispatch — is bounded by one configurable concurrency limit, benchmarked before/after
per `agent/PLAN_BUGBOUNTY.md`'s own stated requirement ("Benchmark before/after so the
concurrency is justified, not assumed").

## Resource management and scheduling

The coverage matrix (`07`) is itself a scheduling mechanism: it is what lets "the engine
picks the next untested cell" replace "the model re-plans the whole remaining engagement
every turn," which is where most avoidable LLM-inference cost in a naively-designed agent
actually goes. Scheduling across concurrent helper sub-agents shares the one blackboard
(`08`, `14`) specifically so two helpers never duplicate the same coverage-cell test
against the same asset.

## Token efficiency, caching, and deduplication

- **Context budget discipline** (`15`) keeps per-turn prompt size bounded regardless of
  investigation length — the single biggest token-efficiency lever, because it is what
  prevents token cost from scaling with engagement length at all.
- **Research caching** (`09`) avoids repeat queries within an engagement.
- **The Supervisor's same-target/fetch-dedup nudge** (existing: `fetchKey`'s "same
  target, same result as an earlier call above" detection in `internal/supervisor.go`)
  already prevents the model from re-fetching and re-reading identical content; 2.0
  keeps this unchanged and extends `fetchKey`'s pattern-matching to new tool categories
  (research-source fetches, Metasploit module queries) as they're added.
- **Prompt-cache awareness**: `clearOld`'s existing "only cut when it frees enough
  characters to be worth invalidating the server's prompt-prefix cache" logic is kept
  — `agent/PLAN_CTF.md`'s own measured note ("Prompt cache: 50/50 follow-up requests
  reused the whole earlier prefix... 80% of prompt tokens from cache") is the concrete
  evidence this matters in practice, not a theoretical concern.

## Tool-execution optimization

Output normalization into structured blackboard fields (`05`–`08`) rather than re-
parsing raw text every turn is itself a token-efficiency measure as much as a
correctness one: a parsed, deduplicated attack-surface graph node costs far fewer
re-sent tokens over an engagement's lifetime than re-including a raw `nmap`/`ffuf` dump
every time it's relevant.

## Context efficiency and large-investigation handling

Covered fully in `15`; the performance-specific framing is that the `ContextBuilder`'s
priority ordering is itself the mechanism that keeps a 500-step investigation's per-turn
cost from growing unboundedly — this document does not add a second mechanism, it names
`15`'s existing design as the answer to the performance requirement.

## Benchmark harness per phase

Every phase in `23-IMPLEMENTATION-ROADMAP.md` ships with its own benchmark entry (wall-
clock per engagement, tokens, cost), matching `agent/PLAN.md`'s explicit "Benchmark
harness per phase... Optimize only what it shows slow" principle — performance work is
never speculative; it is driven by a measured regression or a measured bottleneck, the
same discipline the project already applies to correctness via the eval suite (`21`).
