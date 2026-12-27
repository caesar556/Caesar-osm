# 03 — Investigation Lifecycle

This is the most important document in the spec: it is the thing that must be dynamic,
not a disguised fixed pipeline. Read `architecture/INVESTIGATION-SEQUENCE.md` alongside
this for the full sequence diagram; this document defines the stage model and, more
importantly, the rules for how the agent moves between stages.

## The stage model

The seventeen stages from the project brief are real, but they are **not** a pipeline —
they are a vocabulary of states the investigation's attention can be in. A real
engagement visits them out of order, skips most of them for most assets, and runs several
concurrently (one asset in exploitation while another is still in enumeration).

1. Target initialization
2. Scope validation
3. Investigation planning
4. Passive reconnaissance
5. Active reconnaissance
6. Enumeration
7. Attack-surface discovery
8. Research
9. Vulnerability-hypothesis generation
10. Security testing
11. Fuzzing
12. Exploit discovery
13. Exploit development
14. Validation
15. Evidence verification
16. Reporting
17. Investigation completion

## What actually drives the loop: the decision cycle, not the stage list

```mermaid
stateDiagram-v2
    [*] --> Orienting
    Orienting --> Acting: coverage gap or hypothesis selected
    Acting --> Observing: tool executed, recorded
    Observing --> Orienting: update coverage model + graph
    Observing --> ClaimReview: model proposes a claim
    ClaimReview --> Orienting: rejected (recorded, with reason)
    ClaimReview --> Reporting: accepted (becomes a Finding)
    Orienting --> Stopped: no productive coverage gap remains
    Reporting --> Orienting: engagement continues (more assets/hypotheses)
    Reporting --> [*]: engagement scope exhausted
    Stopped --> [*]
```

Every turn, the engine is in **Orienting** or **Acting**. Orienting asks: given the
current attack-surface graph and coverage model (`08`), what is the highest-value
untested cell, open hypothesis, or stale lead? This question is answered by the engine's
coverage picker *and* the model's own reasoning — the coverage picker nominates candidates
(so the model isn't re-deriving "what haven't I tried" from scratch every turn, the
specific failure mode `agent/PLAN.md` calls "cascading misses and over-long planning"),
and the model chooses among them or justifies a different priority. The engine never
silently overrides the model's choice; it narrows the search space and records the
reasoning either way.

## Stage-by-stage: what triggers entry, what triggers exit

| Stage | Entry trigger | Exit / transition |
|---|---|---|
| **Target initialization** | Engagement created (CLI/API call with scope + objective) | Scope successfully parsed → Scope validation |
| **Scope validation** | Always, before any tool executes | Valid, non-empty allowlist → Investigation planning. Invalid → hard stop, no tool call possible (`13`) |
| **Investigation planning** | After scope validation, and re-entered any time the coverage model changes shape (new host discovered, new tech fingerprinted) | A coverage gap or hypothesis is selected → the matching stage below |
| **Passive recon** | Planning selects an unexplored asset with no active footprint yet | New subdomains/certs/OSINT leads recorded → re-enter planning |
| **Active recon** | Planning selects a target needing live confirmation (port/service state) | Live services recorded → re-enter planning or enumeration |
| **Enumeration** | Planning selects a live service with untested surface (endpoints, params, APIs) | New attack-surface nodes recorded (`07`, `08`) |
| **Attack-surface discovery** | Continuous — every recon/enumeration observation updates the graph; this is not a separate gate the model waits on | — |
| **Research** | A fingerprinted technology/version has no existing hypothesis, or an existing hypothesis needs a technical detail the agent doesn't have | Hypotheses recorded with provenance (`09`) → vulnerability investigation |
| **Vulnerability-hypothesis generation** | Research returns a candidate, or enumeration surfaces a pattern matching a known weakness class (a skills playbook, `agent/skills/*`) | Hypothesis added to the coverage model with a confidence and required-evidence statement |
| **Security testing** | A hypothesis is selected by planning | Observation recorded; hypothesis confidence updated |
| **Fuzzing** | Enumeration or testing surfaces a parameter/input with no existing coverage cell | New observations feed back into enumeration's coverage model |
| **Exploit discovery** | A hypothesis reaches "plausible, needs demonstration" | A candidate exploit path selected (`11`: existing PoC / Metasploit / LLM-authored / custom test) |
| **Exploit development** | No existing exploit fits, and the hypothesis is specific enough to author a custom test | Candidate PoC, not yet run |
| **Validation** | Any exploit attempt completes (success, failure, or ambiguous exit) | Independent re-check of effect, never just exit code (`11`) |
| **Evidence verification** | Validation claims an effect | Evidence Gate check (`12`) — only path to a Finding |
| **Reporting** | A Finding is accepted, or the engagement ends | Finding rendered; engagement continues on remaining coverage |
| **Investigation completion** | No coverage gap justifies further spend, hard caps reached, or user stop | Final report, state saved, audit log closed |

## Dynamic behavior the engine must support

- **Skip**: a stage with no applicable entry trigger for the current asset is simply
  never entered for it — there is no "did you check X" gate that blocks progress if X
  doesn't apply.
- **Revisit**: a new recon fact (an unexpected redirect, a newly resolved subdomain) can
  re-open attack-surface discovery for an asset previously thought fully enumerated. The
  coverage model (`08`) is additive, not a one-pass checklist.
- **Branch**: the engine runs independent investigation threads concurrently via helper
  sub-agents sharing one blackboard (`02`), not by forking the whole engagement state.
- **Reprioritize**: the coverage picker's ranking (ported from `agent/internal/recon/
  rules.go`'s lead-scoring approach, generalized beyond recon) is re-evaluated every time
  new evidence lands, not computed once at planning time.
- **Stop**: the model can declare an asset or the whole engagement done; the engine
  independently confirms no unexplored high-score coverage gap remains before honoring a
  full-engagement stop (a model declaring "done" early is itself a failure mode worth
  guarding against structurally, not just trusting).

## What already exists vs. what's new here

`agent/internal/loop.go`'s `Turn`/`attempt`/`Run` cycle already implements the innermost
loop (propose → execute → record → decide-to-continue) and already supports multiple
attempts and resumption. What it does **not** yet have is the outer coverage-model-driven
planning layer described above: today's loop is objective-driven ("solve this task") with
the model doing all of its own prioritization, which is appropriate for CTF (one flag,
bounded scope) and insufficient for open-ended bug-bounty-style engagements per
`agent/PLAN_BUGBOUNTY.md`'s own stated reasoning ("CTF proved the engine; it did NOT
exercise... coverage matrix"). The coverage-picker/planning layer in this document is
new 2.0 design, built on top of the existing loop rather than replacing it.

## Sequence sketch for one investigation turn

See `architecture/INVESTIGATION-SEQUENCE.md` for the full multi-actor diagram. The
condensed version:

```mermaid
sequenceDiagram
    participant Plan as Coverage Picker
    participant LLM as Reasoning Engine
    participant Loop as Agent Loop
    participant Tool as Tool Executor
    participant BB as Blackboard
    participant Gate as Evidence Gate

    Plan->>LLM: candidate gaps/hypotheses (ranked)
    LLM->>Loop: proposal (tool call or claim)
    alt tool call
        Loop->>Tool: scope-checked, sandboxed execute
        Tool->>BB: record exec (id, hash, ran)
        BB-->>LLM: rendered observation (next turn)
    else claim
        Loop->>Gate: verify against BB
        Gate-->>BB: record verdict (accepted or rejected, with reason)
        Gate-->>LLM: verdict (next turn)
    end
    BB->>Plan: coverage model updated
```
