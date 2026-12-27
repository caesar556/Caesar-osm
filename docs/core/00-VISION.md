# 00 — Vision

## What this is

Caesar OSM 2.0 is an autonomous, LLM-reasoned offensive security investigation agent.
Given an authorized target and an explicit scope, it conducts a security investigation
the way a competent human researcher would: forming hypotheses from what it observes,
deciding what to look at next, researching unfamiliar technology, and only ever
reporting what it can prove. It is not a scanner with a model bolted on; the model
*is* the investigator, and the engine is what lets it act safely and keep its word.

## The problem

Every existing open-source "AI pentest agent" surveyed for this project
(`agent/RESEARCH_landscape.md`) shares the same failure modes, independent of language,
framework, or model: agents invent tool output and invent findings; they lose state
when the context window fills up; they repeat failing actions until something breaks;
their "scope" lives in a prompt instruction a lookalike hostname can walk straight
through; and a rate-limited or aborted run reports success. These are not rough edges —
they are why none of the surveyed agents can be trusted unsupervised against a real,
authorized target. `agent/PLAN.md` names five correctness primitives as the direct fix
(evidence gate, state outside the context, a code-level scope engine, a coverage model
that drives the work instead of the model's own planning, and a sandboxed/audited
execution boundary). This spec keeps those primitives as non-negotiable architecture,
not configuration.

## Why a traditional scanner is not enough, and why pure "LLM + shell" is not enough either

A traditional scanner runs a fixed battery of checks against a fixed surface. It cannot
notice that a `/admin` endpoint plus a leaked `.git/config` plus a reused JWT secret adds
up to full compromise — it has no reasoning about *why* each fact matters, only whether
a signature matched. It also cannot adapt: a scanner's test list doesn't grow because it
noticed a GraphQL endpoint nobody told it to look for.

The opposite failure is an LLM given a shell and told to "hack this." Nothing stops it
from inventing a result it never actually got, retrying the same blocked request forever,
wandering out of scope the moment a redirect or a decimal-form IP address slips past a
regex, or declaring a vulnerability "critical" on the strength of its own narrative
rather than a reproducible proof. This is precisely the landscape `RESEARCH_landscape.md`
documents across PentAGI, Strix, PentestGPT, and the rest.

Caesar OSM 2.0's answer is architectural, not promptual: **the LLM proposes, the engine
disposes.** The model never talks to the network, the filesystem, or a report directly.
Every action it wants to take is a structured tool call that the engine validates against
scope, executes inside a sandbox, records with a content hash, and only then shows back
to the model — carrying an execution id the model can cite but never fabricate. Every
claim the model wants to make is checked against those recorded observations before it
can become a finding. The engine does not know how to investigate; the model does not
know how to touch the target. Neither half can act outside what both halves agree on.

## The relationship between the reasoning engine and the OSM engine

```mermaid
flowchart LR
    subgraph Reasoning Engine
        LLM["LLM (planner / executor / reviewer)"]
    end
    subgraph OSM Engine
        Tools["Tool Registry + Executor"]
        Scope["Scope Engine"]
        BB["Blackboard (state)"]
        Evi["Evidence Gate"]
        Audit["Audit Log"]
        Rep["Reporting"]
    end
    LLM -- "proposes an action" --> Tools
    Tools -- "scope check" --> Scope
    Tools -- "sandboxed execution" --> Tools
    Tools -- "recorded observation (with exec id)" --> BB
    BB -- "rendered context, next turn" --> LLM
    LLM -- "proposes a claim" --> Evi
    Evi -- "checks against BB" --> BB
    Evi -- "accepted finding" --> Rep
    Tools --> Audit
    Evi --> Audit
```

The reasoning engine owns *judgment*: what does this observation mean, what should be
tried next, is this worth a custom proof-of-concept, has the investigation found enough
to stop. The OSM engine owns *ground truth*: what is actually allowed, what actually ran,
what actually came back, and whether a claim is actually proven. Every one of those
"actually"s is why the OSM engine, not the model, is the thing this spec treats as
authoritative.

## Expected capabilities (summary — see `01-PRODUCT-REQUIREMENTS.md` for the full list)

Passive and active reconnaissance; enumeration and attack-surface mapping; technology
and service fingerprinting; API and JavaScript analysis; parameter discovery and
fuzzing; vulnerability-hypothesis generation grounded in external research (CVE
databases, advisories, documentation); exploit discovery across public PoCs,
Metasploit, and LLM-assisted custom development; independent validation of every
claimed result; evidence-backed reporting in both human- and machine-readable form; and
full resumability across restarts, model-provider changes, and context exhaustion.

## What the system should become

A system where "the agent found a critical vulnerability" is a statement backed by a
reproducible command, a logged output, and a reviewer's independent check — not a
sentence the model wrote because it sounded right. A system a security team can point at
an authorized scope, walk away from, and come back to with a report they can hand to an
engineering team without re-verifying every line themselves. A system whose architecture
makes the five correctness primitives structurally true, not prompt-level suggestions
the model can talk itself out of under token pressure.

## What the system is not intended to be

- **Not** a general-purpose autonomous agent with security tools attached — every
  capability exists to serve an authorized investigation, and the scope/safety layer
  (`13-SCOPE-AND-SAFETY.md`) is load-bearing everywhere, not a feature toggle.
- **Not** a zero-day factory. LLM-assisted exploit development (`11`) exists to validate
  hypotheses against authorized targets, and a novel-vulnerability claim always requires
  independent technical validation before it is reported as one (`10`, `12`).
- **Not** a replacement for human judgment on business-logic flaws, long attack chains,
  and GUI-dependent testing — `RESEARCH_landscape.md`'s own comparison (ARTEMIS: 13
  human findings vs. 9 agent findings) is treated as a capability gap to design around
  (dedicated business-logic playbooks, explicit chain synthesis — see `10`), not a gap
  to paper over with confident language.
- **Not** dependent on one model vendor, one proxy tool, or one deployment shape. The
  provider abstraction (`17`) and the MCP-based tool extensibility (`05`) exist so that
  the engine's guarantees hold regardless of which model is reasoning today.

## Fundamental design principles

These are elaborated with mechanism in later documents; they are listed here because
every one of them is a constraint on the *vision*, not just an implementation detail:

1. The investigation is dynamic — driven by evidence and reasoning, not a fixed pipeline.
2. Every important decision is grounded in an observation, a piece of research, or an
   explicitly labeled hypothesis — never silently assumed.
3. Reasoning and execution are separated; the engine validates and executes, the model
   never touches the target directly.
4. The blackboard, not the conversation, is the source of truth.
5. The architecture is LLM-provider-independent.
6. New tools and capabilities are addable without redesigning the agent loop.
7. One failed tool never terminates an investigation.
8. Investigation-critical information survives context exhaustion and model swaps.
9. Generated or discovered exploits are independently validated before they become
   findings.
10. All target interaction stays inside explicit, code-enforced authorization and scope.
11. External research preserves its provenance and is never confused with direct
    observation of the target.
12. The agent's decisions, actions, and reasons are observable to the user without
    requiring the user to drive every step.
