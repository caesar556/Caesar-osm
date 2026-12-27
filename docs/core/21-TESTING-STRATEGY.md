# 21 — Testing Strategy

## What already exists

Every core package already has a `_test.go` sibling with real coverage, not stubs:
`internal/scope/scope_test.go` (IP-form and lookalike-host cases — exactly the
adversarial fixtures this document requires), `internal/evidence/evidence_test.go`,
`internal/supervisor/supervisor_test.go`, `internal/blackboard/blackboard_test.go`,
`internal/model/model_test.go`, `internal/loop/{loop,helpers,goal,requests}_test.go`,
`internal/caido/{caido,caido_live}_test.go`, `internal/mcp/mcp_test.go`, and more. CI
(`.github/workflows/ci.yml`) already runs `gofmt` checking, `go vet`, and `go test -race`
against the real sandbox (it installs bubblewrap and the AppArmor rule before testing,
specifically so sandbox tests never skip silently) — plus a separate matrix job building
and testing the C++ graph-visualization engine under AddressSanitizer, UBSan, and
ThreadSanitizer. `agent/PLAN_CTF.md`'s own status table already reports a measured eval
baseline (93.1% solve rate, 0.0 false-positive rate, held-out kinds at 100%) from
`ctf/go_eval.py` — this is a genuine, working eval harness, not an aspiration.

## Unit and integration tests

2.0's new components (`08`'s attack-surface graph, `07`'s coverage matrix, `09`'s
research pipeline, `11`'s exploitation paths, `12`'s generalized evidence gate) each get
unit tests following the existing project convention: deterministic fixtures, `-race`
clean, and — for anything touching scope or evidence — an explicit adversarial fixture
(a lookalike-host test for a new tool adapter, a "claim typed into input, not found in
output" test for the generalized evidence gate, mirroring `scope_test.go`'s and
`evidence_test.go`'s existing style).

## Tool-adapter tests, LLM mocking, agent-loop tests

New tool adapters (Metasploit bridge, additional research-source adapters) get a fake-
server-backed test (the existing `internal/mcp/fakemcp` pattern is the template: a
minimal local fake of the external protocol, not a live dependency, so CI never needs
network access to a real external service). LLM mocking follows the existing
`model_test.go` pattern of a fake OpenAI-compatible HTTP server. Agent-loop tests
extend `loop_test.go`'s existing coverage to the coverage-picker/planning layer (`03`):
given a fixed blackboard state, the picker must return a deterministic, reproducible
ranking.

## State-recovery and evidence-validation tests

A dedicated test class (new, matching `14`'s resumability contract) kills the engine
mid-tool-call via a fixture that simulates process death after a tool starts but before
`AddExec` runs, then asserts the resumed engagement treats that cell as untested rather
than guessing its outcome. Evidence-validation tests extend `evidence_test.go`'s existing
flag-gate cases to the generalized `Claim`/`Verify` path from `12`: a claim's fields
drawn entirely from the model's own request (never from a response) must be rejected,
exactly as today's "typed, not found" rejection reason already covers for flags.

## Scope-enforcement and security tests

`scope_test.go`'s IP-form/lookalike-host matrix is extended, not replaced, for every new
network-touching tool category. A security-test class specifically exercises the
boundaries `.github/SECURITY.md` names as in-scope vulnerability classes: sandbox escape
attempts (writing outside the jailed working directory, reading the hidden home), secret
leakage (does a masked API key ever reach a logged/exported artifact unmasked), false-
proof attempts (can a crafted tool output trick the generalized evidence gate), and
unapproved execution (does a destructive-classified call ever run without the configured
approval).

## End-to-end and regression tests

End-to-end tests run the full loop against the existing CTF harness (`ctf/`, kept as the
fastest, zero-authorization-risk eval surface per `agent/PLAN_CTF.md`'s own reasoning)
and against private, held-out web targets for the bug-bounty-style path (never public,
contamination-prone sets — `RESEARCH_landscape.md` flags XBOW 104 as saturated/
contaminated, and the same caution applies to any public benchmark this project adopts).
A failed run (any kind) is classified and turned into a held-out regression test per
`agent/PLAN.md`'s "failure → regression" principle — this closes the loop between
production failures and the test suite rather than treating them as one-off incidents.

## Performance benchmarks

Benchmarked per phase (`23`), not only at the end: wall-clock per engagement, tokens
in/out, and cost per solved task/finding, tracked the same way `agent/PLAN_CTF.md`'s
baseline table already tracks solve rate — a number that can regress and is watched for
regression, matching `22`.

## The eval suite as CI gate

Per `agent/PLAN.md`'s own community/contribution design (kept unchanged for 2.0): a pull
request must move at least one eval metric up or hold all of them, with proof, and CI
posts the eval delta automatically. This applies identically to 2.0's new subsystems —
a new coverage-matrix vuln class or a new research-source adapter ships with its own
eval fixture from day one, not retrofitted later.

## Deterministic fixtures over real external targets

Ordinary unit tests never depend on a real, live external target — fixtures are fake
servers, recorded responses, or the sandboxed CTF harness. Real-target testing is
reserved for the explicitly-authorized, private eval targets described above, run as a
separate, clearly-labeled eval job, never as part of `go test ./...`.
