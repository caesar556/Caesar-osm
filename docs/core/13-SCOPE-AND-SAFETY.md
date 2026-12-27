# 13 — Scope and Safety

## What already exists (this is the strongest existing subsystem in the repo)

`agent/internal/scope` is a genuinely sophisticated, tested implementation, not a
sketch. It parses an allowlist of CIDRs, IPs, hostnames, and `*.domain` wildcards with
`!`-prefixed exclusions; checks hosts found in URLs and in network-tool arguments
anywhere in a shell command, including inside `$(...)`, backticks, `bash -c`, `eval`,
heredocs, and wrapper commands (`timeout`, `env`); normalizes every `inet_aton`-accepted
IP form (decimal, hex, octal, IPv4-mapped IPv6) before comparing; and resolves names
live, with a short-TTL cache, rather than trusting a static allowlist of resolved
addresses (closing the DNS-rebinding window between check and use). Its own package
comment is explicit about the two-layer design this spec keeps: the text-based check
"gives the model a clear reason early," while "the network sandbox's firewall
(`tools/netjail.go`) is what enforces the scope" — a host hidden in a shell variable or
an unrecognized tool's flag defeats the text check by design (it can't see what it can't
parse), which is exactly why the network-namespace firewall is the actual backstop, not
a redundant extra layer.

`agent/.github/SECURITY.md` already codifies what counts as a scope/safety violation
worth a security advisory: sandbox escape, secret leakage, a false proof, running
without required approval, and logic bugs that reach hosts or run code the user didn't
choose. 2.0 keeps this exact definition of "in scope for a safety bug."

## Explicit authorization and target identity

An engagement cannot be created without a non-empty, successfully-`Parse`d scope
(`scope.Parse` already rejects an empty allowlist) — there is no "investigate broadly,
I'll figure out the boundary later" mode. Target identity (the engagement's named
assets) and the scope allowlist are recorded together in the blackboard at creation and
are immutable within an engagement except through an explicit, audited scope-amendment
action — never an implicit widening because a redirect or a recon discovery happened to
point somewhere new.

## Scope validation, redirects, and DNS

- A redirect target is checked exactly like any other URL before it's followed — the
  Tool Executor re-runs `CheckURL` on the `Location` header before issuing the follow-up
  request, it does not treat "the target itself redirected me" as implicit authorization
  to leave scope.
- DNS resolution for `*.domain` wildcard entries happens live, per-call, with the
  existing 5-minute cache (`scope.lookUp`) — long enough to avoid resolving the same name
  on every call, short enough that a rebinding attempt within one engagement is still
  caught on the next resolution.
- `inside()` (existing: rejects loopback/private/CGNAT-range resolution results unless
  explicitly in scope) prevents a malicious or compromised DNS answer from redirecting
  the agent at itself or its own infrastructure.

## Tool-level enforcement and execution permissions

Every target-facing tool call passes scope checking before execution (`05`), and the
network-namespace jail (`netjail.go`) enforces it again at the packet level regardless of
whether the text check correctly parsed the command — this redundancy is deliberate
defense-in-depth, matching the package's own documented reasoning, not an
implementation accident to simplify away.

## Destructive-action restrictions and rate limits

- A distinct `Destructive` classification (`05`) applies to anything that could lock an
  account, crash a service, or irreversibly change target state; `Guesses()` (existing:
  detects brute-force-shaped shell commands and request-loop patterns combining a login-
  like endpoint, a credential-shaped field, and a loop construct) is one concrete,
  already-implemented detector feeding this classification, generalized in 2.0 to flag
  any destructive-shaped pattern, not only credential brute force.
- Per-target request budgets and lockout detection (watching for spikes in 429/423/
  auth-failure responses) are new 2.0 controls that sit in the Tool Executor's
  post-execution path, feeding the Supervisor (`16`) the same way repeat/stuck detection
  does today.
- A destructive-classified call always requires approval, regardless of the
  engagement's configured approval tier — there is no `yolo`-tier override for this
  category (`01`'s security requirement, restated here as the enforcement point).

## Human-approval tiers

```go
type ApprovalTier string
const (
    TierAsk      ApprovalTier = "ask"       // every call needs explicit approval
    TierAutoSafe ApprovalTier = "auto_safe" // ReadOnly calls run unapproved; others ask
    TierYolo     ApprovalTier = "yolo"      // non-Destructive calls run unapproved
)
```

`TierYolo` never suppresses the `Destructive` gate — this is a hard architectural
invariant, not a configuration default that happens to be set conservatively. The
existing `Tools.ReadOnly`/`Independent` classification already implements the
`auto_safe` boundary for today's tool set; 2.0 extends the same classification function
to every new tool category rather than introducing a second mechanism.

## Sandboxed exploit development

Covered in full in `11-EXPLOITATION-ENGINE.md`; the invariant restated here is that
exploitation gets no separate, less-restricted execution path — the same `Box`/
`netjail` boundary and the same scope check apply.

## Auditability

Every scope decision (checked, blocked-with-reason, resolved-live) is written to the
append-only audit log (`internal/audit`, existing) alongside every tool execution — a
post-engagement review can reconstruct not just what ran, but what was *attempted and
refused*, which is precisely the SECURITY.md-defined "running without approval" and
"logic bugs that reach hosts... the user didn't choose" bug classes being actively
defended against, visibly, rather than only prevented silently.

## The LLM cannot bypass this through generated commands

Restated as the controlling rule, because it is the thing every other control in this
document depends on: `scope.CheckCommand` parses the *text* of a command the model
proposes, before anything executes, including commands the model itself authored or
templated — there is no "the model wrote this script, so it's trusted" exception
anywhere in the path from proposal to execution (`05`, `11`). Where the text parser
cannot confidently resolve a host (an unrecognized tool, a host hidden in an opaque
variable), the network jail is the structural backstop that makes the gap non-exploitable
rather than merely unlikely.
