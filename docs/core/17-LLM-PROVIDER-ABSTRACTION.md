# 17 — LLM Provider Abstraction

## What already exists

`agent/internal/model` is a working client for any OpenAI-compatible completion
endpoint — already verified live in two modes per `agent/PLAN_CTF.md`'s status table:
a local `llama-server` (with `--jinja`, tuned sampling) and a hosted API via
`$OSM_API_KEY` with `-model`/`-endpoint` flags using "portable fields only." This is
already most of a provider abstraction; 2.0 formalizes its interface so planner,
executor, and reviewer roles (`04`) can each bind to a different provider independently,
and so Anthropic/Groq/other backends are additions behind the same interface rather than
forks of the client.

## Provider interface

```go
type Params struct {
    Temperature, TopP float64
    TopK              int
    MaxTokens         int
    Effort            string // off|low|medium|high|xhigh — existing concept, kept
}

type Capabilities struct {
    ContextTokens      int
    NativeToolCalling  bool // false => engine must use the TextCalls fallback parser
    Streaming          bool
    SupportsReasoning  bool // "effort" levels meaningfully change behavior
}

type Provider interface {
    Capabilities() Capabilities
    Complete(ctx context.Context, msgs []Msg, tools json.RawMessage, p Params) (Msg, error)
}

// Gateway lets planner/executor/reviewer each bind independently, matching
// agent/PLAN.md's hybrid-model strategy (frontier planner/reviewer, fast local executor).
type Gateway interface {
    For(role string) Provider // role: "planner" | "executor" | "reviewer"
}
```

## Not assuming every model supports identical capabilities

`Capabilities.NativeToolCalling == false` is not a hypothetical: the existing
`tools.TextCalls`/`StripCalls` fallback parser exists precisely because some
model/server combinations (Qwen3/Qwen4 served via llama.cpp) emit tool calls as
`<tool_call>`-wrapped text rather than through the API's structured tool-call fields.
The Agent Loop (`02`, `05`) checks `Capabilities()` once per provider binding and
chooses the structured or text-fallback path accordingly — this is a property of the
*provider binding*, not a per-call decision, since a given model/server combination
doesn't change its calling convention mid-session.

## Retry behavior and provider selection

Transport-level retry (connection failure, 5xx, timeout) lives in the `Provider`
implementation, parameterized by `16`'s general retry policy; `Gateway.For(role)`
resolution happens once per role per engagement (not re-resolved every turn), and a
provider failure that exhausts retries surfaces to the Agent Loop as the model-request
failure case already specified in `16`'s table — it does not cause the Gateway to
silently fail over to a different, unconfigured provider.

## Fallback strategies

A configured fallback provider per role (e.g., "if the frontier planner API is
unreachable, fall back to the local model for planning, in a reduced-capability mode")
is explicit per-engagement configuration, not an implicit behavior — this directly
addresses `agent/PLAN.md`'s own noted risk ("frontier providers interrupt security
workloads mid-scan... OSM local fallback for gated steps") while keeping the fallback
visible in the audit log and the report's methodology section (`19`), since a finding
reasoned about by a different, lower-capability model than the rest of the engagement
is a fact worth knowing when evaluating the finding.

## Cost and token tracking

Every `Complete` call's token usage (prompt + completion) is recorded per role,
aggregated into the engagement's performance summary (`22`) — this is what makes the
"same tasks, local vs. cloud" comparison methodology from `agent/RESEARCH_landscape.md`'s
"Lifted from the ChatGPT architecture review" section (report solves, false positives,
tool calls, tokens in/out, cost per solved task) possible without instrumenting each
eval run by hand.

## Streaming

Where `Capabilities.Streaming` is true, the engine surfaces live token/thinking status
to the user-facing CLI/chat exactly as `cmd/osm/chat.go`'s existing streaming status
display already does — this is a UX concern layered on top of the `Provider` interface,
not a change to the interface's contract (`Complete` returns the final `Msg` either way;
streaming is an additional side channel for progress display).
