package loop

import (
	"fmt"
	"strings"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/model"
)

const renderedContextMarker = "[OSM engine context; refreshed each turn]"
const compactedContextMarker = "[OSM context compacted; current state is in the refreshed context]"

// withRenderedContext replaces the previous rendered state message with a fresh,
// bounded snapshot before each model request. Conversation/tool messages remain
// intact so providers still receive valid tool-call history.
func (e *Engine) withRenderedContext(msgs []model.Msg) []model.Msg {
	if e == nil || e.State == nil || e.ContextBuilder == nil {
		return msgs
	}
	budget := e.EffectiveContextBudget()
	compacted := false
	for _, msg := range msgs {
		compacted = compacted || strings.Contains(msg.Content, compactedContextMarker)
		if msg.Role == "tool" {
			compacted = true
		}
	}
	if compacted {
		budget.KeepOutputs = -1
	}
	rendered, err := e.ContextBuilder.Render(e.State, e.CoverageMatrix, e.Graph, budget)
	if err != nil || strings.TrimSpace(rendered.Prompt) == "" {
		return msgs
	}
	prompt := rendered.Prompt
	// Append compact failure summary if there are recorded failures.
	// Cap at 800 chars so it doesn't dominate the context budget.
	if e.failures != nil {
		if summary := e.failures.CompactSummary(800); summary != "" {
			prompt += "\n\n" + summary
		}
	}
	out := make([]model.Msg, 0, len(msgs)+1)
	out = append(out, model.Msg{Role: "system", Content: renderedContextMarker + "\n" + prompt})
	for _, msg := range msgs {
		if msg.Role == "system" && strings.HasPrefix(msg.Content, renderedContextMarker) {
			continue
		}
		out = append(out, msg)
	}
	return out
}

// ContextBudget governs token and character budgets for per-turn prompt construction
// (15-MODEL-CONTEXT-MANAGEMENT.md).
type ContextBudget struct {
	MaxPromptTokens int `json:"max_prompt_tokens"`
	ReplyRoom       int `json:"reply_room"`
	SummaryChars    int `json:"summary_chars"`
	KeepOutputs     int `json:"keep_outputs"`
	MaxCandidates   int `json:"max_candidates"`
	MaxGraphItems   int `json:"max_graph_items"`
}

// DefaultContextBudget returns a budget derived from model capabilities and loop defaults.
func DefaultContextBudget(ctxTokens, replyTokens int) ContextBudget {
	if ctxTokens <= 0 {
		ctxTokens = clearAt
	}
	if replyTokens <= 0 {
		replyTokens = replyRoom
	}
	maxPrompt := ctxTokens - replyTokens
	if maxPrompt < 1024 {
		maxPrompt = ctxTokens
	}
	return ContextBudget{
		MaxPromptTokens: maxPrompt,
		ReplyRoom:       replyTokens,
		SummaryChars:    summaryChars,
		KeepOutputs:     keepOutputs,
		MaxCandidates:   5,
		MaxGraphItems:   8,
	}
}

// RenderedContext is the bounded prompt representation built fresh each turn.
type RenderedContext struct {
	Prompt          string `json:"prompt"`
	EstimatedTokens int    `json:"estimated_tokens"`
	Truncated       bool   `json:"truncated"`
}

// promptFloor is the least rendered-snapshot budget, in tokens, once a TPM
// limit tries to shrink it: below this the model loses the leads and recent
// tool results it needs, which costs more steps than the tokens saved.
const promptFloor = 1024

// retryFloorTokens is the snapshot budget for one overflow retry: tighter than
// the TPM floor so the retry request is observably smaller, still large enough
// to keep the objective, coverage state and the newest tool output.
const retryFloorTokens = 640

// recentOutChars bounds each tool-output excerpt inside the rendered snapshot,
// so one verbose scanner result cannot crowd the leads and findings out. It
// matches the per-tool output cap the conversation itself applies.
const recentOutChars = 3000

// ContextBuilder builds a priority-ordered prompt from current engagement state.
type ContextBuilder interface {
	Render(st *blackboard.State, cov *coverage.Matrix, g *attackgraph.Graph, budget ContextBudget) (RenderedContext, error)
}

// ContextExtras carries optional engine-level data that the ContextBuilder can
// include in the rendered prompt. Kept separate from ContextBudget so callers
// that don't need extras can omit it.
type ContextExtras struct {
	Failures *FailureMemory // structured failure memory for do-not-repeat guidance
}

// PriorityContextBuilder implements the 5-tier truncation priority from 15-MODEL-CONTEXT-MANAGEMENT.md:
// 1. Engagement objective and current scope
// 2. Coverage picker's ranked candidates for this turn
// 3. Newest few full tool outputs
// 4. Rendered summary of older executions/findings/failures
// 5. Attack-surface-graph highlights relevant to current candidates
type PriorityContextBuilder struct{}

// Render constructs a fresh, priority-ordered context within budget.MaxPromptTokens.
func (PriorityContextBuilder) Render(
	st *blackboard.State,
	cov *coverage.Matrix,
	g *attackgraph.Graph,
	budget ContextBudget,
) (RenderedContext, error) {
	if budget.MaxPromptTokens <= 0 {
		budget = DefaultContextBudget(clearAt, replyRoom)
	}
	if budget.KeepOutputs < 0 {
		budget.KeepOutputs = 0 // a live conversation already contains its tool outputs
	} else if budget.KeepOutputs == 0 {
		budget.KeepOutputs = keepOutputs
	}
	// A TPM-sized snapshot keeps one newest output instead of two, so the
	// priority sections (objective, leads, findings) keep their room.
	if budget.MaxPromptTokens > 0 && budget.MaxPromptTokens < 4096 {
		budget.KeepOutputs = 1
	}
	if budget.SummaryChars <= 0 {
		budget.SummaryChars = summaryChars
	}
	if budget.MaxCandidates <= 0 {
		budget.MaxCandidates = 5
	}
	if budget.MaxGraphItems <= 0 {
		budget.MaxGraphItems = 8
	}

	// Rough 4 chars/token conservative budget.
	maxChars := budget.MaxPromptTokens * 4
	var sections []string

	// Priority 1: Engagement objective and current scope.
	if st != nil {
		sections = append(sections, fmt.Sprintf("## Objective & Scope\nTask: %s\nScope: %s\nStatus: %s",
			strings.TrimSpace(st.Task()), strings.TrimSpace(st.Scope()), strings.TrimSpace(st.Status())))
	}

	// Priority 2: Coverage picker's ranked candidates.
	if cov != nil {
		stats := cov.Stats()
		var status strings.Builder
		fmt.Fprintf(&status, "## Coverage Status\nCompleted: %d, attempted: %d, blocked: %d, inconclusive: %d, not tested: %d (%.1f%% complete)", stats.Completed, stats.Attempted, stats.Blocked, stats.Inconclusive, stats.NotTested, stats.CompletionPct)
		for _, c := range cov.Cells() {
			if c.Status == coverage.StatusNotTested || c.Assessment == "" {
				continue
			}
			fmt.Fprintf(&status, "\n- [%s] %s %s: %s", c.Status, c.Endpoint, c.VulnClass, c.Assessment)
		}
		sections = append(sections, status.String())
		cands := cov.RankedCandidates("", budget.MaxCandidates)
		if len(cands) > 0 {
			var cb strings.Builder
			cb.WriteString("## Ranked Coverage Candidates\n")
			for i, c := range cands {
				fmt.Fprintf(&cb, "%d. [%s] %s %s (param=%s, status=%s, score=%.2f",
					i+1, c.VulnClass, c.Asset, c.Endpoint, c.Parameter, c.Status, c.Priority)
				if c.Playbook != "" {
					fmt.Fprintf(&cb, ", playbook=%s", c.Playbook)
				}
				cb.WriteString(")\n")
			}
			sections = append(sections, strings.TrimSpace(cb.String()))
		}
	}

	// Priority 3: Newest few full tool outputs.
	if st != nil && budget.KeepOutputs > 0 {
		execs := st.Execs()
		if len(execs) > 0 {
			start := len(execs) - budget.KeepOutputs
			if start < 0 {
				start = 0
			}
			var eb strings.Builder
			eb.WriteString("## Recent Tool Outputs\n")
			for _, ex := range execs[start:] {
				out := strings.TrimSpace(ex.Out)
				if r := []rune(out); len(r) > recentOutChars {
					out = string(r[:recentOutChars]) + " …"
				}
				fmt.Fprintf(&eb, "- [%s] %s(%s) ran=%v\n%s\n", ex.ID, ex.Tool, ex.Input, ex.Ran, out)
			}
			sections = append(sections, strings.TrimSpace(eb.String()))
		}
	}

	// Priority 4: Rendered summary of older executions/findings/failures.
	if st != nil {
		if sum := strings.TrimSpace(st.Summary(budget.SummaryChars)); sum != "" {
			sections = append(sections, "## State Summary\n"+sum)
		}
	}

	// Priority 5: Attack-surface-graph highlights (never the whole graph).
	if g != nil {
		if hl := g.Highlights(budget.MaxGraphItems); len(hl) > 0 {
			sections = append(sections, "## Attack Surface Highlights\n- "+strings.Join(hl, "\n- "))
		}
	}

	var out strings.Builder
	truncated := false
	for _, sec := range sections {
		sep := ""
		if out.Len() > 0 {
			sep = "\n\n"
		}
		if out.Len()+len(sep)+len(sec) <= maxChars {
			out.WriteString(sep)
			out.WriteString(sec)
			continue
		}
		truncated = true
		rem := maxChars - out.Len() - len(sep)
		if rem > 64 {
			out.WriteString(sep)
			out.WriteString(sec[:rem])
		}
		break
	}

	prompt := out.String()
	return RenderedContext{
		Prompt:          prompt,
		EstimatedTokens: (len(prompt) + 3) / 4,
		Truncated:       truncated,
	}, nil
}

// EffectiveContextBudget resolves MaxPromptTokens from the active executor provider if available.
func (e *Engine) EffectiveContextBudget() ContextBudget {
	if e == nil {
		return DefaultContextBudget(clearAt, replyRoom)
	}
	ctxTokens := e.Cfg.Ctx
	if e.Gateway != nil {
		if p := e.Gateway.For(model.RoleExecutor); p != nil {
			if c := p.Capabilities().ContextTokens; c > 0 {
				if ctxTokens <= 0 || c < ctxTokens {
					ctxTokens = c
				}
			}
		}
	}
	e.schemaMu.Lock()
	shrunk := e.snapShrink
	e.schemaMu.Unlock()
	if shrunk {
		// An overflow retry asks for the smallest prompt that still keeps the
		// objective, coverage state and the newest tool output: the retry floor.
		if ctxTokens <= 0 || retryFloorTokens < ctxTokens {
			ctxTokens = retryFloorTokens
		}
		return DefaultContextBudget(ctxTokens, e.Cfg.Reply)
	}
	if limit, _ := e.rateLimit(); limit > 0 {
		// A per-minute token budget that is smaller than the context window can
		// still bind one request, so the rendered snapshot stays inside the room
		// the provider can actually take. The window itself governs by default,
		// and the snapshot never shrinks below a floor that would erase the open
		// leads and findings the model needs to continue the investigation.
		room := max(promptFloor, limit-max(e.reply(), 256))
		if ctxTokens <= 0 || room < ctxTokens {
			ctxTokens = room
		}
	}
	return DefaultContextBudget(ctxTokens, e.Cfg.Reply)
}
