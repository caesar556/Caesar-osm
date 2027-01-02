package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

func (e *Engine) attempt(ctx context.Context, resumed bool) (answer, stop string, err error) {
	task := e.State.Task()
	// The rendered per-turn context already carries the state summary; adding a
	// second copy here would duplicate executions/findings in every prompt.
	// Engines without a ContextBuilder still need the summary in the task.
	if resumed && e.ContextBuilder == nil {
		task += "\n\n" + e.State.Summary(summaryChars)
	}
	if e.Tools != nil {
		if guidance := e.Tools.Offer(ctx, task); guidance != "" {
			task += "\n\n[OSM workflow guidance]\n" + guidance
		}
	}
	if dom := e.intelDomain(); dom != "" && e.Intel != nil {
		if _, intelCtx, ierr := e.Intel.StartEngagement(dom, e.State.Scope(), e.State.Assets()); ierr == nil && intelCtx != "" {
			// An unchanged engagement context is injected once: repeating it every
			// attempt only spends tokens the investigation needs elsewhere.
			e.intelMu.Lock()
			known := e.intelTk == dom && e.intelTx == intelCtx
			e.intelMu.Unlock()
			if !known {
				e.intelMu.Lock()
				e.intelTk, e.intelTx = dom, intelCtx
				e.intelMu.Unlock()
				task += "\n\n" + intelCtx
			}
		}
	}
	if ap := e.attackPathContext(); ap != "" {
		task += "\n\n" + ap
	}
	if wr := e.webResearchContext(); wr != "" {
		task += "\n\n" + wr
	}
	if rc := e.reconResearchContext(); rc != "" {
		task += "\n\n" + rc
	}
	_, answer, stop, err = e.Turn(ctx, []model.Msg{{Role: "user", Content: task}})
	return answer, stop, err
}

// Turn runs model steps on msgs until the model answers without tool calls, the step limit, a cap, the kill switch
// or ctx stops it. out is msgs with this turn appended (every tool call answered, so the conversation can go on);
// answer is the final reply ("" if none); stop is "killed", a cap reason, or "".
func (e *Engine) Turn(ctx context.Context, msgs []model.Msg) (out []model.Msg, answer, stop string, err error) {
	ctx, stopWatch := e.auditWatch(ctx)
	defer stopWatch()
	if wr := e.webResearchContext(); wr != "" && len(msgs) > 0 {
		last := msgs[len(msgs)-1]
		if last.Role == "user" && !strings.Contains(last.Content, "[Web research context") {
			msgs = append([]model.Msg{}, msgs...)
			msgs[len(msgs)-1].Content = last.Content + "\n\n" + wr
		}
	}
	st := e.State
	sup := e.sup()
	p := e.params()
	checks, lastTotal, since := 0, 0, 0
	look := e.Tools != nil && e.Tools.Extra != nil && e.Tools.Extra.Look
	final := false
	e.crewMu.Lock()
	first := len(e.crew)
	e.crewMu.Unlock()
	woken := 0
	defer func() { e.stopHelpers(first) }()
	from, told, coverageNudges := len(st.Log()), false, 0
	// Web runs with a coverage grid must still write a report when the step
	// budget runs out, even without narrow recon_* calls.
	report := func() bool {
		return look || e.Cfg.NoFlagCheck && e.CoverageMatrix != nil && !e.Cfg.Helper ||
			!e.Cfg.Helper && investigated(st.Log()[from:]) >= reconCalls
	}
	last := func() {
		final, told = true, true
		sup.Close()
		msgs = append(msgs, model.Msg{Role: "user", Content: "[osm] The steps are used up and there are no more tools. Write your report now, from what you have seen: each lead with its address and what the answer showed, or that there is none." + e.reconEnd()})
	}
	for step := 0; ; step++ {
		if step >= e.Cfg.MaxSteps+checks+sup.BlockedCount()+woken || step >= e.Cfg.MaxSteps+6+woken {
			if !report() || final {
				e.note("[agent] step limit (%d) reached", e.Cfg.MaxSteps)
				return msgs, "", "", nil
			}
			last()
		}
		if e.auditKilled() || ctx.Err() != nil {
			return msgs, "", "killed", nil
		}
		if r := sup.Stop(); r != "" {
			if look || final || !report() {
				return msgs, "", r, nil
			}
			last()
		}
		if e.Cfg.Inbox != nil && step > 0 {
			for _, text := range e.Cfg.Inbox() {
				st.AddTask(text)
				_ = e.auditWrite("user", map[string]any{"text": text})
				e.emit(Event{Kind: "user", Text: text})
				msgs = append(msgs, model.Msg{Role: "user", Content: text})
			}
		}
		if left := e.Cfg.MaxSteps - step; (e.Cfg.Helper || look) && !told && step > 0 && (left <= nearSteps || sup.CallsLeft() <= nearCalls) {
			told = true
			msgs = append(msgs, model.Msg{Role: "user", Content: fmt.Sprintf("[osm] You are near your limits: about %d replies and %d tool calls left. Start nothing new. Check or prove what you already suspect, then write your report.", left, sup.CallsLeft())})
		}
		if left := e.Cfg.MaxSteps - step; !e.Cfg.Helper && !look && !told && (left <= huntSteps || sup.CallsLeft() <= reconNear && investigated(st.Log()[from:]) >= reconCalls) && len(e.Tools.Stopped()) == 0 && e.hunted(st.Log()[from:]) {
			told = true
			if r := e.openWork(st.Log()[from:]); r != "" {
				msgs = append(msgs, model.Msg{Role: "user", Content: fmt.Sprintf("About %d replies and %d tool calls are left. ", left, sup.CallsLeft()) + r})
			}
		}
		if r := e.reports(first); r != "" {
			msgs = append(msgs, model.Msg{Role: "user", Content: r})
			woken++
		}
		if e.Cfg.Ctx > 0 {
			// Token-budget-based compaction: provider-reported prompt tokens for
			// what was already sent, plus a 4-chars-per-token estimate for the
			// messages added since, compared against the configured context budget.
			est := lastTotal + estTokens(msgs[since:])
			if est > min(e.Cfg.Ctx/2, clearAt) {
				need := est
				if est > e.Cfg.Ctx-e.reply() {
					need = 1
				}
				if c, n := clearOld(msgs, need); n > 0 {
					lastTotal = max(lastTotal-charsTokens(chars(msgs[:since])-chars(c[:since])), 0)
					msgs = c
					est = lastTotal + estTokens(msgs[since:])
					e.note("[agent] context ~%dk tokens: %d old tool outputs cut to their start, now ~%dk", est/1000, n,
						(est)/1000)
				}
			}
			// Only compact when clearing did not free enough room: re-check the
			// estimate after trimming so a budget that already fits is not
			// replaced by a state summary (an avoidable token cost).
			if e.Cfg.Ctx > e.reply() && est > e.Cfg.Ctx-e.reply() {
				msgs, lastTotal, since = e.compact(msgs, true), 0, 0
				msgs = pruneOldReasoning(msgs)
				e.note("[agent] context nearly full: old turns replaced by the state summary")
			}
		}
		schema := e.Schema()
		if final {
			schema = nil
		}
		schemaTokens := charsTokens(len(schema))
		msgs = e.withRenderedContext(msgs)
		var rep model.Reply
		var err error
		toolSchemaRetries, compactRetries, sigRetries, signedRepairRetries := 0, 0, 0, 0
		rateWaited, rateWaits, rlBackoff := time.Duration(0), 0, 3*time.Second
		for {
			// Untrusted-data envelope (W4): wrap tool messages in the request copy
			// only. Stored conversation keeps raw outputs for the evidence gate
			// and blackboard; every provider sees an explicit data boundary.
			sendMsgs := wrapToolMessages(msgs)
			// Tool schemas travel with every request and are billed as prompt
			// tokens, so pacing must reserve them beside the messages and reply.
			if w := e.paceWait(chars(msgs)/4 + schemaTokens + p.MaxTokens); w > 0 {
				e.note("[agent] pacing the provider's per-minute window: waiting %s before the next request", w.Round(time.Second))
				select {
				case <-time.After(w):
				case <-ctx.Done():
					return msgs, "", "killed", nil
				}
			}
			e.markRequest()
			rep, err = e.Model.Chat(ctx, sendMsgs, schema, p)
			if err == nil {
				e.markTokens(rep.PromptTokens + rep.GenTokens)
				// The provider took the reduced prompt: go back to the normal,
				// window-sized state snapshot for the steps that follow.
				e.schemaMu.Lock()
				e.snapShrink = false
				e.schemaMu.Unlock()
			}
			if err != nil && ctx.Err() == nil {
				limit, _, _, wait, hasLimit := model.RateLimitDetails(err)
				if hasLimit {
					lower := strings.ToLower(err.Error())
					if strings.Contains(lower, "tpm") || strings.Contains(lower, "tokens per minute") {
						// A tokens-per-minute limit bounds prompt plus reply tokens.
						e.SetRateLimit(limit, wait)
						p = e.params()
					} else {
						// A requests-per-minute limit (e.g. "Limit 3 requests/minute") is
						// paced by request count, not treated as a token budget.
						e.SetRateLimit(0, wait)
						e.SetRPMLimit(limit)
					}
				}
				// Only a genuine prompt overflow (413 or context-window error)
				// shrinks the prompt. A per-minute limit (429/TPM) never compacts:
				// waiting out its window is the remedy, and compaction would throw
				// away tool results and decisions the investigation still needs.
				if model.PromptReductionNeeded(err) && compactRetries < 2 {
					compactRetries++
					msgs, lastTotal, since = e.shrinkPrompt(msgs)
					msgs = e.withRenderedContext(msgs)
					// Honor the provider's stated window (bounded to 60s) so the
					// per-minute budget resets before continuing the investigation.
					if wait > 0 && wait <= time.Minute {
						e.note("[agent] provider limit with a smaller prompt; waiting %s for the window before retrying", wait.Round(time.Second))
						select {
						case <-time.After(wait):
						case <-ctx.Done():
							return msgs, "", "killed", nil
						}
						rateWaited += wait
					} else {
						e.note("[agent] prompt exceeded the context budget: old tool outputs trimmed, newest kept")
					}
					continue
				}
				transient := model.IsTransientUnavailable(err)
				if hasLimit || model.IsRateLimitText(err.Error()) || transient {
					// A daily quota (TPD/RPD) cannot be waited out within the patience
					// budget — the window resets at midnight, not in minutes. Fail fast
					// so the user sees the error immediately and can switch providers.
					if model.IsDailyQuotaError(err) {
						break // fall through to the terminal error path below
					}
					// A rate-limited or overloaded primary should not burn the whole
					// patience budget before a distinct configured fallback is tried.
					if fb, ok := e.fallbackExecutorReply(ctx, sendMsgs, schema, p); ok {
						rep, err = fb, nil
						break
					}
					// Keep waiting out per-minute windows or transient overload
					// spikes inside the patience budget instead of ending the
					// investigation on a temporary provider hiccup.
					wait := max(wait, rlBackoff)
					if wait > time.Minute {
						wait = time.Minute
					}
					rlBackoff = min(rlBackoff*2, time.Minute)
					if budget := model.RateWaitBudget(); rateWaits < 24 && rateWaited+wait <= budget {
						reason := "provider rate limit; waiting for the per-minute window"
						if transient && !hasLimit && !model.IsRateLimitText(err.Error()) {
							reason = "provider temporarily unavailable; waiting before retrying"
						}
						e.note("[agent] %s %s, then continuing (%s/%s of the patience budget used)",
							reason, wait.Round(time.Second), rateWaited.Round(time.Second), budget.Round(time.Second))
						select {
						case <-time.After(wait + time.Duration(rand.Int63n(int64(wait)/4+1))):
						case <-ctx.Done():
							return msgs, "", "killed", nil
						}
						rateWaited += wait
						rateWaits++
						continue
					}
				}
			}
			// The active executor client failed terminally for this step. The
			// configured role gateway may hold a fallback executor provider; use
			// it once so a persistent primary outage (for example an exhausted
			// provider quota) degrades the run instead of ending it.
			if err != nil && ctx.Err() == nil {
				if fb, ok := e.fallbackExecutorReply(ctx, sendMsgs, schema, p); ok {
					rep, err = fb, nil
				}
			}
			// Gemini thinking mode occasionally rejects replayed functionCall
			// parts whose thought_signature was invalidated by a repaired or
			// re-IDed tool call. One bounded recovery: strip stale signatures
			// from history, disable reasoning effort for this step and retry.
			if err != nil && ctx.Err() == nil && sigRetries == 0 && strings.Contains(strings.ToLower(err.Error()), "thought_signature") {
				sigRetries++
				e.note("[agent] thought_signature rejected; retrying once without stale signatures or reasoning effort")
				for i := range sendMsgs {
					for j := range sendMsgs[i].ToolCalls {
						sendMsgs[i].ToolCalls[j].ExtraContent = nil
					}
				}
				noEffort := "off"
				p.Effort = noEffort
				continue
			}
			if err != nil && ctx.Err() == nil && toolSchemaRetries == 0 && rejectedUnknownTool(err) {
				toolSchemaRetries++
				e.note("[agent] model requested an unadvertised tool; retrying with the available OSM tools")
				msgs = append(msgs, model.Msg{Role: "user", Content: "[osm] The previous request was rejected because it called a tool that is not in the tool list for this step. Use only the tools shown in the current request. To run curl, wget, nmap, or another installed command, use os_exec with the full command in its command field. For a direct HTTP request, use http_request if it is available."})
				continue
			}
			break
		}
		if err != nil {
			if ctx.Err() != nil {
				return msgs, "", "killed", nil
			}
			return msgs, "", "", err
		}
		sup.Spend(rep.GenTokens)
		m := rep.Msg
		m.Content, m.Reasoning = cut(m.Content), cut(m.Reasoning)
		if strings.TrimSpace(m.Content) == "" && strings.TrimSpace(m.Reasoning) != "" {
			// Some reasoning-style providers put the final answer in the
			// reasoning field with an empty content slot. Surface a bounded
			// form as the answer instead of ending the step with empty text.
			raw := strings.TrimSpace(m.Reasoning)
			runes := []rune(raw)
			if len(runes) > 4000 {
				raw = string(runes[:4000])
			}
			m.Content, m.Reasoning = raw, ""
		}
		origIDs := make([]string, len(m.ToolCalls))
		for i, tc := range m.ToolCalls {
			origIDs[i] = tc.ID
		}
		callsBeforeRepair := len(m.ToolCalls)
		var calls []tools.Call
		for _, c := range m.ToolCalls {
			calls = append(calls, tools.Call{Name: c.Function.Name, Args: c.Function.Arguments})
		}
		if len(calls) == 0 {
			calls = tools.TextCalls(m.Content)
			for i, c := range calls {
				tc := model.ToolCall{ID: fmt.Sprintf("call_%d_%d", st.Steps()+1, i), Type: "function"}
				tc.Function.Name, tc.Function.Arguments = c.Name, c.Args
				m.ToolCalls = append(m.ToolCalls, tc)
			}
			if len(calls) > 0 {
				m.Content = tools.StripCalls(m.Content)
			}
		}
		if final {
			calls, m.ToolCalls = nil, nil
		}
		// Gemini thinking mode signs every functionCall in the reply. Fabricating
		// split/repaired calls would put unsigned functionCall parts into history
		// and the next turn fails with HTTP 400 thought_signature. Instead, ask
		// the model once to emit a single well-formed tool call per reply.
		if signedCalls(m.ToolCalls) && concatenatedCalls(calls, m.ToolCalls, e.Tools) && signedRepairRetries == 0 {
			signedRepairRetries++
			e.note("[agent] signed malformed tool call; asking for one well-formed call instead of splitting it")
			msgs = append(msgs, model.Msg{Role: "user", Content: "[osm] Your previous reply contained more than one tool call concatenated into one functionCall. Emit exactly ONE well-formed tool call per reply with valid JSON arguments; the follow-up call will be made in the next step."})
			continue
		}
		// Provider-quirk repair before execution and before the assistant turn
		// is stored: some models concatenate parallel tool-call names as well as
		// arguments (e.g. "http_requesthttp_request"). Split paired names and
		// argument objects into separate calls so none are silently dropped and
		// the provider never receives an unknown function name.
		if e.Tools != nil && len(calls) > 0 && len(calls) == len(m.ToolCalls) {
			validNames := toolNames(e.Tools.Schema())
			if len(validNames) > 0 {
				var nameCalls []tools.Call
				var nameToolCalls []model.ToolCall
				for i, c := range calls {
					tc := m.ToolCalls[i]
					names := splitConcatNames(tc.Function.Name, validNames)
					parts := splitConcatArgs(c.Args)
					switch {
					case len(names) > 1 && len(parts) == len(names):
						e.note("[agent] split %d concatenated tool calls for %q", len(names), tc.Function.Name)
						for j, name := range names {
							nameCalls = append(nameCalls, tools.Call{Name: name, Args: parts[j]})
							ntc := model.ToolCall{ID: fmt.Sprintf("call_%d_%d_%d", st.Steps()+1, i, j), Type: "function"}
							ntc.Function.Name, ntc.Function.Arguments = name, parts[j]
							nameToolCalls = append(nameToolCalls, ntc)
						}
					case len(names) > 1:
						e.note("[agent] repaired concatenated tool name %q to %q", tc.Function.Name, names[0])
						nameCalls = append(nameCalls, c)
						tc.Function.Name = names[0]
						nameToolCalls = append(nameToolCalls, tc)
					default:
						nameCalls = append(nameCalls, c)
						nameToolCalls = append(nameToolCalls, tc)
					}
				}
				calls, m.ToolCalls = nameCalls, nameToolCalls
			}
		}
		// Split concatenated JSON argument blobs into their individual calls
		// rather than silently dropping later ones, and assign unique non-empty
		// ids so replaying the turn never trips a provider 400.
		if len(calls) > 0 && len(calls) == len(m.ToolCalls) {
			var expandedCalls []tools.Call
			var expandedToolCalls []model.ToolCall
			for i, c := range calls {
				parts := splitConcatArgs(c.Args)
				switch {
				case len(parts) > 1:
					e.note("[agent] split %d concatenated tool arguments for %s", len(parts), c.Name)
					for j, part := range parts {
						cc := c
						cc.Args = part
						expandedCalls = append(expandedCalls, cc)
						tc := model.ToolCall{ID: fmt.Sprintf("call_%d_%d_%d", st.Steps()+1, i, j), Type: "function"}
						tc.Function.Name, tc.Function.Arguments = c.Name, part
						expandedToolCalls = append(expandedToolCalls, tc)
					}
				case len(parts) == 1 && parts[0] != c.Args:
					e.note("[agent] repaired malformed tool arguments for %s", c.Name)
					c.Args = parts[0]
					expandedCalls = append(expandedCalls, c)
					tc := m.ToolCalls[i]
					tc.Function.Arguments = c.Args
					expandedToolCalls = append(expandedToolCalls, tc)
				default:
					expandedCalls = append(expandedCalls, c)
					expandedToolCalls = append(expandedToolCalls, m.ToolCalls[i])
				}
			}
			calls, m.ToolCalls = expandedCalls, expandedToolCalls
		}
		splitOrRepaired := len(m.ToolCalls) != callsBeforeRepair
		seenIDs := map[string]bool{}
		for i := range calls {
			if fixed := fixConcatArgs(calls[i].Args); fixed != calls[i].Args {
				e.note("[agent] repaired malformed tool arguments for %s", calls[i].Name)
				calls[i].Args = fixed
			}
			if i < len(m.ToolCalls) {
				m.ToolCalls[i].Function.Arguments = calls[i].Args
				if id := strings.TrimSpace(m.ToolCalls[i].ID); id == "" || seenIDs[id] {
					m.ToolCalls[i].ID = fmt.Sprintf("call_%d_%d", st.Steps()+1, i)
				}
				seenIDs[m.ToolCalls[i].ID] = true
			}
		}
		// If any call was split, repaired or re-IDed, its provider signature no
		// longer matches the stored call; clear signatures on all calls in this
		// message so replaying history never trips a thought_signature 400.
		for i := range m.ToolCalls {
			if splitOrRepaired || m.ToolCalls[i].ID != origIDs[i] {
				for j := range m.ToolCalls {
					m.ToolCalls[j].ExtraContent = nil
				}
				break
			}
		}
		msgs = append(msgs, model.Msg{Role: "assistant", Content: m.Content, Reasoning: m.Reasoning, ToolCalls: m.ToolCalls})
		msgs = pruneOldReasoning(msgs)
		lastTotal, since = rep.PromptTokens+rep.GenTokens, len(msgs)
		st.Step()
		e.emit(Event{Kind: "step", Step: st.Steps(), Prompt: rep.PromptTokens, Gen: rep.GenTokens, TPS: rep.TPS})
		if rep.Cut {
			e.note("[agent] reply cut at the %d-token reply limit", p.MaxTokens)
		}
		if len(calls) == 0 && rep.Cut {
			if checks < 2 {
				checks++
				msgs = append(msgs, model.Msg{Role: "user", Content: "Your last reply was cut at the length limit. Give a complete, shorter answer; do not repeat the truncated text."})
				continue
			}
			return msgs, "", "reply-truncated", nil
		}
		if len(calls) == 0 {
			var bad []evidence.Verdict
			for _, v := range evidence.VerifyFlags(m.Content, "", st.Obs(), e.Cfg.Named, e.flagChallenge()) {
				if !v.OK && !e.Cfg.NoFlagCheck && !strings.Contains(st.Task(), v.Claim) {
					bad = append(bad, v)
				}
			}
			if len(bad) > 0 && len(st.Obs()) > 0 && checks < 2 {
				checks++
				var claims []string
				for _, v := range bad {
					e.record(v)
					claims = append(claims, v.Claim)
				}
				msg := fmt.Sprintf("Check: %s %s. Don't guess a flag: keep investigating with the tools, or say "+
					"you haven't found it yet.", strings.Join(claims, ", "), bad[0].Reason)
				e.note("[verifier] %s", msg)
				msgs = append(msgs, model.Msg{Role: "user", Content: msg})
				continue
			}
			e.emit(Event{Kind: "answer", Text: m.Content})
			if hs := e.untold(first); len(hs) > 0 {
				e.Gate(m.Content, st.Task())
				e.note("[agent] waiting for %d background agents", len(hs))
				for _, h := range hs {
					<-h.done
				}
				continue
			}
			coveragePush := ""
			if coverageNudges < 1 && e.Cfg.MaxSteps-step > 2 {
				coveragePush = e.openCoverageWork()
			}
			if log := st.Log(); !e.Cfg.Helper && len(e.Tools.Stopped()) == 0 &&
				(!told && e.hunted(log[from:]) || coveragePush != "" && webHunted(log[from:])) {
				if coveragePush == "" {
					told = true
				} else {
					coverageNudges++
					told = true
				}
				r := e.openWork(log[from:])
				if r == "" {
					r = coveragePush
				} else if coveragePush != "" {
					r += "\n\n" + coveragePush
				}
				if r != "" {
					e.Gate(m.Content, st.Task())
					e.note("[agent] not finished: something worth a look is still open")
					msgs = append(msgs, model.Msg{Role: "user", Content: r})
					continue
				}
			}
			return msgs, m.Content, "", st.Save()
		}
		callID := func(i int) string {
			if i < len(m.ToolCalls) && m.ToolCalls[i].ID != "" {
				return m.ToolCalls[i].ID
			}
			return fmt.Sprintf("call_%d_%d", st.Steps(), i)
		}
		if parallelBatch(e.Tools, calls) {
			outs, killed := e.runBatch(ctx, calls)
			for i, out := range outs {
				msgs = append(msgs, model.Msg{Role: "tool", Content: out, ToolCallID: callID(i)})
			}
			if killed {
				return msgs, "", "killed", st.Save()
			}
		} else {
			for i := 0; i < len(calls); i++ {
				c := calls[i]
				if e.auditKilled() || ctx.Err() != nil {
					for ; i < len(calls); i++ {
						msgs = append(msgs, model.Msg{Role: "tool", Content: "(not run: stopped)", ToolCallID: callID(i)})
					}
					return msgs, "", "killed", st.Save()
				}
				if n := slices.IndexFunc(calls[i:], func(c tools.Call) bool { return c.Name != "delegate" }); e.Cfg.Delegate && n != 0 {
					if n < 0 {
						n = len(calls) - i
					}
					for k, out := range e.delegates(ctx, msgs, calls[i:i+n], first) {
						msgs = append(msgs, model.Msg{Role: "tool", Content: out, ToolCallID: callID(i + k)})
					}
					i += n - 1
					continue
				}
				msgs = append(msgs, model.Msg{Role: "tool", Content: e.runCall(ctx, c), ToolCallID: callID(i)})
			}
		}
		if err := st.Save(); err != nil {
			return msgs, "", "", err
		}
		if sup.Repeating() {
			e.note("[agent] the model repeated the same call 3 times: ending this attempt")
			return msgs, "", "", nil
		}
	}
}

// openWork returns what a hunt or investigation would leave open if it ended now; "" for nothing.
func (e *Engine) openWork(execs []blackboard.Exec) string {
	if e.Tools.Extra != nil && e.Tools.Extra.Recon != nil {
		ls, more := e.Tools.ReconOpen(reconWorth, 6)
		if len(ls) > 0 {
			s := "[osm] These recon leads are still open:\n  " + strings.Join(ls, "\n  ")
			if more > 0 {
				s += fmt.Sprintf("\n  and %d more", more)
			}
			s += "\nTake the ones that can still change the picture. Close those that can't with recon_note and a reason. Then write the report."
			return s
		}
	}
	if investigated(execs) < reconCalls {
		return reminder(e.State.Log())
	}
	ls, more := e.Tools.ReconOpen(reconWorth, 6)
	if len(ls) == 0 {
		return ""
	}
	if more > 0 {
		ls = append(ls, fmt.Sprintf("and %d more (recon_map)", more))
	}
	return "[osm] These leads are still open:\n  " + strings.Join(ls, "\n  ") + "\nTake the ones that can still change the picture. " +
		"Close those that can't with recon_note and a reason. Then write the report."
}

// reconEnd returns the map view for a report that has to be written now.
func (e *Engine) reconEnd() string {
	if v := e.Tools.ReconView(2500); v != "" {
		return "\n\n" + v
	}
	return ""
}

const (
	reconWorth = 60
	reconNear  = 25
	reconCalls = 3
)

func investigated(execs []blackboard.Exec) (n int) {
	for _, x := range execs {
		if x.Tool == "recon_lookup" || x.Tool == "recon_probe" || x.Tool == "recon_ports" {
			n++
		}
	}
	return n
}

func (e *Engine) hunted(execs []blackboard.Exec) bool {
	if investigated(execs) >= reconCalls {
		return true
	}
	n := 0
	for _, x := range execs {
		if x.Ran && (x.Tool == "request_as" || x.Tool == "prove_access" || x.Tool == "prove_change") {
			n++
		}
	}
	return n >= huntCalls
}

// webHunted reports whether an attempt actually interacted with the target
// through HTTP, shell, or scan tools. It is used for coverage push-back on web
// runs that do not use the narrow recon_*/request_as/prove_* family.
func webHunted(execs []blackboard.Exec) bool {
	for _, x := range execs {
		if !x.Ran {
			continue
		}
		switch x.Tool {
		case "http_request", "os_exec", "run_shell", "curl", "crawl", "request_as", "exploit_attempt", "nuclei":
			return true
		}
	}
	return false
}

// openCoverageWork returns a bounded push-back when a non-flag investigation
// wants to stop with no accepted findings while coverage cells remain open.
// It never invents evidence or bypasses scope/step limits.
func (e *Engine) openCoverageWork() string {
	if e == nil || e.State == nil || e.CoverageMatrix == nil || !e.Cfg.NoFlagCheck {
		return ""
	}
	if slices.ContainsFunc(e.State.Findings(), func(v evidence.Verdict) bool { return v.OK }) {
		return ""
	}
	cells := e.CoverageMatrix.RankedCandidates("", 3)
	if len(cells) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[osm] Stopping with no accepted findings while these coverage cells are still open:\n")
	for _, c := range cells {
		fmt.Fprintf(&b, "  - %s | %s | %s (%s)\n", c.Asset, c.Endpoint, c.VulnClass, c.Status)
	}
	b.WriteString("Test the highest-priority cell with the tools, or record it with coverage_assess backed by execution evidence, before writing your final answer.")
	return b.String()
}

// phaseDropped lists tools whose schemas are withheld while the investigation
// is still in its recon phase: heavy exploitation and scanner surfaces that no
// call has used yet. They stay one `load` away, and the first call of that
// family (or an explicit load of their group) restores them for the rest of the
// attempt, so nothing the model needs is ever unreachable.
var phaseDropped = map[string]bool{
	"exploit_attempt": true,
	"nuclei":         true,
	"msf_search":     true,
	"msf_info":       true,
	"msf_exec":       true,
}

// phaseExploitTools names the tools that end the recon phase for schema
// purposes once any of them ran.
var phaseExploitTools = map[string]bool{
	"exploit_attempt": true, "nuclei": true, "msf_exec": true,
	"msf_search": true, "msf_info": true, "prove_xss": true, "prove_callback": true,
}

// phaseExploitStarted reports whether an exploitation-family tool has run or
// been loaded in this conversation, which ends the recon schema phase.
func (e *Engine) phaseExploitStarted() bool {
	e.schemaMu.Lock()
	seen := e.exploitSeen
	e.schemaMu.Unlock()
	if seen {
		return true
	}
	return e.Tools != nil && e.Tools.AnyLoaded(phaseExploitTools)
}

// Schema returns the job's tools, plus delegate when offered. During a recon
// phase (no exploitation-family call has run and the model has not loaded those
// groups) the heavy exploitation and scanner schemas are withheld: they travel
// with every request and are billed as prompt tokens against the same
// per-minute budget as the messages.
func (e *Engine) Schema() json.RawMessage {
	raw := e.Tools.Schema()
	if drop := e.phaseDrop(); drop != nil {
		raw = e.filterSchema(raw, drop)
	}
	base := strings.TrimSuffix(strings.TrimSpace(string(raw)), "]")
	if base != "[" {
		base += ", "
	}
	base += `{"type":"function","function":{"name":"coverage_assess","description":"Record a coverage assessment backed by existing Blackboard execution evidence. COMPLETED needs NEGATIVE or accepted FINDING outcome.","parameters":{"type":"object","properties":{"cell_id":{"type":"string"},"status":{"type":"string","enum":["ATTEMPTED","COMPLETED","BLOCKED","INCONCLUSIVE"]},"outcome":{"type":"string","enum":["NEGATIVE","FINDING"]},"assessment":{"type":"string"},"exec_ids":{"type":"array","items":{"type":"string"}},"blocked_input":{"type":"string"}},"required":["cell_id","status","assessment"]}}}`
	base += `, {"type":"function","function":{"name":"coverage_seed","description":"Add a NOT_TESTED coverage cell for an in-scope asset and endpoint. The reason describes why this test target is in scope for the investigation.","parameters":{"type":"object","properties":{"asset":{"type":"string"},"endpoint":{"type":"string"},"parameter":{"type":"string"},"vuln_class":{"type":"string"},"reason":{"type":"string"}},"required":["asset","endpoint","vuln_class","reason"]}}}`
	if e.Cfg.Delegate {
		base += ", " + delegateSchema(e.Cfg.Agents)
	}
	return json.RawMessage(base + "]")
}

// exploitTaskRE detects tasks that ask for exploitation or verification, where
// withholding exploit/verification tools would strand the model in recon.
var exploitTaskRE = regexp.MustCompile(`(?i)\b(exploit|verify|prove|validate|attack|pentest|pen[- ]test|pwn|breach|compromise|payload)\b`)

// exploitPhaseNeeded reports whether the task or the Blackboard's open
// hypotheses call for exploitation/verification tools to be visible now.
func (e *Engine) exploitPhaseNeeded() bool {
	if e == nil || e.State == nil {
		return false
	}
	if exploitTaskRE.MatchString(e.State.Task()) {
		return true
	}
	return e.hasOpenHypothesis()
}

// hasOpenHypothesis reports whether the Blackboard holds an unclosed hypothesis
// that still needs verification.
func (e *Engine) hasOpenHypothesis() bool {
	if e == nil || e.State == nil {
		return false
	}
	for _, h := range e.State.Hypotheses() {
		st := strings.ToLower(strings.TrimSpace(h.Status))
		if st != blackboard.HypothesisConfirmed && st != blackboard.HypothesisRejected &&
			st != "closed" && st != "disproved" && st != "false" {
			return true
		}
	}
	return false
}

// phaseDrop is nil once the investigation left its recon phase or the task
// asks for exploitation/verification.
func (e *Engine) phaseDrop() map[string]bool {
	if e.phaseExploitStarted() || e.exploitPhaseNeeded() {
		return nil
	}
	return phaseDropped
}

// filterSchema removes each dropped tool's schema element from a JSON array of
// function schemas, keeping every other element byte for byte.
func (e *Engine) filterSchema(raw json.RawMessage, drop map[string]bool) json.RawMessage {
	if len(drop) == 0 {
		return raw
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err != nil {
		return raw
	}
	kept := parts[:0]
	for _, p := range parts {
		var def struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if json.Unmarshal(p, &def) == nil && drop[def.Function.Name] {
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) == len(parts) {
		return raw
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return raw
	}
	return b
}

// fallbackExecutorReply completes one executor step through a genuinely distinct
// secondary provider configured as a role fallback. Retrying the very same
// client that just failed would mask a provider error as a "role fallback"
// success instead of reporting it accurately.
func (e *Engine) fallbackExecutorReply(ctx context.Context, msgs []model.Msg, schema json.RawMessage, p model.Params) (model.Reply, bool) {
	if e == nil || e.Gateway == nil {
		return model.Reply{}, false
	}
	prov := e.Gateway.For(model.RoleExecutor)
	var fallback model.Provider
	if fp, ok := prov.(*model.FallbackProvider); ok && fp != nil {
		fallback = fp.Secondary
	} else if cp, ok := prov.(*model.ClientProvider); ok && cp != nil && cp.Client != nil {
		// A role gateway wrapping the same failed client is not a fallback.
		if e.Model == nil || (cp.Client != e.Model && cp.Client.URL != e.Model.URL) {
			fallback = cp
		}
	}
	if fallback == nil {
		return model.Reply{}, false
	}
	rep, err := fallback.Complete(ctx, msgs, schema, p)
	if err != nil {
		return model.Reply{}, false
	}
	e.markTokens(rep.PromptTokens + rep.GenTokens)
	e.note("[agent] primary executor provider failed; completed this step through the configured role fallback")
	return rep, true
}

// signedCalls reports whether the provider attached thought signatures to any
// functionCall part (Gemini thinking mode).
func signedCalls(tcs []model.ToolCall) bool {
	for _, tc := range tcs {
		if len(tc.ExtraContent) > 0 {
			return true
		}
	}
	return false
}

// concatenatedCalls detects the malformed parallel-call shape that would
// require fabricating unsigned tool calls in a signed history.
func concatenatedCalls(calls []tools.Call, tcs []model.ToolCall, t *tools.Tools) bool {
	if t == nil || len(calls) == 0 || len(calls) != len(tcs) {
		return false
	}
	names := toolNames(t.Schema())
	for i, c := range calls {
		if len(splitConcatNames(tcs[i].Function.Name, names)) > 1 || len(splitConcatArgs(c.Args)) > 1 {
			return true
		}
	}
	return false
}
