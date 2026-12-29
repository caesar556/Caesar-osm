package loop

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

// reqMessages extracts the messages the fake model received, flattened to role+content.
func reqMessages(t *testing.T, r *unitRig) []struct{ Role, Content string } {
	t.Helper()
	r.fake.mu.Lock()
	defer r.fake.mu.Unlock()
	var out []struct{ Role, Content string }
	for _, req := range r.fake.reqs {
		raw, _ := json.Marshal(req["messages"])
		var msgs []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(raw, &msgs); err != nil {
			t.Fatalf("decode request messages: %v", err)
		}
		for _, m := range msgs {
			out = append(out, struct{ Role, Content string }{m.Role, m.Content})
		}
	}
	return out
}

// Failure summaries must reach the model through the rendered context exactly
// once per request, and never as a second copy of the state summary.
func TestRenderedContextCarriesFailureSummaryOnce(t *testing.T) {
	r := newUnitRig(t, answer("done"))
	r.eng.ContextBuilder = PriorityContextBuilder{}
	fm := NewFailureMemory()
	fm.Record("os_exec", `{"command":"nmap -p- 10.0.0.1"}`, `{"timed_out":true}`)
	fm.Record("msf_exec", `{"module":"x"}`, "0 sessions created")
	r.eng.failures = fm

	msgs := r.eng.withRenderedContext([]model.Msg{{Role: "user", Content: "status?"}})

	var systems, failSections int
	for _, m := range msgs {
		if m.Role == "system" && strings.HasPrefix(m.Content, renderedContextMarker) {
			systems++
			failSections += strings.Count(m.Content, "## Previous Failures")
			if !strings.Contains(m.Content, "TIMEOUT") {
				t.Errorf("system context missing TIMEOUT failure entry:\n%s", m.Content)
			}
			if !strings.Contains(m.Content, "EXPLOIT_FAILED") {
				t.Errorf("system context missing EXPLOIT_FAILED entry:\n%s", m.Content)
			}
		}
	}
	if systems != 1 {
		t.Fatalf("expected exactly one rendered system message, got %d", systems)
	}
	if failSections != 1 {
		t.Fatalf("expected exactly one failure summary section, got %d", failSections)
	}
}

// The resumed attempt must not append a second state summary to the task when a
// ContextBuilder renders it per turn; builder-less engines still get one.
func TestAttemptDoesNotDuplicateStateSummary(t *testing.T) {
	r := newUnitRig(t, answer("done"))
	r.state.AddExec("secret_tool", "in", "out", true, "127.0.0.0/8")
	_ = r.state.Save()

	r.eng.ContextBuilder = PriorityContextBuilder{}
	if _, _, err := r.eng.attempt(context.Background(), true); err != nil {
		t.Fatalf("attempt: %v", err)
	}
	for _, m := range reqMessages(t, r) {
		if m.Role != "user" {
			continue
		}
		if strings.Contains(m.Content, "[State so far") {
			t.Fatalf("state summary duplicated into the task message:\n%.400s", m.Content)
		}
	}
}

func TestAttemptIncludesSummaryWhenNoBuilder(t *testing.T) {
	r := newUnitRig(t, answer("done"))
	r.state.AddExec("secret_tool", "in", "out", true, "127.0.0.0/8")
	_ = r.state.Save()

	if _, _, err := r.eng.attempt(context.Background(), true); err != nil {
		t.Fatalf("attempt: %v", err)
	}
	found := false
	for _, m := range reqMessages(t, r) {
		if m.Role == "user" && strings.Contains(m.Content, "[State so far") {
			found = true
		}
	}
	if !found {
		t.Fatal("builder-less engine must still receive the state summary on resume")
	}
}

// Same representative workload through a real Turn, once with the raw scanner
// output in the conversation and once with the production-compressed form:
// measures the prompt tokens the provider actually receives, and proves the
// compressed run still carries the exploitation-decision evidence.
func TestPromptTokenReductionSameWorkload(t *testing.T) {
	raw := "Nmap scan report for 172.18.0.2\nHost is up (0.0007s latency).\nPORT     STATE SERVICE VERSION\n" +
		"21/tcp   open  ftp    vsftpd 2.3.4\n22/tcp   open  ssh    OpenSSH 4.7p1\n3306/tcp open  mysql  MySQL 5.0.51a\n" +
		"OS details: Linux 2.6.17 - 2.6.36\nNmap done: 1 host up\n" +
		strings.Repeat("Service detection performed. Please report any incorrect results at https://nmap.org/submit/ .\n", 30)
	compressed := tools.CompressForPrompt("os_exec", raw)
	if compressed == raw {
		t.Fatal("workload failed to trigger compression; measurement would be meaningless")
	}
	if !strings.Contains(compressed, "vsftpd 2.3.4") || !strings.Contains(compressed, "21/tcp") {
		t.Fatalf("compressed payload lost exploitation-decision evidence:\n%s", compressed)
	}

	run := func(payload string) (tokens int, sawEvidence bool) {
		r := newUnitRig(t, answer("done"))
		call := model.ToolCall{ID: "c1", Type: "function"}
		call.Function.Name, call.Function.Arguments = "echo_tool", `{"text":"scan"}`
		msgs := []model.Msg{
			{Role: "user", Content: "assess 172.18.0.2"},
			{Role: "assistant", ToolCalls: []model.ToolCall{call}},
			{Role: "tool", ToolCallID: "c1", Content: payload},
		}
		if _, _, _, err := r.eng.Turn(context.Background(), msgs); err != nil {
			t.Fatalf("turn: %v", err)
		}
		for _, m := range reqMessages(t, r) {
			tokens += charsTokens(len(m.Content))
			if strings.Contains(m.Content, "vsftpd 2.3.4") {
				sawEvidence = true
			}
		}
		return tokens, sawEvidence
	}

	before, beforeEvidence := run(raw)
	after, afterEvidence := run(compressed)

	t.Logf("same-workload prompt tokens: before=%d after=%d saved=%d (%.0f%%)",
		before, after, before-after, 100*float64(before-after)/float64(before))
	if !beforeEvidence || !afterEvidence {
		t.Fatalf("evidence visibility before=%v after=%v", beforeEvidence, afterEvidence)
	}
	if after > before*6/10 {
		t.Fatalf("expected ≥40%% prompt-token reduction on the same workload: before=%d after=%d", before, after)
	}
}
func TestTokenBudgetCompactionTrimsOldOutputs(t *testing.T) {
	r := newUnitRig(t, answer("done"))
	r.eng.Cfg.Ctx = 512
	r.eng.Cfg.Reply = 64

	msgs := []model.Msg{{Role: "user", Content: "task"}}
	tc := model.ToolCall{ID: "c", Type: "function"}
	tc.Function.Name, tc.Function.Arguments = "echo_tool", `{}`
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("c%d", i)
		call := model.ToolCall{ID: id, Type: "function"}
		call.Function.Name, call.Function.Arguments = "echo_tool", `{}`
		msgs = append(msgs,
			model.Msg{Role: "assistant", ToolCalls: []model.ToolCall{call}},
			model.Msg{Role: "tool", Content: strings.Repeat("x", 2000), ToolCallID: id})
	}

	out, _, _, err := r.eng.Turn(context.Background(), msgs)
	if err != nil {
		t.Fatalf("turn: %v", err)
	}

	trimmed := 0
	for _, m := range out {
		if strings.Contains(m.Content, "cleared to save context") {
			trimmed++
		}
	}
	note := strings.Contains(r.log.String(), "context nearly full") ||
		strings.Contains(r.log.String(), "old tool outputs cut")
	if trimmed == 0 && !note {
		t.Fatalf("expected token-budget compaction to act; trimmed=%d log:\n%s", trimmed, r.log.String())
	}

	// The newest tool output must survive any compaction path whole: it carries
	// the freshest evidence the agent needs for its next decision.
	whole := 0
	for _, m := range out {
		if m.Role == "tool" && len(m.Content) == 2000 {
			whole++
		}
	}
	if whole < 1 {
		t.Fatalf("expected the newest tool output to survive whole, got %d", whole)
	}
}
