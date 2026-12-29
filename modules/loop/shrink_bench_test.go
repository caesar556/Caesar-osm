package loop

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/model"
	"caesar-osm/modules/tools"
)

// benchHistory builds a conversation with many large tool outputs, the shape a
// recon investigation takes after a 22k-name enumeration and a few probes.
func benchHistory(n, size int) []model.Msg {
	msgs := []model.Msg{{Role: "user", Content: "Investigate example.com"}}
	for i := range n {
		id := fmt.Sprintf("c%d", i)
		tc := model.ToolCall{ID: id, Type: "function"}
		tc.Function.Name, tc.Function.Arguments = "recon_lookup", `{"source":"dns","about":"example.com"}`
		msgs = append(msgs,
			model.Msg{Role: "assistant", Reasoning: strings.Repeat("think ", 200), ToolCalls: []model.ToolCall{tc}},
			model.Msg{Role: "tool", ToolCallID: id, Content: strings.Repeat("host record detail\n", size)})
	}
	msgs = append(msgs, model.Msg{Role: "assistant", Content: "DECISION hold the gitea lead"})
	return msgs
}

// BenchmarkShrinkPromptLargeHistory measures the bounded trim an overflow retry
// performs instead of replacing the conversation with a summary.
func BenchmarkShrinkPromptLargeHistory(b *testing.B) {
	st := blackboard.New(filepath.Join(b.TempDir(), "state.json"), "Investigate example.com", "example.com", []string{"example.com"})
	eng := &Engine{
		Tools: &tools.Tools{}, State: st,
		Cfg:   Config{Ctx: 32768, Reply: 2048},
	}
	msgs := benchHistory(40, 180)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		// a fresh copy each round: trimming mutates the messages it bounds
		fresh := append([]model.Msg(nil), msgs...)
		_, _, _ = eng.shrinkPrompt(fresh)
	}
}

// BenchmarkPruneOldReasoning measures dropping replayed thinking from older
// assistant turns on the same history.
func BenchmarkPruneOldReasoning(b *testing.B) {
	msgs := benchHistory(40, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_ = pruneOldReasoning(msgs)
	}
}
