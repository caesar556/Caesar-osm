package model

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

type stubProvider struct {
	caps  Capabilities
	reply Reply
	err   error
	calls int
}

func (s *stubProvider) Complete(_ context.Context, _ []Msg, _ json.RawMessage, _ Params) (Reply, error) {
	s.calls++
	return s.reply, s.err
}

func (s *stubProvider) Capabilities() Capabilities { return s.caps }

func TestRoleGatewayFallbackAndUsageTracker(t *testing.T) {
	primary := &stubProvider{err: errors.New("rate limited"), caps: Capabilities{ContextTokens: 65536, NativeToolCalling: true}}
	secondary := &stubProvider{reply: Reply{Msg: Msg{Role: "assistant", Content: "ok"}, PromptTokens: 100, GenTokens: 20}}

	gw := &RoleGateway{
		Default: &FallbackProvider{Primary: primary, Secondary: secondary},
		Providers: map[string]Provider{
			RoleReviewer: secondary,
		},
	}

	execProv := gw.For(RoleExecutor)
	rep, err := execProv.Complete(context.Background(), []Msg{{Role: "user", Content: "hi"}}, nil, Params{})
	if err != nil || rep.Msg.Content != "ok" {
		t.Fatalf("expected fallback to succeed, got rep=%+v err=%v", rep, err)
	}
	if primary.calls != 1 || secondary.calls != 1 {
		t.Fatalf("expected 1 primary + 1 secondary call, got %d/%d", primary.calls, secondary.calls)
	}

	tracker := NewUsageTracker()
	tracker.Record(RoleExecutor, rep)
	snap := tracker.Snapshot()
	if snap[RoleExecutor].Calls != 1 || snap[RoleExecutor].PromptTokens != 100 || snap[RoleExecutor].GenTokens != 20 {
		t.Fatalf("unexpected usage snapshot: %+v", snap)
	}
}
