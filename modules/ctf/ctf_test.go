package ctf_test

import (
	"context"
	"os"
	"testing"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/ctf"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
)

type stubCTFRT struct {
	allowScope bool
	emitted    []events.Event
}

func (s *stubCTFRT) ResolveTool(_ context.Context, c string) (runtime.ToolHandle, error) {
	return runtime.ToolHandle{Capability: c}, nil
}
func (s *stubCTFRT) Exec(_ context.Context, _ runtime.ExecRequest) (runtime.ExecResult, error) {
	return runtime.ExecResult{}, nil
}
func (s *stubCTFRT) CheckScope(_ string) scope.Decision {
	return scope.Decision{Allowed: s.allowScope, Reason: "stub"}
}
func (s *stubCTFRT) RecordEvidence(_ evidence.Obs) (string, error) { return "ev-1", nil }
func (s *stubCTFRT) EmitEvent(ev events.Event)                     { s.emitted = append(s.emitted, ev) }
func (s *stubCTFRT) Context() runtime.InvestigationContext {
	return runtime.InvestigationContext{InvestigationID: "inv-ctf"}
}
func (s *stubCTFRT) Research(_ context.Context, _ string) ([]runtime.ResearchItem, error) {
	return nil, nil
}

func TestClassifyAndTaskGraphRouting(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	crackme := ctf.Classify(ctf.ChallengeInput{TargetPath: exe})
	if crackme.Kind != ctf.KindCrackme || len(crackme.Engines) != 1 || crackme.Engines[0] != "reverse" {
		t.Fatalf("unexpected crackme classification: %+v", crackme)
	}

	pwn := ctf.Classify(ctf.ChallengeInput{TargetPath: exe, Notes: "stack buffer overflow with rop"})
	if pwn.Kind != ctf.KindPwn || len(pwn.Engines) != 2 {
		t.Fatalf("unexpected pwn classification: %+v", pwn)
	}

	web := ctf.Classify(ctf.ChallengeInput{TargetURL: "http://127.0.0.1:9000"})
	if web.Kind != ctf.KindWeb || web.Engines[0] != "web" {
		t.Fatalf("unexpected web classification: %+v", web)
	}

	managed := ctf.Classify(ctf.ChallengeInput{Notes: "obfuscated .NET assembly"})
	if managed.Kind != ctf.KindDotNetJava {
		t.Fatalf("unexpected managed classification: %+v", managed)
	}

	// Reference URL in notes must not misclassify a native binary as multi-stage web.
	withRefURL := ctf.Classify(ctf.ChallengeInput{
		TargetPath: exe,
		Notes:      "see background writeup at https://example.com/web-notes",
	})
	if withRefURL.Kind != ctf.KindCrackme {
		t.Fatalf("reference URL in notes should not trigger web/multi-stage classification: %+v", withRefURL)
	}

	eng := ctf.New()
	rt := &stubCTFRT{allowScope: true}
	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:       "ctf-1",
		Engine:   "ctf",
		ScopeRef: exe,
		Text:     "buffer overflow challenge",
	}, rt)
	if err != nil || res.Status != blackboard.TaskCompleted {
		t.Fatalf("Execute failed: %+v err=%v", res, err)
	}
	if len(res.NextTasks) != 2 || res.NextTasks[1].Engine != "exploitation" {
		t.Fatalf("expected reverse -> exploitation graph, got %+v", res.NextTasks)
	}
	if len(res.NextTasks[1].Dependencies) != 1 || res.NextTasks[1].Dependencies[0] != res.NextTasks[0].ID {
		t.Fatalf("exploitation task must depend on reverse task: %+v", res.NextTasks)
	}
}

func TestVerifyFlagRejectsUnverifiedAndWriteups(t *testing.T) {
	// Research reference (copied writeup) must be rejected.
	writeup := ctf.VerifyFlag("CTF{copied_flag}", evidence.Record{
		ID:       "ref-1",
		Category: evidence.CategoryResearchReference,
		Trust:    evidence.TrustExternalRef,
	})
	if writeup.Verified {
		t.Fatalf("writeup flag must be rejected: %+v", writeup)
	}

	// Unverified record must be rejected.
	unver := ctf.VerifyFlag("CTF{guessed}", evidence.Record{
		ID:       "obs-1",
		Category: evidence.CategoryObservation,
		Trust:    evidence.TrustUnverified,
	})
	if unver.Verified {
		t.Fatalf("unverified flag must be rejected: %+v", unver)
	}

	// Independently verified target record passes.
	ok := ctf.VerifyFlag("CTF{verified_123}", evidence.Record{
		ID:       "ver-1",
		Category: evidence.CategoryVerificationResult,
		Trust:    evidence.TrustVerifiedTarget,
	})
	if !ok.Verified {
		t.Fatalf("verified flag should pass: %+v", ok)
	}
}
