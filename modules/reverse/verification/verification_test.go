package verification_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/reverse/solver"
	"caesar-osm/modules/reverse/verification"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
)

type execRuntime struct {
	emitted []events.Event
	evCount int
}

func (r *execRuntime) ResolveTool(_ context.Context, capName string) (runtime.ToolHandle, error) {
	return runtime.ToolHandle{Capability: capName, Available: false}, nil
}

func (r *execRuntime) Exec(ctx context.Context, req runtime.ExecRequest) (runtime.ExecResult, error) {
	cmd := exec.CommandContext(ctx, req.Command, req.Args...)
	out, err := cmd.CombinedOutput()
	res := runtime.ExecResult{
		ExecutionID: "exec-1",
		Ran:         true,
		Stdout:      string(out),
	}
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			res.ExitCode = ee.ExitCode()
			return res, nil
		}
		res.Ran = false
		return res, err
	}
	return res, nil
}

func (r *execRuntime) CheckScope(_ string) scope.Decision        { return scope.Decision{Allowed: true} }
func (r *execRuntime) RecordEvidence(_ evidence.Obs) (string, error) {
	r.evCount++
	return "ev-ver-1", nil
}
func (r *execRuntime) EmitEvent(ev events.Event)                 { r.emitted = append(r.emitted, ev) }
func (r *execRuntime) Context() runtime.InvestigationContext     { return runtime.InvestigationContext{} }
func (r *execRuntime) Research(_ context.Context, _ string) ([]runtime.ResearchItem, error) {
	return nil, nil
}

func TestVerifyAgainstOriginalCrackme(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "crackme.sh")
	script := "#!/bin/sh\nif [ \"$1\" = \"CTF{real_key_123}\" ]; then\n  echo \"ACCESS GRANTED\"\n  exit 0\nelse\n  echo \"DENIED\"\n  exit 1\nfi\n"
	if err := os.WriteFile(target, []byte(script), 0o700); err != nil {
		t.Fatalf("write crackme: %v", err)
	}
	sum := sha256.Sum256([]byte(script))
	hash := hex.EncodeToString(sum[:])

	ws := solver.NewWorkspace(target)
	good, _ := ws.AddCandidate("CTF{real_key_123}", "manual_solve", "solve.py")
	bad, _ := ws.AddCandidate("CTF{fake_key}", "hallucinated", "solve.py")

	rt := &execRuntime{}

	// Wrong candidate fails even if someone tampered with candidate.Verified.
	bad.Verified = true
	resBad := verification.VerifyAgainstTarget(context.Background(), rt, verification.VerifyRequest{
		Target:         target,
		TargetSHA256:   hash,
		TaskID:         "t-ver",
		Candidate:      bad,
		Mode:           verification.ModeArg,
		SuccessPattern: "ACCESS GRANTED",
	})
	if resBad.Verified {
		t.Fatalf("expected bad candidate to fail verification: %+v", resBad)
	}
	if resBad.Trust != evidence.TrustUnverified {
		t.Fatalf("expected TrustUnverified, got %s", resBad.Trust)
	}

	// Tampered target hash fails.
	resHash := verification.VerifyAgainstTarget(context.Background(), rt, verification.VerifyRequest{
		Target:         target,
		TargetSHA256:   "0000000000000000000000000000000000000000000000000000000000000000",
		TaskID:         "t-ver",
		Candidate:      good,
		Mode:           verification.ModeArg,
		SuccessPattern: "ACCESS GRANTED",
	})
	if resHash.Verified {
		t.Fatalf("expected hash mismatch to fail verification")
	}

	// Valid candidate against unmodified original target passes.
	resGood := verification.VerifyAgainstTarget(context.Background(), rt, verification.VerifyRequest{
		Target:         target,
		TargetSHA256:   hash,
		TaskID:         "t-ver",
		Candidate:      good,
		Mode:           verification.ModeArg,
		SuccessPattern: "ACCESS GRANTED",
	})
	if !resGood.Verified {
		t.Fatalf("expected good candidate to verify, got: %+v", resGood)
	}
	if resGood.Trust != evidence.TrustVerifiedTarget {
		t.Fatalf("expected TrustVerifiedTarget, got %s", resGood.Trust)
	}
	if resGood.EvidenceID == "" {
		t.Fatalf("expected recorded evidence ID")
	}
}

func TestVerifyWithPredicate(t *testing.T) {
	cand := solver.Candidate{ID: "c1", Value: "secret"}
	res := verification.VerifyWithPredicate(cand, func(v string) (bool, string) {
		return v == "secret", "matched"
	})
	if !res.Verified {
		t.Fatalf("expected predicate verification to pass")
	}
	fail := verification.VerifyWithPredicate(solver.Candidate{ID: "c2", Value: "nope"}, func(v string) (bool, string) {
		return v == "secret", "mismatch"
	})
	if fail.Verified {
		t.Fatalf("expected predicate verification to fail")
	}
}
