// Package verification independently validates candidate reverse-engineering
// solutions against the ORIGINAL target binary or validation logic. It never
// trusts a solver script's printed string without executing the original target.
package verification

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/reverse/solver"
	"caesar-osm/modules/runtime"
)

// Mode selects how a candidate input is supplied to the original target.
type Mode string

const (
	ModeArg       Mode = "arg"
	ModePredicate Mode = "predicate"
)

// VerifyRequest describes an independent verification check against the original
// target artifact.
type VerifyRequest struct {
	Target           string           `json:"target"`
	TargetSHA256     string           `json:"target_sha256,omitempty"`
	TaskID           string           `json:"task_id,omitempty"`
	Candidate        solver.Candidate `json:"candidate"`
	Mode             Mode             `json:"mode"`
	Args             []string         `json:"args,omitempty"`
	SuccessPattern   string           `json:"success_pattern,omitempty"`
	ExpectedExitCode *int             `json:"expected_exit_code,omitempty"`
	Timeout          time.Duration    `json:"timeout,omitempty"`
}

// VerifyResult records the independent verification outcome and provenance.
type VerifyResult struct {
	Verified       bool                `json:"verified"`
	Reason         string              `json:"reason"`
	CandidateID    string              `json:"candidate_id"`
	EvidenceID     string              `json:"evidence_id,omitempty"`
	ExecutionID    string              `json:"execution_id,omitempty"`
	ExitCode       int                 `json:"exit_code"`
	MatchedOutput  string              `json:"matched_output,omitempty"`
	TargetSHA256   string              `json:"target_sha256,omitempty"`
	Trust          evidence.TrustLevel `json:"trust"`
	Timestamp      time.Time           `json:"timestamp"`
}

// VerifyAgainstTarget runs the original target binary with the candidate input
// through Runtime and checks both exit code and output pattern. It refuses to
// mark a candidate verified if target integrity fails, execution did not run,
// or output does not match.
func VerifyAgainstTarget(ctx context.Context, rt runtime.Runtime, req VerifyRequest) VerifyResult {
	now := time.Now().UTC()
	res := VerifyResult{
		CandidateID: req.Candidate.ID,
		Trust:       evidence.TrustUnverified,
		Timestamp:   now,
	}
	if rt == nil {
		res.Reason = "verification: runtime is required"
		return res
	}
	if strings.TrimSpace(req.Target) == "" {
		res.Reason = "verification: original target path is required"
		return res
	}
	if strings.TrimSpace(req.Candidate.Value) == "" {
		res.Reason = "verification: candidate value is empty"
		return res
	}

	// Verify target SHA-256 if caller pinned the original artifact hash.
	if data, err := os.ReadFile(req.Target); err == nil {
		sum := sha256.Sum256(data)
		actualHash := hex.EncodeToString(sum[:])
		res.TargetSHA256 = actualHash
		if req.TargetSHA256 != "" && !strings.EqualFold(req.TargetSHA256, actualHash) {
			res.Reason = fmt.Sprintf("verification: target hash mismatch (expected %s, got %s)", req.TargetSHA256, actualHash)
			emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
			return res
		}
	} else if req.TargetSHA256 != "" {
		res.Reason = fmt.Sprintf("verification: cannot read original target to verify hash: %v", err)
		emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
		return res
	}

	rt.EmitEvent(events.Event{
		TaskID:  req.TaskID,
		Type:    events.VerificationStarted,
		Source:  "reverse.verification",
		Message: "verifying candidate against original target",
		Payload: map[string]any{"candidate_id": req.Candidate.ID, "target": req.Target},
	})

	args := append([]string(nil), req.Args...)
	args = append(args, req.Candidate.Value)
	execRes, err := rt.Exec(ctx, runtime.ExecRequest{
		TaskID:  req.TaskID,
		Tool:    "reverse.verify",
		Target:  req.Target,
		Command: req.Target,
		Args:    args,
		Timeout: req.Timeout,
	})
	res.ExecutionID = execRes.ExecutionID
	res.ExitCode = execRes.ExitCode
	if err != nil {
		res.Reason = fmt.Sprintf("verification: execution failed: %v", err)
		emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
		return res
	}
	if !execRes.Ran {
		res.Reason = "verification: original target did not execute"
		if execRes.Blocked != "" {
			res.Reason += ": " + execRes.Blocked
		}
		emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
		return res
	}

	wantExit := 0
	if req.ExpectedExitCode != nil {
		wantExit = *req.ExpectedExitCode
	}
	combined := execRes.Stdout + execRes.Stderr
	if execRes.ExitCode != wantExit {
		res.Reason = fmt.Sprintf("verification: unexpected exit code %d (expected %d)", execRes.ExitCode, wantExit)
		emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
		return res
	}
	if pat := strings.TrimSpace(req.SuccessPattern); pat != "" && !strings.Contains(combined, pat) {
		res.Reason = fmt.Sprintf("verification: success pattern %q not found in original target output", pat)
		emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
		return res
	}

	res.Verified = true
	res.Trust = evidence.TrustVerifiedTarget
	res.MatchedOutput = strings.TrimSpace(combined)
	res.Reason = "candidate independently verified against original target"

	if evID, evErr := rt.RecordEvidence(evidence.Obs{
		Tool:   "reverse.verification",
		Target: req.Target,
		Input:  req.Candidate.Value,
		Args:   strings.Join(args, " "),
		Out:    res.MatchedOutput,
		Ran:    true,
		Scope:  req.Target,
	}); evErr == nil && evID != "" {
		res.EvidenceID = evID
	}

	emitVerificationEvent(rt, req.TaskID, events.VerificationCompleted, res)
	return res
}

// VerifyWithPredicate independently validates a candidate against an explicit
// validation predicate (never trusting the solver's own verified flag).
func VerifyWithPredicate(candidate solver.Candidate, check func(string) (bool, string)) VerifyResult {
	res := VerifyResult{
		CandidateID: candidate.ID,
		Trust:       evidence.TrustUnverified,
		Timestamp:   time.Now().UTC(),
	}
	if check == nil {
		res.Reason = "verification: predicate is required"
		return res
	}
	if strings.TrimSpace(candidate.Value) == "" {
		res.Reason = "verification: candidate value is empty"
		return res
	}
	ok, reason := check(candidate.Value)
	if !ok {
		res.Reason = reason
		if res.Reason == "" {
			res.Reason = "candidate rejected by validation predicate"
		}
		return res
	}
	res.Verified = true
	res.Trust = evidence.TrustVerifiedTarget
	res.Reason = reason
	if res.Reason == "" {
		res.Reason = "candidate passed independent validation predicate"
	}
	return res
}

func emitVerificationEvent(rt runtime.Runtime, taskID string, evType events.Type, res VerifyResult) {
	sev := events.SeverityInfo
	if !res.Verified {
		sev = events.SeverityWarn
	}
	rt.EmitEvent(events.Event{
		TaskID:   taskID,
		Type:     evType,
		Source:   "reverse.verification",
		Severity: sev,
		Message:  res.Reason,
		Payload: map[string]any{
			"candidate_id": res.CandidateID,
			"verified":     res.Verified,
			"evidence_id":  res.EvidenceID,
			"exit_code":    res.ExitCode,
		},
	})
}
