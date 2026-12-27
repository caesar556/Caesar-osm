package evidence

import "strings"

// VerifyFinding validates the evidence associated with a security finding.
//
// This is an evidence gate, not a vulnerability-specific exploit verifier.
func VerifyFinding(
	f Finding,
	observations []Obs,
) FindingResult {

	result := FindingResult{
		FindingID: f.ID,
		Title:     f.Title,
		Status:    "rejected",
	}

	// Validate finding identity.
	if f.ID == "" || f.Type == "" || f.Target == "" || f.Scope == "" {
		result.Status = "unknown"
		result.Reason = "missing finding identity, type, target or scope"
		return result
	}

	if len(f.EvidenceIDs) == 0 {
		result.Status = "unknown"
		result.Reason = "finding has no referenced evidence"
		return result
	}

	if len(f.RequiredSignals) == 0 {
		result.Status = "unknown"
		result.Reason = "finding has no verification signals"
		return result
	}

	// Index observations by execution ID.
	indexed := make(map[string]Obs, len(observations))

	for _, o := range observations {
		if o.ID == "" {
			continue
		}

		// Keep the first observation for a given ID.
		if _, exists := indexed[o.ID]; !exists {
			indexed[o.ID] = o
		}
	}

	// Validate referenced observations.
	var valid []Obs
	seenIDs := make(map[string]bool)
	scopeMismatchIDs := []string{}

	for _, id := range f.EvidenceIDs {
		if id == "" || seenIDs[id] {
			continue
		}

		seenIDs[id] = true

		o, exists := indexed[id]

		if !exists {
			result.Missing = append(
				result.Missing,
				"observation:"+id,
			)
			continue
		}

		// Exact target and scope matching.
		if o.Target != f.Target || o.Scope != f.Scope {
			result.Missing = append(
				result.Missing,
				"scope_mismatch:"+id,
			)
			scopeMismatchIDs = append(scopeMismatchIDs, id)
			continue
		}

		if !o.Ran || o.Blocked {
			result.Missing = append(result.Missing, "not_run:"+id)
			continue
		}

		if strings.TrimSpace(o.Out) == "" {
			result.Missing = append(
				result.Missing,
				"empty_output:"+id,
			)
			continue
		}

		valid = append(valid, o)
	}

	// Validate every required signal.
	for _, signal := range f.RequiredSignals {
		signal = strings.TrimSpace(signal)

		if signal == "" {
			result.Missing = append(
				result.Missing,
				"empty_signal",
			)
			continue
		}

		found := false

		for _, o := range valid {
			// A signal must appear in the output,
			// but not in the same command input.
			if strings.Contains(o.Out, signal) &&
				!strings.Contains(o.Input, signal) {

				found = true
				result.Evidence = append(
					result.Evidence,
					o.ID,
				)
				break
			}
		}

		if !found {
			result.Missing = append(
				result.Missing,
				signal,
			)
		}
	}

	// Evidence gate: determine verdict based on what's missing.
	if len(scopeMismatchIDs) > 0 {
		// There are scope mismatches - report them in the reason
		result.Status = "rejected"
		result.EvidenceSatisfied = false
		if len(result.Missing) > 0 {
			// Both scope mismatches and other missing items
			result.Reason = "required evidence is missing or invalid: " + strings.Join(scopeMismatchIDs, ",")
		} else {
			// Only scope mismatches
			result.Reason = "scope mismatched for: " + strings.Join(scopeMismatchIDs, ",")
		}
		return result
	}

	if len(result.Missing) > 0 {
		result.Status = "rejected"
		result.EvidenceSatisfied = false
		result.Reason = "required evidence is missing or invalid"
		return result
	}

	result.Status = "evidence_satisfied"
	result.EvidenceSatisfied = true
	result.Reason = "all required signals matched referenced observations"

	return result
}

// Verify validates a structured Claim against recorded, non-blocked observations
// according to kindDef's required fields and evidence-backed signals.
func Verify(c Claim, obs []Obs, kindDef KindTemplate) Verdict {
	claimText := strings.TrimSpace(c.Statement)
	if claimText == "" {
		claimText = c.Kind
	}
	reject := func(reason string) Verdict {
		return Verdict{
			Claim:  claimText,
			OK:     false,
			Status: "rejected",
			Source: "evidence_gate",
			Reason: reason,
		}
	}

	if strings.TrimSpace(c.Kind) == "" {
		return reject("claim missing kind")
	}
	if kindDef.ID != "" && c.Kind != kindDef.ID {
		return reject("claim kind " + c.Kind + " does not match template " + kindDef.ID)
	}
	if len(c.ExecIDs) == 0 {
		return reject("claim references no execution IDs")
	}

	for _, f := range kindDef.RequiredFields {
		if strings.TrimSpace(c.Fields[f]) == "" {
			return reject("missing required field: " + f)
		}
	}

	indexed := make(map[string]Obs, len(obs))
	for _, o := range obs {
		if o.ID == "" {
			continue
		}
		if _, exists := indexed[o.ID]; !exists {
			indexed[o.ID] = o
		}
	}

	var valid []Obs
	seenIDs := make(map[string]bool, len(c.ExecIDs))
	for _, id := range c.ExecIDs {
		if id == "" || seenIDs[id] {
			continue
		}
		seenIDs[id] = true
		o, ok := indexed[id]
		if !ok {
			return reject("referenced observation not found: " + id)
		}
		if !o.Ran || o.Blocked {
			return reject("referenced observation was blocked/not run: " + id)
		}
		if strings.TrimSpace(o.Out) == "" {
			return reject("referenced observation has empty output: " + id)
		}
		if c.Target != "" && o.Target != "" && o.Target != c.Target {
			return reject("target mismatch on observation: " + id)
		}
		if c.Scope != "" && o.Scope != "" && o.Scope != c.Scope {
			return reject("scope mismatch on observation: " + id)
		}
		valid = append(valid, o)
	}
	if len(valid) == 0 {
		return reject("no valid observations referenced")
	}

	// Verify each evidence-backed value appears in output without being typed into input.
	var proofID string
	checkValue := func(val string) (string, string) {
		typed, after, seen := false, false, false
		for _, o := range valid {
			in := strings.Contains(o.Input, val)
			if strings.Contains(o.Out, val) {
				switch {
				case in:
					typed = true
				case seen:
					after = true
				default:
					return o.ID, ""
				}
			}
			seen = seen || in
		}
		if typed {
			return "", "value only appears in output of a command it was typed into"
		}
		if after {
			return "", "value only appears after being typed into an earlier command"
		}
		return "", "value not substantiated by any referenced observation output"
	}

	for _, f := range kindDef.EvidenceFields {
		val := strings.TrimSpace(c.Fields[f])
		if val == "" {
			return reject("missing evidence field: " + f)
		}
		id, errReason := checkValue(val)
		if errReason != "" {
			return reject("evidence field " + f + ": " + errReason)
		}
		if proofID == "" {
			proofID = id
		}
	}

	for _, sig := range kindDef.RequiredSignals {
		sig = strings.TrimSpace(sig)
		if sig == "" {
			continue
		}
		id, errReason := checkValue(sig)
		if errReason != "" {
			return reject("required signal " + sig + ": " + errReason)
		}
		if proofID == "" {
			proofID = id
		}
	}

	if proofID == "" {
		proofID = valid[0].ID
	}

	return Verdict{
		Claim:      claimText,
		OK:         true,
		ExecID:     proofID,
		Status:     "confirmed",
		Source:     "evidence_gate",
		Confidence: 1.0,
		Reason:     "verified against recorded observation",
	}
}
