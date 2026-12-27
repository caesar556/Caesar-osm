package evidence

// NormalizeLegacy fills missing fields in older verdicts.
func (v *Verdict) NormalizeLegacy() {
	if v.Status == "" {
		if v.OK {
			v.Status = "confirmed"
		} else if v.Reason != "" {
			v.Status = "rejected"
		} else {
			v.Status = "unknown"
		}
	}

	if v.Source == "" {
		if v.ExecID != "" {
			v.Source = "tool_output"
		} else {
			v.Source = "legacy"
		}
	}

	if v.Freshness == "" {
		v.Freshness = "unknown"
	}

	if v.Confidence == 0 && v.OK {
		v.Confidence = 1.0
	}
}

// Check accepts a claim only if an observation's output matches it
// without the same observation or an earlier observation containing
// the claim in its input.
func Check(
	claim string,
	obs []Obs,
	match func(text, claim string) bool,
) Verdict {

	typed, after, seen := false, false, false

	for _, o := range obs {
		if !o.Ran || o.Blocked {
			continue
		}
		in := match(o.Input, claim)

		if match(o.Out, claim) {
			switch {
			case in:
				typed = true

			case seen:
				after = true

			default:
				return Verdict{
					Claim:  claim,
					OK:     true,
					ExecID: o.ID,
				}
			}
		}

		seen = seen || in
	}

	switch {
	case typed:
		return Verdict{
			Claim:  claim,
			Reason: "only appears in output of a command you typed it into, not found by a tool",
		}

	case after:
		return Verdict{
			Claim:  claim,
			Reason: "only appears after you typed it into a command, not found by a tool",
		}
	}

	return Verdict{
		Claim:  claim,
		Reason: "does not appear in any tool output so far",
	}
}

// VerifyClaims checks arbitrary non-flag claims against logged tool output.
//
// match decides whether an output contains a claim.
// Example: strings.Contains or a custom matching function.
func VerifyClaims(
	claims []string,
	obs []Obs,
	match func(text, claim string) bool,
) []Verdict {

	var vs []Verdict

	for _, claim := range claims {
		if claim == "" {
			continue
		}

		vs = append(vs, Check(claim, obs, match))
	}

	return vs
}
