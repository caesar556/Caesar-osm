package evidence

import "strings"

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

// isExploitationOutput returns true when a claim is a system path, CVE
// identifier, or OS-level string that naturally appears in both a shell
// command and its output (e.g. "cat /etc/passwd" and the passwd content).
// For these the "typed" rejection is too strict: the output is what the
// tool returned, not something the model invented.
func isExploitationOutput(claim string) bool {
	lower := strings.ToLower(strings.TrimSpace(claim))
	// File-system paths that appear in commands and their output verbatim.
	// Also accept the slash-less form extracted by the loop's technical claim
	// regex (e.g. "etc/passwd" from "cat /etc/passwd").
	for _, path := range []string{"/etc/", "/root/", "/home/", "/var/", "/usr/", "/bin/", "/proc/", "etc/passwd", "etc/shadow"} {
		if strings.Contains(lower, path) {
			return true
		}
	}
	// CVE identifiers: CVE-YYYY-NNNN
	if len(lower) > 8 && strings.HasPrefix(lower, "cve-") {
		return true
	}
	return false
}

// Check accepts a claim only if an observation's output matches it
// without the same observation or an earlier observation containing
// the claim in its input.
//
// Exception: for exploitation-output claims (file-system paths, CVE IDs)
// the "typed" gate is relaxed — it is expected that the command and its
// output both contain the same path.  The claim is accepted as long as
// the output contains it and the output is not empty.
func Check(
	claim string,
	obs []Obs,
	match func(text, claim string) bool,
) Verdict {

	typed, after, seen := false, false, false
	exploitOutput := isExploitationOutput(claim)

	for _, o := range obs {
		if !o.Ran || o.Blocked {
			continue
		}
		// Raw call arguments (notably os_script source) must be included in the
		// typed-input check: a script that hardcodes a candidate and prints it
		// is the model typing the claim, not a tool discovering it.
		in := match(o.Input, claim) || (o.Args != "" && match(o.Args, claim))
		if !in && o.Args != "" && !exploitOutput {
			if inner := claimInner(claim); len(inner) >= 8 && strings.Contains(o.Args, inner) {
				in = true
			}
		}

		if match(o.Out, claim) {
			switch {
			case in && !exploitOutput:
				// Claim appears in both input/args and output of the same exec and is
				// not an exploitation-output pattern: the model typed it in.
				typed = true

			case in && exploitOutput:
				// Command naturally contains the path/CVE and so does the output
				// (e.g. "cat /etc/passwd" → passwd content). Accept as evidence.
				return Verdict{
					Claim:  claim,
					OK:     true,
					ExecID: o.ID,
				}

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

		seen = seen || in || (o.Args != "" && match(o.Args, claim))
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
