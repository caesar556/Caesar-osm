package evidence

import (
	"regexp"
	"strings"
)

// CTF flags.
var (
	FlagRE = regexp.MustCompile(
		`\b[A-Za-z0-9_]{1,20}\{[^\s{}]{3,100}\}`,
	)

	guessLine = regexp.MustCompile(
		`(?m)^\s*key=\d+ .* -> .*$`,
	)

	fileName = regexp.MustCompile(
		`^[\w-]+(\.[A-Za-z][A-Za-z0-9]{0,4})+$`,
	)
)

// Placeholder detects example flags, not real findings.
func Placeholder(f string) bool {
	switch inner(f) {
	case "...", "…", "xxx", "XXX", "flag", "value":
		return true
	}

	for _, r := range inner(f) {
		if r != '.' && r != 'x' && r != 'X' {
			return false
		}
	}

	return true
}

// Flags extracts unique flags from the answer portion of a reply.
func Flags(reply string) []string {
	if i := strings.LastIndex(reply, "</think>"); i >= 0 {
		reply = reply[i+len("</think>"):]
	}

	var out []string
	seen := map[string]bool{}

	for _, f := range FlagRE.FindAllString(reply, -1) {
		if !seen[f] && !Placeholder(f) {
			seen[f] = true
			out = append(out, f)
		}
	}

	return out
}

func inner(f string) string {
	return f[strings.Index(f, "{")+1 : len(f)-1]
}

// claimInner returns the inner value of a braced claim, or the whole claim.
func claimInner(claim string) string {
	if i := strings.IndexByte(claim, '{'); i >= 0 && strings.HasSuffix(claim, "}") {
		return claim[i+1 : len(claim)-1]
	}
	return claim
}

// selfAuthoredGuess matches lines where a script explicitly labels its own
// output as a guess or example rather than a derived, verified value.
var selfAuthoredGuess = regexp.MustCompile(`(?i)\b(flag\s*format\s*guess|guessed?\s+flag|fake\s+flag|placeholder\s+flag)\b`)

func isSelfAuthoredGuess(out string) bool {
	for _, l := range strings.Split(out, "\n") {
		if selfAuthoredGuess.MatchString(l) {
			return true
		}
	}
	return false
}

// SeenIn checks whether a flag appears as a standalone decoded value
// or in an expected flag representation.
func SeenIn(out, f string) bool {
	if !strings.HasPrefix(f, "FLAG{") {
		for _, g := range guessLine.FindAllString(out, -1) {
			if strings.Contains(g, f) {
				return true
			}
		}
	}

	out = guessLine.ReplaceAllString(out, "")

	in := inner(f)

	if strings.Contains(out, f) ||
		len(in) >= 8 && strings.Contains(out, "{"+in+"}") {
		return true
	}

	if len(in) < 8 || fileName.MatchString(in) {
		return false
	}

	for _, l := range strings.Split(out, "\n") {
		l = strings.Trim(l, " \t\r\"'`")

		if alone(l, in) ||
			alone(l, strings.ReplaceAll(in, "_", " ")) {
			return true
		}
	}

	return false
}

// alone checks whether a line contains exactly a value,
// optionally preceded by a label.
func alone(line, s string) bool {
	rest, ok := strings.CutSuffix(line, s)

	rest = strings.TrimRight(rest, " \t\"'`")

	if !ok {
		return false
	}

	return rest == "" ||
		strings.HasSuffix(rest, ":") ||
		strings.HasSuffix(rest, "=") ||
		strings.HasSuffix(rest, "->")
}

// asPrinted restores the flag representation found in tool output.
func asPrinted(f string, obs []Obs, named bool) string {
	for _, o := range obs {
		if named || strings.Contains(o.Out, f) {
			return f
		}
	}

	tail := f[strings.Index(f, "{"):]

	for _, o := range obs {
		for _, l := range strings.Split(o.Out, "\n") {
			if guessLine.MatchString(l) {
				continue
			}

			for _, g := range FlagRE.FindAllString(l, -1) {
				if strings.HasSuffix(g, tail) {
					return g
				}
			}
		}
	}

	return f
}

// VerifyFlags verifies every flag found in a model reply.
func VerifyFlags(
	reply string,
	exclude string,
	obs []Obs,
	named bool,
) []Verdict {

	var vs []Verdict

	for _, f := range Flags(reply) {
		if exclude != "" && strings.Contains(exclude, f) {
			vs = append(vs, Verdict{
				Claim:  f,
				Reason: "appears in the challenge text, an example format, not a find",
			})
			continue
		}

		v := Check(f, obs, SeenIn)

		// A script that prints a candidate labeled as a guess is not proof,
		// even when the literal is absent from the short display input.
		if v.OK && v.ExecID != "" {
			for _, o := range obs {
				if o.ID == v.ExecID && isSelfAuthoredGuess(o.Out) {
					v.OK = false
					v.Reason = "self-authored guess in script output, not a derived flag"
					break
				}
			}
		}

		if !v.OK &&
			v.Reason == "does not appear in any tool output so far" {

			for _, o := range obs {
				if strings.Contains(
					o.Out,
					f[strings.Index(f, "{"):],
				) {
					v.Reason = "is only one of xorbrute's brute-force guesses, not a confirmed flag"
					break
				}
			}
		}

		if v.OK {
			if p := asPrinted(f, obs, named); p != f {
				v.Claim = p
				v.Given = f
			}
		}

		vs = append(vs, v)
	}

	return vs
}

// VerifiedFlagProvenance reports whether a flag claim was derived rather than
// self-authored. Used both by the Evidence Gate and by lesson saving so a
// guessed flag is never promoted to a verified lesson.
func VerifiedFlagProvenance(claim, execInput, execArgs, execOutput string) bool {
	for _, f := range Flags(claim) {
		v := Check(f, []Obs{{Ran: true, ID: "check", Input: execInput, Args: execArgs, Out: execOutput}}, SeenIn)
		if v.OK && !isSelfAuthoredGuess(execOutput) {
			return true
		}
	}
	return false
}
