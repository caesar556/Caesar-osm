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

// flagProofDenyTools lists tools whose output is a prompt, memory, listing or
// control channel instead of a challenge-derived observation. A flag literal
// that only shows up there was read from OSM's own text, not derived from the
// challenge, so it must never substantiate a flag claim.
var flagProofDenyTools = map[string]bool{
	"load": true, "tasks": true, "coverage_assess": true, "coverage_seed": true,
	"delegate": true, "remember": true, "notes": true,
	"web_search": true, "web_open": true, "web_research": true, "web_intel": true,
	"os_env": true, "tool_ensure": true, "failure_recover": true,
}

// lessonMarkers identify observations that replayed OSM's stored lessons or
// playbooks. Lesson bodies quote past flags, so those outputs are guidance,
// never proof for a new session's flag claim.
var lessonMarkers = []string{
	"/.osm/lessons", "/.osm/skills", "SKILL.md",
	"learned lessons:", "Active playbook:", `resolved "`,
}

// scriptExecMarker indicates a script spawns a process; only such a script can
// drive the challenge artifact itself rather than just print computed text.
var scriptExecMarker = regexp.MustCompile(`(?i)subprocess|popen|os\.system|os\.exec|execv|spawn|\bsystem\(|\./|bash |sh -c`)

func isScriptTool(tool string) bool {
	return strings.Contains(strings.ToLower(tool), "script")
}

func mentionsLessons(blob string) bool {
	low := strings.ToLower(blob)
	for _, m := range lessonMarkers {
		if strings.Contains(low, strings.ToLower(m)) {
			return true
		}
	}
	return false
}

// FlagProofObs filters observations down to the ones allowed to substantiate a
// flag claim. challenge is the local challenge directory/path when known.
//
// Rules: outputs from denied prompt/memory tools never count; observations that
// reference OSM's lesson or playbook stores never count (they quote old flags);
// script-tool outputs count only when the recorded script both references the
// challenge location and spawns a process, i.e. it drives the challenge artifact
// instead of printing a self-authored candidate.
func FlagProofObs(obs []Obs, challenge string) []Obs {
	out := make([]Obs, 0, len(obs))
	for _, o := range obs {
		if !o.Ran || o.Blocked {
			continue
		}
		if flagProofDenyTools[o.Tool] {
			continue
		}
		if mentionsLessons(o.Input + "\n" + o.Args) {
			continue
		}
		if isScriptTool(o.Tool) {
			if challenge == "" {
				continue
			}
			if !strings.Contains(o.Args, challenge) && !strings.Contains(o.Input, challenge) {
				continue
			}
			if !scriptExecMarker.MatchString(o.Args) && !scriptExecMarker.MatchString(o.Input) {
				continue
			}
		}
		out = append(out, o)
	}
	return out
}

// printedIn is the strict flag matcher: the claim counts only when the output
// shows the exact printed form — the full claim literal, or another flag literal
// with the same inner value (so the gate can report the wrapper the tool
// printed). Bare inner values, renamed inner values and filename-shaped inners
// no longer pass, so a model-invented wrapper around a decoded value cannot be
// reported as the flag.
func printedIn(out, claim string) bool {
	clean := guessLine.ReplaceAllString(out, "")
	if strings.Contains(clean, claim) {
		return true
	}
	in := inner(claim)
	if len(in) < 3 || fileName.MatchString(in) {
		return false
	}
	for _, g := range FlagRE.FindAllString(clean, -1) {
		if inner(g) == in {
			return true
		}
	}
	// A brute-force guess line may still carry the exact claim literal when the
	// wrapper is a real challenge format rather than the FLAG{} placeholder
	// xorbrute emits for non-primary formats.
	if i := strings.IndexByte(claim, '{'); i > 0 && !strings.EqualFold(claim[:i], "FLAG") {
		for _, g := range guessLine.FindAllString(out, -1) {
			if strings.Contains(g, claim) {
				return true
			}
		}
	}
	return false
}

// PrintedPresent exposes the strict flag matcher for corroboration checks
// outside the gate itself.
func PrintedPresent(out, claim string) bool {
	return printedIn(out, claim)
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

// adoptPrinted rewrites a claim to the flag literal the proof output actually
// printed (same inner value) when the user did not name the format, so the
// reported flag carries the challenge's own wrapper rather than the model's.
func adoptPrinted(f string, obs []Obs, named bool) (claim, given string) {
	if named {
		return f, ""
	}
	in := inner(f)
	for _, o := range obs {
		for _, g := range FlagRE.FindAllString(o.Out, -1) {
			if g != f && inner(g) == in {
				return g, f
			}
		}
	}
	return f, ""
}

// VerifyFlags verifies every flag found in a model reply.
//
// Only challenge-derived observations may substantiate a flag: proof outputs
// come from FlagProofObs, and the matcher is the strict printedIn, so a claim
// is accepted only when a tool printed the flag in its real wrapper without the
// model typing it into that command.
func VerifyFlags(
	reply string,
	exclude string,
	obs []Obs,
	named bool,
	challenge string,
) []Verdict {

	var vs []Verdict
	proof := FlagProofObs(obs, challenge)

	for _, f := range Flags(reply) {
		if exclude != "" && strings.Contains(exclude, f) {
			vs = append(vs, Verdict{
				Claim:  f,
				Reason: "appears in the challenge text, an example format, not a find",
			})
			continue
		}

		v := Check(f, proof, printedIn)

		// Keygen/crackme exception: when the challenge binary takes the secret
		// serial as argv and prints flag{<serial>}, Check() flags the run as
		// "typed" because the inner value appears in o.Args. Accept a direct
		// execution of the challenge binary itself when it prints the wrapped
		// flag literal that was NOT present in the command input/args.
		if !v.OK && challenge != "" &&
			(strings.Contains(v.Reason, "typed it into") || strings.Contains(v.Reason, "after you typed")) {
			if kv, ok := verifyKeygenBinaryRun(f, proof, challenge); ok {
				v = kv
			}
		}

		// A script that prints a candidate labeled as a guess is not proof,
		// even when the literal is absent from the short display input.
		if v.OK && v.ExecID != "" {
			for _, o := range proof {
				if o.ID == v.ExecID && isSelfAuthoredGuess(o.Out) {
					v.OK = false
					v.Reason = "self-authored guess in script output, not a derived flag"
					break
				}
			}
		}

		if !v.OK &&
			v.Reason == "does not appear in any tool output so far" {

			for _, o := range proof {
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
			if p, g := adoptPrinted(f, proof, named); p != f {
				v.Claim = p
				v.Given = g
			}
		}

		vs = append(vs, v)
	}

	return vs
}

// verifyKeygenBinaryRun accepts a direct execution of the local challenge
// binary that prints a wrapped flag literal whose wrapper does NOT appear in
// the command input/args. This handles keygen/crackme challenges where the
// valid serial passed as argv is also the flag body, without relaxing the
// anti-guess rule for echo/printf/python or web/pwn commands.
func verifyKeygenBinaryRun(claim string, proof []Obs, challenge string) (Verdict, bool) {
	ch := strings.TrimRight(strings.TrimSpace(challenge), "/")
	if ch == "" {
		return Verdict{}, false
	}
	for _, o := range proof {
		if !o.Ran || o.Blocked {
			continue
		}
		tool := strings.ToLower(strings.TrimSpace(o.Tool))
		if tool != "run_shell" && tool != "os_exec" {
			continue
		}
		if !printedIn(o.Out, claim) || isSelfAuthoredGuess(o.Out) {
			continue
		}
		if strings.Contains(o.Input, claim) || strings.Contains(o.Args, claim) {
			continue
		}
		if !commandInvokesChallenge(o.Input, ch) {
			continue
		}
		return Verdict{
			Claim:  claim,
			OK:     true,
			ExecID: o.ID,
		}, true
	}
	return Verdict{}, false
}

// commandInvokesChallenge reports whether a shell command directly executes
// the challenge binary (or a binary inside the challenge directory), allowing
// a leading "cd <challenge> && ./binary" form but rejecting wrappers such as
// echo, printf, cat, grep, python, or arbitrary pipelines.
func commandInvokesChallenge(cmd, challenge string) bool {
	s := strings.TrimSpace(cmd)
	if s == "" {
		return false
	}
	if strings.Contains(s, "|") || strings.Contains(s, ";") || strings.Contains(s, "||") {
		return false
	}
	if idx := strings.Index(s, "&&"); idx >= 0 {
		prefix := strings.TrimSpace(s[:idx])
		rest := strings.TrimSpace(s[idx+2:])
		if !strings.HasPrefix(prefix, "cd ") {
			return false
		}
		dir := strings.Trim(strings.TrimSpace(strings.TrimPrefix(prefix, "cd ")), `"'`)
		if dir != challenge && !strings.HasPrefix(dir, challenge+"/") {
			return false
		}
		if strings.Contains(rest, "&&") {
			return false
		}
		return strings.HasPrefix(rest, "./") || strings.HasPrefix(rest, challenge+"/")
	}
	// Direct invocation: /path/to/challenge or /path/to/challenge/bin
	first := strings.Trim(strings.Fields(s)[0], `"'`)
	return first == challenge || strings.HasPrefix(first, challenge+"/")
}

// VerifiedFlagProvenance reports whether a flag claim was derived rather than
// self-authored. Used both by the Evidence Gate and by lesson saving so a
// guessed flag is never promoted to a verified lesson.
func VerifiedFlagProvenance(claim, execInput, execArgs, execOutput string) bool {
	// An execution that replayed lesson/playbook text derived nothing new.
	if mentionsLessons(execInput + "\n" + execArgs + "\n" + execOutput) {
		return false
	}
	for _, f := range Flags(claim) {
		if !printedIn(execOutput, f) {
			continue
		}
		if strings.Contains(execInput+execArgs, f) {
			continue
		}
		if !isSelfAuthoredGuess(execOutput) {
			return true
		}
	}
	return false
}
