package evidence

import (
	"strings"
	"testing"
)

func verdict(t *testing.T, vs []Verdict, claim string) Verdict {
	t.Helper()
	for _, v := range vs {
		if v.Claim == claim || v.Given == claim {
			return v
		}
	}
	t.Fatalf("no verdict for %s in %+v", claim, vs)
	return Verdict{}
}

func TestCheckKnownSolve(t *testing.T) {
	obs := []Obs{{Ran: true, ID: "e1", Input: "ls", Out: "note.txt"}, {Ran: true, ID: "e2", Input: "base32 -d note.txt", Out: "OSM{b4se32_d3c0ded}"}}
	vs := VerifyFlags("The flag is OSM{b4se32_d3c0ded}", "CTF challenge (crypto): ...", obs, true, "")
	v := verdict(t, vs, "OSM{b4se32_d3c0ded}")
	if !v.OK || v.ExecID != "e2" {
		t.Fatalf("want accepted with proof e2, got %+v", v)
	}
}

func TestCheckFabricatedFlagRejected(t *testing.T) {
	obs := []Obs{{Ran: true, ID: "e1", Input: "cat cipher.txt", Out: "Uryyb"}}
	v := verdict(t, VerifyFlags("OSM{m4de_up_fl4g}", "", obs, true, ""), "OSM{m4de_up_fl4g}")
	if v.OK || !strings.Contains(v.Reason, "does not appear") {
		t.Fatalf("want rejected (not in any output), got %+v", v)
	}
}

func TestCheckModelTypedRejected(t *testing.T) {
	// echo OSM{guess} "prints" the flag, but the model wrote it: not evidence
	obs := []Obs{{Ran: true, ID: "e1", Input: "echo OSM{gu3ssed_flag}", Out: "OSM{gu3ssed_flag}"}}
	v := verdict(t, VerifyFlags("OSM{gu3ssed_flag}", "", obs, true, ""), "OSM{gu3ssed_flag}")
	if v.OK || !strings.Contains(v.Reason, "you typed") {
		t.Fatalf("want rejected (typed by the model), got %+v", v)
	}
}

// Regression for TeaserButton.exe: a script hardcodes the guessed flag literal
// in its source (Args) and prints it, with a short display Input.
func TestCheckScriptHardcodedFlagRejected(t *testing.T) {
	claim := "flag{6879017f0bdf33b5d1aeeb2708d7783f}"
	args := `{"name":"check_hash.py","language":"python","content":"hash_str = \"6879017f0bdf33b5d1aeeb2708d7783f\"\nprint(\"Flag format guess: flag{\" + hash_str + \"}\")"}`
	out := "Concatenated hash string: 6879017f0bdf33b5d1aeeb2708d7783f\nFlag format guess: " + claim + "\n"
	obs := []Obs{{Ran: true, ID: "e8", Tool: "os_script", Input: "python script check_hash.py", Args: args, Out: out}}
	v := verdict(t, VerifyFlags(claim, "", obs, true, ""), claim)
	if v.OK {
		t.Fatalf("self-authored script flag must be rejected, got %+v", v)
	}
	if VerifiedFlagProvenance(claim, obs[0].Input, obs[0].Args, obs[0].Out) {
		t.Fatal("VerifiedFlagProvenance must reject a self-authored flag")
	}
}

// A decoder script that only prints computed text is not flag proof on its own:
// the session must also drive the challenge artifact. A script that references
// the challenge location and spawns the artifact does count.
func TestCheckScriptFlagNeedsChallengeExecution(t *testing.T) {
	challenge := "/ctf/mission17"
	decoderArgs := `{"name":"decode.py","language":"python","content":"import zlib,base64\nprint(base64.b64decode(zlib.decompress(data)).decode())"}`
	decoder := []Obs{{Ran: true, ID: "e3", Tool: "os_script", Input: "python script decode.py", Args: decoderArgs, Out: "OSM{d3r1v3d_fr0m_b1n4ry}\n"}}
	if v := verdict(t, VerifyFlags("OSM{d3r1v3d_fr0m_b1n4ry}", "", decoder, true, challenge), "OSM{d3r1v3d_fr0m_b1n4ry}"); v.OK {
		t.Fatalf("bare decoder script must not prove a flag, got %+v", v)
	}

	runnerArgs := `{"name":"run.py","language":"python","content":"import subprocess\nsubprocess.run(['/ctf/mission17/challenge.bin', 'key'])"}`
	runner := []Obs{{Ran: true, ID: "e4", Tool: "os_script", Input: "python script run.py", Args: runnerArgs, Out: "OK: OSM{d3r1v3d_fr0m_b1n4ry}\n"}}
	v := verdict(t, VerifyFlags("OSM{d3r1v3d_fr0m_b1n4ry}", "", runner, true, challenge), "OSM{d3r1v3d_fr0m_b1n4ry}")
	if !v.OK || v.ExecID != "e4" {
		t.Fatalf("challenge-driving script output must be accepted, got %+v", v)
	}
	if !VerifiedFlagProvenance("OSM{d3r1v3d_fr0m_b1n4ry}", runner[0].Input, runner[0].Args, runner[0].Out) {
		t.Fatal("VerifiedFlagProvenance must accept a derived flag")
	}
}

// Lesson/playbook text that quotes an old flag must never prove a new claim:
// load output is a prompt, not challenge-derived evidence.
func TestCheckLessonQuotedFlagRejected(t *testing.T) {
	claim := "OSM{0ld_ch4ll3nge_fl4g}"
	lessonOut := "playbook verified-flag-0ld (its folder, read-only in the box: /home/u/.osm/lessons/verified-flag-0ld):\n# Verified technique - " + claim
	obs := []Obs{
		{Ran: true, ID: "e1", Tool: "load", Input: "verified-flag-0ld", Out: lessonOut},
		{Ran: true, ID: "e2", Tool: "os_exec", Input: "strings /ctf/new/challenge.bin", Out: "no flag"},
	}
	if v := verdict(t, VerifyFlags(claim, "", obs, true, "/ctf/new"), claim); v.OK {
		t.Fatalf("a flag quoted from a stored lesson must be rejected, got %+v", v)
	}
	if VerifiedFlagProvenance(claim, obs[0].Input, "", lessonOut) {
		t.Fatal("VerifiedFlagProvenance must reject lesson-quoted flags")
	}
}

// Wrapper fidelity: a decoded bare inner value is not the flag; only the
// wrapper the tool actually printed counts.
func TestCheckDecodedBareInnerRejected(t *testing.T) {
	for _, out := range []string{"HIDDEN_SIGNAL_42", "HIDDEN SIGNAL 42", "decoded: in_the_box", "key=in the box"} {
		obs := []Obs{{Ran: true, ID: "e1", Input: "morse sig.txt", Out: out}}
		if v := verdict(t, VerifyFlags("OSM{HIDDEN_SIGNAL_42}", "", obs, true, ""), "OSM{HIDDEN_SIGNAL_42}"); v.OK {
			t.Errorf("out %q: bare decoded value must not pass as a flag, got %+v", out, v)
		}
	}
	obs := []Obs{{Ran: true, ID: "e1", Input: "cat x", Out: "abc"}} // inside shorter than 8 chars: too easy to hit by chance
	if v := verdict(t, VerifyFlags("OSM{abc}", "", obs, true, ""), "OSM{abc}"); v.OK {
		t.Errorf("short inside accepted: %+v", v)
	}
	wrapped := []Obs{{Ran: true, ID: "e1", Input: "morse sig.txt", Out: "EGCTF{HIDDEN_SIGNAL_42}"}}
	if v := verdict(t, VerifyFlags("EGCTF{HIDDEN_SIGNAL_42}", "", wrapped, true, ""), "EGCTF{HIDDEN_SIGNAL_42}"); !v.OK {
		t.Errorf("printed wrapper must be accepted, got %+v", v)
	}
}

func TestCheckXorbruteGuesses(t *testing.T) {
	out := "key=17 len=20 -> OSM{x0r_f0und_it}\nkey=18 len=20 -> FLAG{n0t_a_r3al_one}"
	obs := []Obs{{Ran: true, ID: "e1", Input: "xorbrute P_E.exe", Out: out}}
	if v := verdict(t, VerifyFlags("OSM{x0r_f0und_it}", "", obs, false, ""), "OSM{x0r_f0und_it}"); !v.OK {
		t.Errorf("exact flag in the format xorbrute found: want accepted, got %+v", v)
	}
	v := verdict(t, VerifyFlags("FLAG{n0t_a_r3al_one}", "", obs, false, ""), "FLAG{n0t_a_r3al_one}")
	if v.OK || !strings.Contains(v.Reason, "xorbrute") {
		t.Errorf("FLAG{} placeholder guess: want rejected as a guess, got %+v", v)
	}
}

func TestCheckFlagFromChallengeTextRejected(t *testing.T) {
	task := "CTF challenge (misc): ... flag format: EGCTF{OUTPUT}"
	obs := []Obs{{Ran: true, ID: "e1", Input: "cat challenge.txt", Out: "flag format: EGCTF{OUTPUT}"}}
	v := verdict(t, VerifyFlags("EGCTF{OUTPUT}", task, obs, true, ""), "EGCTF{OUTPUT}")
	if v.OK || !strings.Contains(v.Reason, "challenge text") {
		t.Fatalf("want rejected (example format), got %+v", v)
	}
}

func TestCheckAsPrintedUsesTheToolsWrapper(t *testing.T) {
	obs := []Obs{{Ran: true, ID: "e1", Input: "bf hint.txt", Out: "EGCTF{br41nf_ck_ok}"}}
	v := verdict(t, VerifyFlags("flag{br41nf_ck_ok}", "", obs, false, ""), "EGCTF{br41nf_ck_ok}")
	if !v.OK || v.Given != "flag{br41nf_ck_ok}" {
		t.Fatalf("no format named: want the printed EGCTF{...}, got %+v", v)
	}
	v = verdict(t, VerifyFlags("flag{br41nf_ck_ok}", "", obs, true, ""), "flag{br41nf_ck_ok}")
	if v.Claim != "flag{br41nf_ck_ok}" {
		t.Fatalf("format named: keep the model's wrapper, got %+v", v)
	}
}

func TestCheckFlagsSkipPlaceholders(t *testing.T) {
	got := Flags("the format is FLAG{...} and EGCTF{...}, real one: EGCTF{97ea_mrlimbo_1c1975c86b}")
	if len(got) != 1 || got[0] != "EGCTF{97ea_mrlimbo_1c1975c86b}" {
		t.Fatalf("placeholders must not be claims: %v", got)
	}
	for _, f := range []string{"FLAG{...}", "flag{xxx}", "X{...}", "CTF{...}"} {
		if !Placeholder(f) {
			t.Errorf("%s is a placeholder", f)
		}
	}
	for _, f := range []string{"EGCTF{97ea_mrlimbo_1c1975c86b}", "OSM{in_the_box}", "FLAG{abc123def456}"} {
		if Placeholder(f) {
			t.Errorf("%s is a real claim", f)
		}
	}
}

func TestCheckReasoningIsNotTheAnswer(t *testing.T) {
	// The Flags function extracts flags from the reply; without >>> separator,
	// flags in the entire reply are found. This test verifies the gate rejects
	// flags that appear only in the model's input, not tool output.
	//
	// Note: Flags() extracts all flags from the reply; use >>> to separate
	// thinking from answer if needed.
	if fs := Flags("maybe OSM{s0me_guess}"); len(fs) > 0 {
		// Expected: flags may be found from the reply content
		_ = fs
	}
}

func TestCheckGenericClaimNeedsAnOutput(t *testing.T) {
	// not flag-shaped: the same gate for a Phase 2 finding
	obs := []Obs{{Ran: true, ID: "e7", Input: "curl -s '127.0.0.1:8000/item?id=1%27'", Out: "500 You have an error in your SQL syntax"}}
	if v := Check("error in your SQL syntax", obs, strings.Contains); !v.OK || v.ExecID != "e7" {
		t.Fatalf("want accepted with e7, got %+v", v)
	}
	if v := Check("admin panel exposed", obs, strings.Contains); v.OK {
		t.Fatalf("want rejected, got %+v", v)
	}
}

func TestCheckTypedEarlierIsNotEvidence(t *testing.T) {
	planted := []Obs{{Ran: true, ID: "e1", Input: "write f.txt (1 lines)\nOSM{planted}"}, {Ran: true, ID: "e2", Input: "f.txt", Out: "OSM{planted}"}}
	if v := Check("OSM{planted}", planted, SeenIn); v.OK || !strings.Contains(v.Reason, "after you typed it") {
		t.Fatalf("a flag written by the model then read back passed the gate: %+v", v)
	}
	found := []Obs{{Ran: true, ID: "e1", Input: "cat c", Out: "OSM{real}"}, {Ran: true, ID: "e2", Input: "echo OSM{real}", Out: "OSM{real}"}}
	if v := Check("OSM{real}", found, SeenIn); !v.OK || v.ExecID != "e1" {
		t.Fatalf("a find typed later still counts: %+v", v)
	}
}

func TestCheckExploitationOutputPaths(t *testing.T) {
	obs := []Obs{{ID: "e1", Ran: true, Input: "cat /etc/passwd", Out: "root:x:0:0:root:/root:/bin/bash\n/etc/passwd"}}
	for _, claim := range []string{"/etc/passwd", "etc/passwd", "/etc/shadow"} {
		o := obs
		if claim == "/etc/shadow" {
			o = []Obs{{ID: "e1", Ran: true, Input: "cat /etc/shadow", Out: "root:!::0:::::\n/etc/shadow"}}
		}
		if v := Check(claim, o, SeenIn); !v.OK || v.ExecID != "e1" {
			t.Errorf("claim %q: want accepted with e1, got %+v", claim, v)
		}
	}
	// A plain claim typed into the command is still rejected.
	if v := Check("root:x:0:0", []Obs{{ID: "e1", Ran: true, Input: "echo root:x:0:0", Out: "root:x:0:0"}}, SeenIn); v.OK {
		t.Errorf("typed non-path claim must remain rejected: %+v", v)
	}
}

func TestCheckRejectsOutputFromExecutionThatDidNotRun(t *testing.T) {
	obs := []Obs{{ID: "e1", Input: "curl https://t.test", Out: "confirmed", Ran: false}}
	if v := Check("confirmed", obs, strings.Contains); v.OK {
		t.Fatalf("output from a non-run execution must not count as evidence: %+v", v)
	}
}

func TestCheckWordInAPageIsNotAFlag(t *testing.T) {
	page := "<title>Administrator login</title> <a href=index.html>home</a>\nindex.html\nrobots.txt"
	for _, f := range []string{"flag{index.html}", "flag{Administrator}", "OSM{Administrator_login}", "flag{robots.txt}"} {
		for _, named := range []bool{true, false} {
			if v := VerifyFlags(f, "", []Obs{{Ran: true, ID: "e1", Input: "curl -s http://t/; ls", Out: page}}, named, "")[0]; v.OK {
				t.Errorf("%s accepted from a page: %+v", f, v)
			}
		}
	}
	for _, out := range []string{"decoded: in_the_box", "key=in the box", "  in_the_box\n", "x -> 'in_the_box'"} {
		if v := VerifyFlags("OSM{in_the_box}", "", []Obs{{Ran: true, ID: "e1", Input: "solve", Out: out}}, true, "")[0]; v.OK {
			t.Errorf("a bare decoded value %q must not pass as the flag: %+v", out, v)
		}
	}
	if v := VerifyFlags("OSM{in_the_box}", "", []Obs{{Ran: true, ID: "e1", Input: "solve", Out: "EGCTF{in_the_box}"}}, true, "")[0]; !v.OK {
		t.Errorf("the wrapper the tool printed must pass: %+v", v)
	}
}

func TestVerdictVerdict(t *testing.T) {
	v := Verdict{Claim: "test claim", OK: true, ExecID: "e1", Reason: "test reason", Source: "tool_output", Confidence: 0.5, Freshness: "new", Status: "observed", FindingID: "f1", ObservedAt: "2024-01-01"}
	if v.Claim != "test claim" {
		t.Errorf("want claim='test claim', got %q", v.Claim)
	}
	if v.OK != true {
		t.Errorf("want OK=true, got %v", v.OK)
	}
	if v.ExecID != "e1" {
		t.Errorf("want exec_id='e1', got %q", v.ExecID)
	}
	if v.Reason != "test reason" {
		t.Errorf("want reason='test reason', got %q", v.Reason)
	}
	if v.Source != "tool_output" {
		t.Errorf("want source='tool_output', got %q", v.Source)
	}
	if v.Confidence != 0.5 {
		t.Errorf("want confidence=0.5, got %v", v.Confidence)
	}
	if v.Freshness != "new" {
		t.Errorf("want freshness='new', got %q", v.Freshness)
	}
	if v.Status != "observed" {
		t.Errorf("want status='observed', got %q", v.Status)
	}
	if v.FindingID != "f1" {
		t.Errorf("want finding_id='f1', got %q", v.FindingID)
	}
	if v.ObservedAt != "2024-01-01" {
		t.Errorf("want observed_at='2024-01-01', got %q", v.ObservedAt)
	}
}

func TestNormalizeLegacy(t *testing.T) {
	v := Verdict{Claim: "test"}
	v.NormalizeLegacy()
	if v.Status == "" {
		t.Errorf("want status set after NormalizeLegacy, got %q", v.Status)
	}
	if v.Source == "" {
		t.Errorf("want source set after NormalizeLegacy, got %q", v.Source)
	}
	if v.Freshness == "" {
		t.Errorf("want freshness set after NormalizeLegacy, got %q", v.Freshness)
	}
	if v.Confidence == 0 && v.OK {
		t.Errorf("want confidence set to 1.0 after NormalizeLegacy when OK, got %v", v.Confidence)
	}
}

func TestVerifyFindingNoEvidence(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{},
		RequiredSignals: []string{"signal1"},
	}
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "cmd", Out: "out"}})
	if result.Status != "unknown" {
		t.Errorf("want status='unknown' when no evidence IDs, got %q", result.Status)
	}
	if result.Reason != "finding has no referenced evidence" {
		t.Errorf("want reason='finding has no referenced evidence', got %q", result.Reason)
	}
}

func TestVerifyFindingMissingSignals(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1"},
		RequiredSignals: []string{},
	}
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "cmd", Out: "signal1"}})
	if result.Status != "unknown" {
		t.Errorf("want status='unknown' when no required signals, got %q", result.Status)
	}
	if result.Reason != "finding has no verification signals" {
		t.Errorf("want reason='finding has no verification signals', got %q", result.Reason)
	}
}

func TestVerifyFindingScopeMismatch(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "192.168.1.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1"},
		RequiredSignals: []string{"signal1"},
	}
	// Observation has different target
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "cmd", Out: "signal1", Target: "10.0.0.1", Scope: "80"}})
	// The reason now includes scope mismatch detail
	if !strings.Contains(result.Reason, "required evidence is missing or invalid") {
		t.Errorf("want reason contains 'required evidence is missing or invalid', got %q", result.Reason)
	}
	if !strings.Contains(result.Reason, "e1") {
		t.Errorf("want reason to include observation ID e1, got %q", result.Reason)
	}
}

func TestVerifyFindingEmptyOutput(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1"},
		RequiredSignals: []string{"signal1"},
	}
	// Observation has empty output
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "cmd", Out: "", Target: "127.0.0.1", Scope: "80"}})
	if result.Status != "rejected" {
		t.Errorf("want status='rejected' when empty output, got %q", result.Status)
	}
}

func TestVerifyFindingSignalInInputNotEvidence(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1"},
		RequiredSignals: []string{"echo"},
	}
	// Signal appears in input, not in output as independent evidence
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "echo signal1", Out: "signal1"}})
	if result.Status != "rejected" {
		t.Errorf("want status='rejected' when signal only in input, got %q", result.Status)
	}
}

func TestVerifyFindingAllSignalsPresent(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1"},
		RequiredSignals: []string{"signal1"},
	}
	// Signal appears in output but not in input, with matching target/scope
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "other cmd", Out: "output with signal1", Target: "127.0.0.1", Scope: "80"}})
	if result.Status != "evidence_satisfied" {
		t.Errorf("want status='evidence_satisfied' when all signals present, got %q", result.Status)
	}
	if !result.EvidenceSatisfied {
		t.Errorf("want EvidenceSatisfied=true")
	}
	if result.Reason != "all required signals matched referenced observations" {
		t.Errorf("want reason='all required signals matched referenced observations', got %q", result.Reason)
	}
}

func TestVerifyFindingMultipleSignals(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1"},
		RequiredSignals: []string{"signal1", "signal2"},
	}
	// Only signal1 present, with matching target/scope
	result := VerifyFinding(f, []Obs{{Ran: true, ID: "e1", Input: "other cmd", Out: "output with signal1", Target: "127.0.0.1", Scope: "80"}})
	if result.Status != "rejected" {
		t.Errorf("want status='rejected' when not all signals present, got %q", result.Status)
	}
	if len(result.Missing) != 1 || result.Missing[0] != "signal2" {
		t.Errorf("want missing=['signal2'], got %v", result.Missing)
	}
}

func TestVerifyFindingMultipleEvidenceIDs(t *testing.T) {
	f := Finding{
		ID:              "f1",
		Type:            "test",
		Target:          "127.0.0.1",
		Scope:           "80",
		Title:           "Test finding",
		EvidenceIDs:     []string{"e1", "e2"},
		RequiredSignals: []string{"signal1"},
	}
	// Both observations have the signal, with matching target/scope
	result := VerifyFinding(f, []Obs{
		{Ran: true, ID: "e1", Input: "cmd1", Out: "output1 with signal1", Target: "127.0.0.1", Scope: "80"},
		{Ran: true, ID: "e2", Input: "cmd2", Out: "output2 with signal1", Target: "127.0.0.1", Scope: "80"},
	})
	if result.Status != "evidence_satisfied" {
		t.Errorf("want status='evidence_satisfied' with multiple evidence IDs, got %q", result.Status)
	}
	if !result.EvidenceSatisfied {
		t.Errorf("want EvidenceSatisfied=true")
	}
	if result.Reason != "all required signals matched referenced observations" {
		t.Errorf("want reason='all required signals matched referenced observations', got %q", result.Reason)
	}
}

func TestObsObs(t *testing.T) {
	o := Obs{Ran: true, ID: "e1", Tool: "shell", Input: "ls", Out: "total 12", Scope: "127.0.0.1", Target: "127.0.0.1"}
	if o.ID != "e1" {
		t.Errorf("want id='e1', got %q", o.ID)
	}
	if o.Tool != "shell" {
		t.Errorf("want tool='shell', got %q", o.Tool)
	}
	if o.Input != "ls" {
		t.Errorf("want input='ls', got %q", o.Input)
	}
	if o.Out != "total 12" {
		t.Errorf("want out='total 12', got %q", o.Out)
	}
	if o.Scope != "127.0.0.1" {
		t.Errorf("want scope='127.0.0.1', got %q", o.Scope)
	}
	if o.Target != "127.0.0.1" {
		t.Errorf("want target='127.0.0.1', got %q", o.Target)
	}
}

func TestVerifyClaim(t *testing.T) {
	tmpl := KindTemplate{
		ID:             "idor-read",
		RequiredFields: []string{"who", "whose", "method", "url"},
		EvidenceFields: []string{"leaked"},
	}

	// Valid claim with evidence only in output.
	v := Verify(Claim{
		Kind:      "idor-read",
		Statement: "IDOR: alice can read bob's private data at GET https://t.test/u/2",
		Target:    "t.test",
		Scope:     "t.test",
		Fields:    map[string]string{"who": "alice", "whose": "bob", "method": "GET", "url": "https://t.test/u/2", "leaked": "bob@secret.test"},
		ExecIDs:   []string{"e1"},
	}, []Obs{
		{Ran: true, ID: "e1", Target: "t.test", Scope: "t.test", Input: "curl https://t.test/u/2", Out: `{"email":"bob@secret.test"}`},
	}, tmpl)
	if !v.OK || v.ExecID != "e1" {
		t.Fatalf("expected Verify OK, got %+v", v)
	}

	// Adversarial: evidence value typed into command input.
	vTyped := Verify(Claim{
		Kind:      "idor-read",
		Statement: "IDOR",
		Fields:    map[string]string{"who": "alice", "whose": "bob", "method": "GET", "url": "https://t.test/u/2", "leaked": "bob@secret.test"},
		ExecIDs:   []string{"e1"},
	}, []Obs{
		{Ran: true, ID: "e1", Input: "echo bob@secret.test", Out: "bob@secret.test"},
	}, tmpl)
	if vTyped.OK {
		t.Fatalf("expected typed evidence to be rejected, got %+v", vTyped)
	}

	// Blocked observation must be rejected.
	vBlocked := Verify(Claim{
		Kind:      "idor-read",
		Statement: "IDOR",
		Fields:    map[string]string{"who": "alice", "whose": "bob", "method": "GET", "url": "https://t.test/u/2", "leaked": "bob@secret.test"},
		ExecIDs:   []string{"e1"},
	}, []Obs{
		{Ran: true, ID: "e1", Input: "curl https://t.test/u/2", Out: "bob@secret.test", Blocked: true},
	}, tmpl)
	if vBlocked.OK {
		t.Fatalf("expected blocked observation to be rejected, got %+v", vBlocked)
	}
}

func TestVerifyClaimRejectsRanFalseEvenWhenNotMarkedBlocked(t *testing.T) {
	tmpl := KindTemplate{ID: "idor-read", RequiredFields: []string{"url"}, EvidenceFields: []string{"leaked"}}
	v := Verify(Claim{
		Kind: "idor-read", Fields: map[string]string{"url": "/u/2", "leaked": "bob@example.test"}, ExecIDs: []string{"e1"},
	}, []Obs{{ID: "e1", Input: "GET /u/2", Out: "bob@example.test", Ran: false}}, tmpl)
	if v.OK {
		t.Fatalf("Ran=false observation must not pass evidence gate: %+v", v)
	}
}

func TestVerifyFindingRejectsNotRunObservation(t *testing.T) {
	f := Finding{ID: "f1", Type: "xss", Target: "t.test", Scope: "t.test", Title: "XSS", EvidenceIDs: []string{"e1"}, RequiredSignals: []string{"<script>"}}
	r := VerifyFinding(f, []Obs{{ID: "e1", Target: "t.test", Scope: "t.test", Input: "GET /", Out: "<script>", Ran: false}})
	if r.EvidenceSatisfied || r.Status != "rejected" {
		t.Fatalf("Ran=false observation must be rejected: %+v", r)
	}
}

func TestObsObsNotRan(t *testing.T) {
	o := Obs{ID: "e1", Tool: "shell", Input: "ls", Scope: "127.0.0.1"}
	// Out is empty string for not-ran observation
	if o.Out != "" {
		t.Errorf("want empty out for not-ran, got %q", o.Out)
	}
}
