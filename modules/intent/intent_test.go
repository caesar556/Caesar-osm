package intent

import (
	"testing"
)

func TestClassifyCoreIntents(t *testing.T) {
	cases := []struct {
		input string
		ctx   Context
		want  Kind
	}{
		{"hi", Context{}, KindGreeting},
		{"Hello, OSM!", Context{}, KindGreeting},
		{"hey there", Context{}, KindGreeting},
		{"good morning", Context{}, KindGreeting},
		{"How are you?", Context{}, KindGreeting},
		{"hi", Context{ActiveSession: true, Running: true}, KindGreeting},
		{"bye", Context{}, KindGoodbye},
		{"see you later", Context{}, KindGoodbye},
		{"thanks!", Context{}, KindSmalltalk},
		{"okay", Context{}, KindSmalltalk},
		{"what is SSRF?", Context{}, KindQuestion},
		{"explain SQL injection", Context{}, KindQuestion},
		{"search on web about Next.js 15 cve", Context{}, KindQuestion},
		{"Can you search for CVEs affecting PHP 5?", Context{}, KindQuestion},
		{"Investigate example.com", Context{}, KindInvestigation},
		{"Start investigating example.com", Context{}, KindInvestigation},
		{"https://app.example.com/api", Context{}, KindInvestigation},
		{"scan 10.0.0.5 for open ports", Context{}, KindInvestigation},
		{"Stop", Context{ActiveSession: true, Running: true}, KindStop},
		{"stop the investigation", Context{ActiveSession: true}, KindStop},
		{"status", Context{ActiveSession: true}, KindStatus},
		{"What have you found?", Context{ActiveSession: true}, KindStatus},
		{"explain the previous findings", Context{ActiveSession: true, HasFindings: true}, KindExplainFindings},
		{"generate a report", Context{ActiveSession: true}, KindReport},
		{"continue", Context{ActiveSession: true}, KindContinue},
		{"keep going", Context{ActiveSession: true, Running: true}, KindContinue},
		{"instead, check 10.0.0.9", Context{ActiveSession: true}, KindInvestigation},
		{"switch to a new objective", Context{ActiveSession: true}, KindChangeTask},
		{"", Context{}, KindClarification},
		{"   ", Context{}, KindClarification},
		{"/status", Context{}, KindCommand},
		{"!ls -la", Context{}, KindCommand},
		{"exit", Context{}, KindCommand},
	}
	for _, tc := range cases {
		got := Classify(tc.input, tc.ctx)
		if got.Kind != tc.want {
			t.Errorf("Classify(%q, %+v).Kind = %q (reason=%q), want %q", tc.input, tc.ctx, got.Kind, got.Reason, tc.want)
		}
	}
}

func TestClassifyLocalCTFRequests(t *testing.T) {
	cases := []string{
		"I want solve this ctf TeaserButton.exe in path /home/bilal/Desktop/malware/not-done and give me the flag",
		"I want solve this ctf r0t4t0r.exe in /home/bilal/Desktop/malware/mission/r0t4t0r and give the flag",
		"solve this CTF challenge in this folder and give me the flag",
		"crack the flag from TeaserButton.exe",
	}
	for _, input := range cases {
		got := Classify(input, Context{})
		if got.Kind != KindCTF {
			t.Errorf("Classify(%q).Kind = %q (reason=%q), want %q", input, got.Kind, got.Reason, KindCTF)
		}
	}
	// Informational questions about CTF concepts stay conversational.
	for _, input := range []string{"what is a CTF flag?", "explain CTF reversing", "how do I solve CTF challenges?"} {
		got := Classify(input, Context{})
		if got.Kind != KindQuestion {
			t.Errorf("Classify(%q).Kind = %q, want %q", input, got.Kind, KindQuestion)
		}
	}
}

func TestClassifyConstraintsAndResearchTools(t *testing.T) {
	cases := []struct {
		input      string
		wantNoTool bool
		wantTools  bool
	}{
		{"hi", false, false},
		{"thanks", false, false},
		{"what is SSRF?", false, true},
		{"Can you search for CVEs affecting PHP 5?", false, true},
		{"explain SSRF without running any tools", true, false},
		{"do not scan example.com, just describe what SSRF is", true, false},
		{"no tools, explain XSS", true, false},
		{"read-only analysis of CVE-2024-1234", false, true},
	}
	for _, tc := range cases {
		res := Classify(tc.input, Context{})
		if res.Constraints.NoTools != tc.wantNoTool {
			t.Errorf("Classify(%q).NoTools = %v, want %v", tc.input, res.Constraints.NoTools, tc.wantNoTool)
		}
		if got := NeedsResearchTools(res, tc.input); got != tc.wantTools {
			t.Errorf("NeedsResearchTools(%q) = %v, want %v (kind=%s)", tc.input, got, tc.wantTools, res.Kind)
		}
	}
}

func TestClassifyActiveSessionFollowUps(t *testing.T) {
	// Idle active session: no running loop, no pending scope (the audit's
	// "yes start" / "can you expliot or try to expliot" scenario).
	ctx := Context{ActiveSession: true, Running: false, PendingScope: false}
	cases := []struct {
		input string
		want  Kind
	}{
		{"yes start", KindContinue},
		{"yes, start now", KindContinue},
		{"go ahead", KindContinue},
		{"ok do it", KindContinue},
		{"start", KindContinue},
		{"can you expliot or try to expliot", KindInvestigation},
		{"can you exploit or try to exploit", KindInvestigation},
		{"try to scna the endpoints", KindInvestigation},
		{"yes", KindSmalltalk},
		{"what is SSRF?", KindQuestion},
		{"start over", KindChangeTask},
	}
	for _, tc := range cases {
		got := Classify(tc.input, ctx)
		if got.Kind != tc.want {
			t.Errorf("Classify(%q, %+v).Kind = %q (reason=%q), want %q", tc.input, ctx, got.Kind, got.Reason, tc.want)
		}
	}
	if !LooksLikeActiveFollowUp("can you expliot or try to expliot") {
		t.Error("typo'd exploit request should look like an active follow-up")
	}
	if LooksLikeActiveFollowUp("what is SSRF?") {
		t.Error("conceptual question should not look like an active follow-up")
	}
}

// Mentioning "this target" in a recap or status question is conversational,
// not a new autonomous investigation instruction.
func TestClassifyRecapsMentioningTarget(t *testing.T) {
	active := Context{ActiveSession: true}
	for _, input := range []string{
		"give recap about what you done on this target",
		"summarize what you did on this target",
		"what did you do on this target?",
		"recap on this target",
	} {
		got := Classify(input, active)
		if got.Kind != KindExplainFindings {
			t.Errorf("Classify(%q, active).Kind = %q (reason=%q), want %q", input, got.Kind, got.Reason, KindExplainFindings)
		}
		if LooksLikeActiveFollowUp(input) {
			t.Errorf("Classify(%q): recap should not look like an investigative action", input)
		}
	}
	for _, input := range []string{"check the target for open ports", "scan this target", "analyze target example.com"} {
		got := Classify(input, active)
		if got.Kind != KindInvestigation {
			t.Errorf("Classify(%q, active).Kind = %q, want %q", input, got.Kind, KindInvestigation)
		}
	}
	if got := Classify("give recap about what you done on this target", Context{}); got.Kind != KindQuestion {
		t.Errorf("recap without a session should be conversational, got %q", got.Kind)
	}
}

func TestClassifyMissingTargetSupersedes(t *testing.T) {
	res := Classify("scan for open ports", Context{})
	if res.Kind != KindInvestigation || !res.NeedsClarification {
		t.Fatalf("expected investigation needing clarification, got %+v", res)
	}
	res = Classify("instead, investigate example.com", Context{ActiveSession: true})
	if !res.Supersedes || res.Kind != KindInvestigation {
		t.Fatalf("expected superseding investigation, got %+v", res)
	}
	res = Classify("how do I stop a scan?", Context{})
	if res.Kind != KindQuestion {
		t.Fatalf("question about stopping should not be classified as a stop command, got %+v", res)
	}
}
