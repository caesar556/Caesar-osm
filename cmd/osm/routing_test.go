package main

import (
	"testing"

	"caesar-osm/modules/model"
)

func TestTaskNeedsStrongerReasoning(t *testing.T) {
	cases := []struct {
		name    string
		goal    string
		ctfKind string
		want    bool
	}{
		{"plain greeting", "hi how are you", "", false},
		{"simple recon", "list subdomains for example.com", "", false},
		{"reverse ctf kind", "find the flag", "crackme", true},
		{"pwn ctf kind", "find the flag", "pwn", true},
		{"crypto task", "break this weak RSA key and decrypt the ciphertext", "", true},
		{"exploitation chain", "find a privilege escalation or exploit chain", "", true},
		{"code audit", "do a root cause code audit of this parser", "", true},
		{"reverse prompt", "disassemble and decompile the binary", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, got := taskNeedsStrongerReasoning(tc.goal, tc.ctfKind)
			if got != tc.want {
				t.Fatalf("taskNeedsStrongerReasoning(%q, %q) = %v, want %v", tc.goal, tc.ctfKind, got, tc.want)
			}
		})
	}
}

func TestSelectStrongerProvider(t *testing.T) {
	execProv := &model.ClientProvider{Client: &model.Client{URL: "http://a", Model: "gemini-3.1-flash-lite"}}
	sameProv := &model.ClientProvider{Client: &model.Client{URL: "http://a", Model: "gemini-3.1-flash-lite"}}
	strongProv := &model.ClientProvider{Client: &model.Client{URL: "http://a", Model: "gemini-2.5-pro"}}

	// Identical model client should not trigger escalation.
	gwSame := &model.RoleGateway{
		Default: execProv,
		Providers: map[string]model.Provider{
			model.RoleExecutor: execProv,
			model.RoleReviewer: sameProv,
		},
	}
	if _, _, ok := selectStrongerProvider(gwSame, execProv); ok {
		t.Fatalf("expected no escalation when reviewer uses identical model")
	}

	// Distinct planner/reviewer should trigger escalation.
	gwStrong := &model.RoleGateway{
		Default: execProv,
		Providers: map[string]model.Provider{
			model.RoleExecutor: execProv,
			model.RolePlanner:  strongProv,
		},
	}
	gotProv, role, ok := selectStrongerProvider(gwStrong, execProv)
	if !ok || role != model.RolePlanner || gotProv != strongProv {
		t.Fatalf("expected escalation to planner strongProv, got ok=%v role=%s", ok, role)
	}
}

func TestIsLightweightModel(t *testing.T) {
	if !isLightweightModel("models/gemini-3.1-flash-lite") {
		t.Fatalf("expected gemini-3.1-flash-lite to be detected as lightweight")
	}
	if isLightweightModel("models/gemini-2.5-pro") {
		t.Fatalf("expected gemini-2.5-pro not to be detected as lightweight")
	}
}
