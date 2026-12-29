package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"caesar-osm/modules/scope"
)

func TestExecuteModuleNilToolsRefused(t *testing.T) {
	m := &MetasploitModule{ID: "exploit/unix/misc/test"}
	_, err := ExecuteModule(context.Background(), m, map[string]string{"RHOSTS": "127.0.0.1"}, "", nil)
	if err == nil {
		t.Fatal("expected error when tools is nil")
	}
}

func TestExecuteModuleOutOfScopeRefused(t *testing.T) {
	tl := newFiles(t)
	bindTestScope(tl, "127.0.0.0/8")

	m := &MetasploitModule{ID: "exploit/unix/misc/test"}
	for _, opts := range []map[string]string{
		{"RHOSTS": "evil.example.com"},
		{"RHOSTS": "127.0.0.1,evil.example.com"},
		{"RHOSTS": "127.0.0.1", "LHOST": "10.0.0.5"},
		{"RHOSTS": "127.0.0.1", "SRVHOST": "evil.example.com"},
		{"RHOSTS": "127.0.0.1", "RPORT": "99999"},
		{"RHOSTS": "127.0.0.1\nrun"},
		{},
	} {
		res, err := ExecuteModule(context.Background(), m, opts, "", tl)
		if err == nil {
			t.Fatalf("expected error for opts %v, got res=%+v", opts, res)
		}
		if res.Ran {
			t.Fatalf("must not run on invalid/out-of-scope opts %v", opts)
		}
	}
}

func TestExecuteModuleInvalidIDAndPayloadRefused(t *testing.T) {
	tl := newFiles(t)
	bindTestScope(tl, "127.0.0.0/8")

	if _, err := ExecuteModule(context.Background(), &MetasploitModule{ID: "exploit/../bad;id"}, map[string]string{"RHOSTS": "127.0.0.1"}, "", tl); err == nil {
		t.Fatal("expected error for invalid module id")
	}
	if _, err := ExecuteModule(context.Background(), &MetasploitModule{ID: "exploit/unix/misc/test"}, map[string]string{"RHOSTS": "127.0.0.1"}, "cmd/unix/reverse\nrun", tl); err == nil {
		t.Fatal("expected error for invalid payload")
	}
}

func TestExecuteModulePlanModeAndApprovalBlocked(t *testing.T) {
	tl := newFiles(t)
	bindTestScope(tl, "127.0.0.0/8")
	tl.Plan = true

	m := &MetasploitModule{ID: "exploit/unix/misc/test"}
	res, err := ExecuteModule(context.Background(), m, map[string]string{"RHOSTS": "127.0.0.1"}, "", tl)
	if err == nil || res.Ran || !strings.Contains(res.Out, "plan mode") {
		t.Fatalf("expected plan mode block, got res=%+v err=%v", res, err)
	}

	tl.Plan = false
	tl.Ask = func(context.Context, string, string) bool { return false }
	res, err = ExecuteModule(context.Background(), m, map[string]string{"RHOSTS": "127.0.0.1"}, "", tl)
	if err == nil || res.Ran || !strings.Contains(res.Out, "declined") {
		t.Fatalf("expected user decline block, got res=%+v err=%v", res, err)
	}
}

func TestCheckCompatibilityAndConfigure(t *testing.T) {
	m := &MetasploitModule{
		ID:       "exploit/linux/http/test",
		Platform: "linux",
		Arch:     []string{"x86", "x64"},
		Options: []MetasploitOption{
			{Name: "RHOSTS", Required: true},
			{Name: "RPORT", Required: true, Default: "80"},
		},
	}
	if !CheckCompatibility(m, "", "") {
		t.Fatal("empty OS/arch should be compatible")
	}
	if !CheckCompatibility(m, "Linux", "x64") {
		t.Fatal("matching linux/x64 should be compatible")
	}
	if CheckCompatibility(m, "windows", "x64") {
		t.Fatal("windows should not be compatible with linux module")
	}
	if CheckCompatibility(m, "linux", "arm64") {
		t.Fatal("arm64 should not be compatible with x86/x64 module")
	}
	if err := ConfigureModule(m, map[string]string{}); err == nil {
		t.Fatal("expected missing required RHOSTS error")
	}
	if err := ConfigureModule(m, map[string]string{"RHOSTS": "127.0.0.1"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestMetasploitGroupLoadAndRegistry(t *testing.T) {
	tl := newFiles(t)
	tl.Extra = &Extra{}
	bindTestScope(tl, "127.0.0.0/8")

	// Before loading, msf_exec is not loaded.
	r := tl.Call(context.Background(), "msf_search", `{"query":"http"}`)
	if !strings.Contains(r.Out, "not loaded") {
		t.Fatalf("expected not loaded, got %q", r.Out)
	}

	r = tl.load(context.Background(), "metasploit")
	if !strings.Contains(r.Out, "loaded metasploit") {
		t.Fatalf("expected loaded metasploit, got %q", r.Out)
	}

	if !tl.ReadOnly("msf_search", "{}") || !tl.ReadOnly("msf_info", "{}") {
		t.Fatal("msf_search and msf_info should be ReadOnly")
	}
	if tl.ReadOnly("msf_exec", "{}") {
		t.Fatal("msf_exec must not be ReadOnly")
	}
	if !tl.Destructive("msf_exec", "{}") || tl.Destructive("msf_search", "{}") {
		t.Fatal("Destructive classification mismatch for metasploit tools")
	}

	// Custom Registry tool registration + Schema filtering.
	tl.Register(ToolDefinition{
		Name:        "custom_probe",
		Description: "Custom probe",
		Schema:      json.RawMessage(`{"type":"function","function":{"name":"custom_probe"}}`),
		ReadOnly:    func(string) bool { return true },
		Destructive: func(string) bool { return false },
		Applicable:  func(ctx InvestigationContext) bool { return ctx.Net },
	}, func(_ context.Context, args string) Result {
		return Result{Out: "custom:" + args, Ran: true}
	})

	tl.Box.Net = false
	if strings.Contains(string(tl.Schema()), "custom_probe") {
		t.Fatal("custom_probe should not be in Schema when Net=false")
	}
	tl.Box.Net = true
	if !strings.Contains(string(tl.Schema()), "custom_probe") {
		t.Fatal("custom_probe should be in Schema when Net=true")
	}
	if res := tl.Call(context.Background(), "custom_probe", `{"x":1}`); res.Out != `custom:{"x":1}` || !res.Ran {
		t.Fatalf("custom_probe call failed: %+v", res)
	}

	// Registry interface check.
	var reg Registry = tl.Registry()
	if s := string(reg.Schema(tl.InvestigationContext())); !strings.Contains(s, "msf_exec") || !strings.Contains(s, "run_shell") {
		t.Fatalf("Registry.Schema missing expected tools: %s", s)
	}
	_ = scope.Scope{}
}

// TestParseSearchOutputStripsANSI verifies that ANSI escape codes embedded
// by msfconsole in search results are stripped before module ID validation,
// so the vsftpd_234_backdoor module is found even when the terminal emits
// colour sequences like \x1b[45mvsftpd\x1b[0m_234_backdoor.
func TestParseSearchOutputStripsANSI(t *testing.T) {
	raw := "\x1b[0m\nMatching Modules\n================\n\n" +
		"   #  Full Name                             Disclosure Date  Rank       Check  Name\n" +
		"   -  ---------                             ---------------  ----       -----  ----\n" +
		"   0  auxiliary/dos/ftp/\x1b[45mvsftpd\x1b[0m_232          2011-02-03       normal     Yes    \x1b[45mVSFTPD\x1b[0m 2.3.2 and Earlier STAT Denial of Service\n" +
		"   1  exploit/unix/ftp/\x1b[45mvsftpd\x1b[0m_234_backdoor  2011-07-03       \x1b[32mexcellent\x1b[0m  Yes    \x1b[45mVSFTPD\x1b[0m 2.3.4 Backdoor Command Execution\n" +
		"\n\x1b[0m"

	stripped := msfANSI.ReplaceAllString(raw, "")
	mods := parseSearchOutput(stripped)
	if len(mods) != 2 {
		t.Fatalf("expected 2 modules, got %d: %+v", len(mods), mods)
	}
	found := false
	for _, m := range mods {
		if m.ID == "exploit/unix/ftp/vsftpd_234_backdoor" {
			found = true
		}
	}
	if !found {
		t.Fatalf("vsftpd_234_backdoor not found in parsed output: %+v", mods)
	}
}
