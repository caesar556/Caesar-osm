package toolmanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type capFakeRunner struct {
	outs map[string]string
	code map[string]int
}

func (f capFakeRunner) Run(_ context.Context, argv []string) (string, string, int, error) {
	key := strings.Join(argv, " ")
	if c, ok := f.code[key]; ok && c != 0 {
		return f.outs[key], "failed", c, nil
	}
	if out, ok := f.outs[key]; ok {
		return out, "", 0, nil
	}
	return "", "not found", 127, nil
}

func TestCapabilityLookupAndResolve(t *testing.T) {
	reg := NewRegistry()
	if got := reg.ByCapability("static-binary-analysis"); len(got) == 0 {
		t.Fatal("expected static-binary-analysis providers")
	}
	if got := reg.ByCapability("dotnet-decompilation"); len(got) == 0 || got[0].Name != "ilspycmd" {
		t.Fatalf("expected ilspycmd for dotnet-decompilation, got %+v", got)
	}

	runner := capFakeRunner{
		outs: map[string]string{
			"readelf --version": "GNU readelf 2.42",
		},
	}
	mgr := NewManager(reg, runner, nil)
	st := mgr.Resolve(context.Background(), "elf-inspection")
	if st.State != StateAvailable || st.Tool != "readelf" || st.Version != "2.42" {
		t.Fatalf("unexpected resolve result: %+v", st)
	}

	missing := mgr.Resolve(context.Background(), "nonexistent-capability")
	if missing.State != StateMissing {
		t.Fatalf("expected StateMissing, got %+v", missing)
	}

	resolver := RuntimeResolver(mgr)
	h, err := resolver(context.Background(), "elf-inspection")
	if err != nil || !h.Available || h.Name != "readelf" {
		t.Fatalf("unexpected RuntimeResolver result: %+v err=%v", h, err)
	}
}

func TestPlatformFilterAndHealthCheck(t *testing.T) {
	reg := NewRegistry()
	reg.Add(Entry{
		Name:          "winonly",
		Capabilities:  []string{"windows-only-debug"},
		Platforms:     []string{"windows"},
		DetectCommand: "winonly --version",
		VerifyCommand: "winonly --verify",
	})
	e, _ := reg.Get("winonly")
	if e.SupportsPlatform("linux", "amd64") {
		t.Fatal("expected linux to be unsupported")
	}
	if !e.SupportsPlatform("windows", "amd64") {
		t.Fatal("expected windows to be supported")
	}

	runner := capFakeRunner{
		outs: map[string]string{"readelf --version": "GNU readelf 2.42"},
	}
	mgr := NewManager(reg, runner, nil)
	hc := mgr.HealthCheck(context.Background(), "readelf")
	if hc.State != StateAvailable || !hc.Verified {
		t.Fatalf("expected passing health check, got %+v", hc)
	}
}

func TestVerifyIntegritySHA256(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bin")
	data := []byte("verified-binary-bytes")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	goodHex := hex.EncodeToString(sum[:])

	if err := VerifyIntegritySHA256(p, ""); err != nil {
		t.Fatalf("empty checksum should pass: %v", err)
	}
	if err := VerifyIntegritySHA256(p, goodHex); err != nil {
		t.Fatalf("matching checksum failed: %v", err)
	}
	if err := VerifyIntegritySHA256(p, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected mismatch error")
	}
}
