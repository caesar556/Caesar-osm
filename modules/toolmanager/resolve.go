package toolmanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"
)

// Resolve searches registered providers for capability, checks platform/arch
// compatibility and availability/version, and returns the first usable tool.
// If no usable tool is found, it returns a clear missing/blocked Status with
// actionable installation hints.
func (m *Manager) Resolve(ctx context.Context, capability string) Status {
	capName := strings.ToLower(strings.TrimSpace(capability))
	if capName == "" {
		return Status{State: StateBlocked, Reason: "capability name is required", UpdatedAt: time.Now().UTC()}
	}
	if m == nil || m.Registry == nil {
		return Status{State: StateBlocked, Reason: "no tool registry configured", UpdatedAt: time.Now().UTC()}
	}
	entries := m.Registry.ByCapability(capName)
	if len(entries) == 0 {
		return Status{
			State:        StateMissing,
			Capabilities: []string{capName},
			Reason:       fmt.Sprintf("no registered tool provides capability %q", capName),
			UpdatedAt:    time.Now().UTC(),
		}
	}

	var firstIssue Status
	for _, e := range entries {
		if !e.SupportsPlatform(runtime.GOOS, runtime.GOARCH) {
			if firstIssue.Tool == "" {
				firstIssue = Status{
					Tool:         e.Name,
					State:        StateBlocked,
					Category:     e.Category,
					Capabilities: append([]string(nil), e.Capabilities...),
					Reason:       fmt.Sprintf("tool %q does not support %s/%s", e.Name, runtime.GOOS, runtime.GOARCH),
					UpdatedAt:    time.Now().UTC(),
				}
			}
			continue
		}
		st := m.Inspect(ctx, e.Name)
		st.Capabilities = append([]string(nil), e.Capabilities...)
		if st.State == StateAvailable && st.Compatible {
			return st
		}
		if firstIssue.Tool == "" {
			firstIssue = st
			if firstIssue.InstallHint == "" {
				firstIssue.InstallHint = PrivilegedInstallCommand(e)
			}
		}
	}
	return firstIssue
}

// ResolveAll inspects every provider registered for capability on the current platform.
func (m *Manager) ResolveAll(ctx context.Context, capability string) []Status {
	if m == nil || m.Registry == nil {
		return nil
	}
	entries := m.Registry.ByCapability(capability)
	out := make([]Status, 0, len(entries))
	for _, e := range entries {
		if !e.SupportsPlatform(runtime.GOOS, runtime.GOARCH) {
			out = append(out, Status{
				Tool:         e.Name,
				State:        StateBlocked,
				Category:     e.Category,
				Capabilities: append([]string(nil), e.Capabilities...),
				Reason:       fmt.Sprintf("tool %q does not support %s/%s", e.Name, runtime.GOOS, runtime.GOARCH),
				UpdatedAt:    time.Now().UTC(),
			})
			continue
		}
		st := m.Inspect(ctx, e.Name)
		st.Capabilities = append([]string(nil), e.Capabilities...)
		out = append(out, st)
	}
	return out
}

// HealthCheck runs the tool's HealthCommand (or VerifyCommand if unset)
// without attempting installation.
func (m *Manager) HealthCheck(ctx context.Context, name string) Status {
	e, ok := m.lookup(ctx, name)
	if !ok {
		return Status{Tool: strings.ToLower(name), State: StateMissing, Reason: "tool not found in registry", UpdatedAt: time.Now().UTC()}
	}
	if m.Runner == nil {
		return Status{Tool: e.Name, State: StateBlocked, Category: e.Category, Capabilities: e.Capabilities, Reason: "no execution runner configured", UpdatedAt: time.Now().UTC()}
	}
	cmd := strings.TrimSpace(e.HealthCommand)
	if cmd == "" {
		cmd = strings.TrimSpace(e.VerifyCommand)
	}
	if cmd == "" {
		cmd = strings.TrimSpace(e.DetectCommand)
	}
	out, stderr, code, err := m.runnerCmd(ctx, cmd)
	if err != nil || code != 0 {
		reason := strings.TrimSpace(stderr)
		if reason == "" && err != nil {
			reason = err.Error()
		}
		if reason == "" {
			reason = fmt.Sprintf("health check exited with code %d", code)
		}
		return Status{
			Tool:         e.Name,
			State:        StateFailed,
			Category:     e.Category,
			Capabilities: e.Capabilities,
			Reason:       reason,
			Verified:     false,
			UpdatedAt:    time.Now().UTC(),
		}
	}
	return Status{
		Tool:         e.Name,
		State:        StateAvailable,
		Version:      firstVersion(out),
		Compatible:   true,
		Verified:     true,
		Category:     e.Category,
		Capabilities: e.Capabilities,
		Reason:       "health check passed",
		UpdatedAt:    time.Now().UTC(),
	}
}

// VerifyIntegritySHA256 verifies a downloaded binary/archive matches expectedHex.
// An empty expectedHex is treated as "no checksum configured" and returns nil.
func VerifyIntegritySHA256(path, expectedHex string) error {
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if want == "" {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != want {
		return fmt.Errorf("toolmanager: integrity check failed for %s: got sha256 %s, want %s", path, got, want)
	}
	return nil
}
