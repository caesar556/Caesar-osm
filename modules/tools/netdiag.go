package tools

import (
	"context"
	"strings"
	"time"

	"caesar-osm/modules/scope"
)

// NetDiag is a point-in-time network diagnosis from a specific execution context.
type NetDiag struct {
	Context         string   `json:"context"`
	NetNS           string   `json:"netns,omitempty"`
	NetworkEnabled  bool     `json:"network_enabled"`
	Sandboxed       bool     `json:"sandboxed"`
	HasDefaultRoute bool     `json:"has_default_route"`
	LoopbackOnly    bool     `json:"loopback_only"`
	DNS             string   `json:"dns"`    // ok, failed, unavailable, unknown
	Egress          string   `json:"egress"` // ok, failed, blocked_by_scope, unavailable, unknown
	Notes           []string `json:"notes,omitempty"`
}

// DiagnoseNetwork inspects the actual subprocess execution environment used by Box.Run.
// It does not touch the target. When network is sandboxed to a scope, egress probes are
// limited to scope behavior and may report scope-limited egress rather than general internet access.
func (b Box) DiagnoseNetwork(ctx context.Context) NetDiag {
	d := NetDiag{NetworkEnabled: b.Net}
	switch {
	case b.Net:
		d.Context = "subprocess in netns+nft sandbox (egress limited to scope)"
		d.Sandboxed = true
	default:
		d.Context = "subprocess with network unshared (--unshare-net)"
		d.Sandboxed = true
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	ns, _ := b.Run(ctx, "sh", "-c", "readlink /proc/self/ns/net 2>/dev/null || true")
	d.NetNS = strings.TrimSpace(ns)
	if strings.HasPrefix(d.NetNS, "(exit code") {
		d.NetNS = ""
	}

	route, _ := b.Run(ctx, "sh", "-c", "awk 'NR>1{print $2\" \"$1}' /proc/net/route 2>/dev/null | head -n 10")
	route = strings.TrimSpace(route)
	any, onlyLo := false, true
	for _, ln := range strings.Split(route, "\n") {
		f := strings.Fields(ln)
		if len(f) < 2 {
			continue
		}
		any = true
		if f[1] != "lo" {
			onlyLo = false
		}
		if f[0] == "00000000" {
			d.HasDefaultRoute = true
		}
	}
	if !any {
		d.Notes = append(d.Notes, "could not read /proc/net/route from execution context")
	} else {
		d.LoopbackOnly = onlyLo && !d.HasDefaultRoute
	}

	// DNS probe: localhost should resolve via hosts/NSS even in constrained environments.
	dnsOut, code := b.Run(ctx, "sh", "-c", "getent hosts localhost 2>/dev/null | head -n 1")
	dnsOut = strings.TrimSpace(dnsOut)
	if code == 0 && dnsOut != "" && !strings.HasPrefix(dnsOut, "(exit code") {
		d.DNS = "ok (local NSS/hosts)"
	} else if !b.Net {
		d.DNS = "unavailable (network unshared)"
	} else {
		d.DNS = "failed"
		if dnsOut != "" {
			d.Notes = append(d.Notes, "dns probe: "+oneLine(dnsOut, 160))
		}
	}

	if !b.Net {
		d.Egress = "unavailable (network unshared)"
		d.LoopbackOnly = true
		return d
	}
	// Egress probe: try connecting to a public IP without DNS. When this Box carries
	// the session policy, the probe goes through its gate: 1.1.1.1 is out of scope in
	// any real scope, so nothing is sent and the diagnosis says scope-limited instead
	// of reporting host-network egress as the jailed context's.
	if b.Policy != nil {
		opCtx, done, err := b.Policy.Begin(ctx, func(sc scope.Scope) error { return sc.CheckURL("http://1.1.1.1") })
		if err != nil {
			d.Egress = "blocked_or_unavailable (egress probe target out of scope: nothing sent)"
			return d
		}
		defer done()
		ctx = opCtx
	}
	out, code := b.Run(ctx, "sh", "-c", "curl -sS --connect-timeout 2 --max-time 3 -o /dev/null -w '%{http_code}' http://1.1.1.1 2>&1 | tail -n 1")
	out = strings.TrimSpace(out)
	if code == 0 && out != "" && out != "000" && !strings.HasPrefix(out, "(exit code") {
		d.Egress = "ok (direct IP probe)"
	} else {
		// In a scope-limited netjail this is expected to fail for out-of-scope IPs.
		if b.Net {
			d.Egress = "blocked_or_unavailable (scope-limited sandbox; direct IP probe failed)"
		} else {
			d.Egress = "failed"
		}
		if out != "" {
			d.Notes = append(d.Notes, "egress probe: "+oneLine(out, 160))
		}
	}
	return d
}

func (d NetDiag) String() string {
	parts := []string{"context=" + d.Context}
	if d.NetNS != "" {
		parts = append(parts, "netns="+d.NetNS)
	}
	parts = append(parts, "network_enabled="+boolStr(d.NetworkEnabled))
	parts = append(parts, "sandboxed="+boolStr(d.Sandboxed))
	parts = append(parts, "default_route="+boolStr(d.HasDefaultRoute))
	parts = append(parts, "loopback_only="+boolStr(d.LoopbackOnly))
	parts = append(parts, "dns="+d.DNS)
	parts = append(parts, "egress="+d.Egress)
	if len(d.Notes) > 0 {
		parts = append(parts, "notes="+strings.Join(d.Notes, "; "))
	}
	return strings.Join(parts, " | ")
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
