package webresearch

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

type ValidationResult struct {
	Allowed     bool
	Reason      string
	ResolvedIPs []netip.Addr
	Host        string
	Port        string
}

type DestinationValidator struct {
	AllowPrivateNetworks bool
	LookupIP             func(ctx context.Context, network, host string) ([]net.IP, error)
}

func (v DestinationValidator) lookup() func(ctx context.Context, network, host string) ([]net.IP, error) {
	if v.LookupIP != nil {
		return v.LookupIP
	}
	return net.DefaultResolver.LookupIP
}

func (v DestinationValidator) ValidatePublicURL(ctx context.Context, raw string) (ValidationResult, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ValidationResult{Allowed: false, Reason: "invalid_url"}, fmt.Errorf("parse url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ValidationResult{Allowed: false, Reason: "blocked_scheme"}, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return ValidationResult{Allowed: false, Reason: "missing_host"}, fmt.Errorf("missing host")
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if isBlockedHostname(lowerHost) {
		return ValidationResult{Allowed: false, Reason: "blocked_localname", Host: host}, fmt.Errorf("blocked host %q", host)
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	// Literal IP.
	if ip, err := netip.ParseAddr(unmapHost(lowerHost)); err == nil {
		if reason := blockedIPReason(ip, v.AllowPrivateNetworks); reason != "" {
			return ValidationResult{Allowed: false, Reason: reason, Host: host, Port: port, ResolvedIPs: []netip.Addr{ip}}, fmt.Errorf("blocked ip %s", ip)
		}
		return ValidationResult{Allowed: true, Reason: "allowed_public_ip", Host: host, Port: port, ResolvedIPs: []netip.Addr{ip}}, nil
	}

	ips, err := v.lookup()(ctx, "ip", host)
	if err != nil {
		return ValidationResult{Allowed: false, Reason: "blocked_dns_failure", Host: host, Port: port}, fmt.Errorf("resolve host: %w", err)
	}
	if len(ips) == 0 {
		return ValidationResult{Allowed: false, Reason: "blocked_dns_failure", Host: host, Port: port}, fmt.Errorf("resolve host: no addresses")
	}
	resolved := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		resolved = append(resolved, addr)
		if reason := blockedIPReason(addr, v.AllowPrivateNetworks); reason != "" {
			return ValidationResult{Allowed: false, Reason: reason, Host: host, Port: port, ResolvedIPs: resolved}, fmt.Errorf("blocked resolved ip %s", addr)
		}
	}
	if len(resolved) == 0 {
		return ValidationResult{Allowed: false, Reason: "blocked_dns_failure", Host: host, Port: port}, fmt.Errorf("resolve host: no usable addresses")
	}
	return ValidationResult{Allowed: true, Reason: "allowed_public", Host: host, Port: port, ResolvedIPs: resolved}, nil
}

func unmapHost(host string) string {
	h := strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return h
}

func isBlockedHostname(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".home.arpa") {
		return true
	}
	return false
}

func blockedIPReason(ip netip.Addr, allowPrivate bool) string {
	ip = ip.Unmap()
	if allowPrivate {
		// Even in test mode, block clearly unsafe metadata/localhost-ish cases? No, keep explicit.
		return ""
	}
	switch {
	case ip.IsLoopback():
		return "blocked_loopback"
	case ip.IsPrivate():
		return "blocked_private"
	case ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast():
		return "blocked_link_local"
	case ip.IsMulticast():
		return "blocked_multicast"
	case ip.IsUnspecified():
		return "blocked_unspecified"
	case isMetadataIP(ip):
		return "blocked_metadata"
	default:
		return ""
	}
}

func isMetadataIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	// Common metadata endpoints.
	metadata := []string{"169.254.169.254", "100.100.100.200", "fd00:ec2::254"}
	for _, m := range metadata {
		if ip.String() == m {
			return true
		}
	}
	// 169.254.0.0/16 is link-local already; keep explicit.
	return false
}
