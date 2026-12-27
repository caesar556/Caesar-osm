// Package scope checks that every target the agent touches is one the user authorized: no host or IP outside the
// list, no localhost or private net unless listed, no shell tricks that hide the target. Fail closed: anything it
// can't read (a variable, a subshell, an unknown network tool) is blocked.
//
// In a shell command it walks each pipeline stage, reads the target arguments for known network tools, and
// blocks interpreters, variable expansion, backticks and command substitution when a network tool is present
// (or when a command runs an unknown binary). Read-only inspection of local files (ls, cat, python3 script.py)
// runs freely so file challenges still work, and with an empty scope (offline file mode) every network tool is
// blocked instead.
package scope

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Scope struct {
	nets  []netip.Prefix
	names map[string]bool
	wild  []string // ".acme.com" for *.acme.com: every name under it, not acme.com itself
	not   *Scope   // "!" entries: out, whatever else allows them
	list  string
}

var nameRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*)(\.[a-z0-9_-]+)*$`)

// Parse reads a comma-separated allowlist of CIDRs, IPs, hostnames and *.domains, e.g. "127.0.0.0/8,::1,localhost".
// An entry with ! in front is excluded: "*.acme.com,!blog.acme.com".
func Parse(list string) (Scope, error) {
	s := Scope{names: map[string]bool{}, list: list}
	for _, e := range strings.Split(list, ",") {
		e = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(e), "."))
		if e == "" {
			continue
		}
		if out, ok := strings.CutPrefix(e, "!"); ok {
			n, err := Parse(out)
			if err != nil || n.not != nil {
				return s, fmt.Errorf("scope: bad entry %q", e)
			}
			if s.not == nil {
				s.not = &Scope{names: map[string]bool{}}
			}
			s.not.nets, s.not.wild = append(s.not.nets, n.nets...), append(s.not.wild, n.wild...)
			maps.Copy(s.not.names, n.names)
		} else if d, ok := strings.CutPrefix(e, "*."); ok && nameRE.MatchString(d) && strings.Contains(d, ".") && !isDigits(d[strings.LastIndex(d, ".")+1:]) {
			s.wild = append(s.wild, "."+d)
		} else if p, err := netip.ParsePrefix(e); err == nil {
			s.nets = append(s.nets, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			s.nets = append(s.nets, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		} else if nameRE.MatchString(e) && strings.ContainsAny(e, "abcdefghijklmnopqrstuvwxyz") {
			s.names[e] = true
		} else {
			return s, fmt.Errorf("scope: bad entry %q", e)
		}
	}
	if len(s.nets) == 0 && len(s.names) == 0 && len(s.wild) == 0 {
		return s, errors.New("scope: empty allowlist")
	}
	return s, nil
}

func (s Scope) String() string { return s.list }

// Empty: the zero/unset scope. It denies every target (V-04): an investigation
// opened without a scope must never fall through to allowing anything.
func (s Scope) Empty() bool {
	return len(s.nets) == 0 && len(s.names) == 0 && len(s.wild) == 0
}

// Wild: it has *.domain entries.
func (s Scope) Wild() bool { return len(s.wild) > 0 }

// hasName: h (lower case) is an allowed name, or under an allowed domain.
func (s Scope) hasName(h string) bool {
	return (s.names[h] || s.under(h)) && (s.not == nil || !s.not.hasName(h))
}

func (s Scope) under(h string) bool {
	return slices.ContainsFunc(s.wild, func(d string) bool { return len(h) > len(d) && strings.HasSuffix(h, d) })
}

func (s Scope) hasAddr(a netip.Addr) bool {
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	return slices.ContainsFunc(s.nets, in) && (s.not == nil || !slices.ContainsFunc(s.not.nets, in))
}

// Excluded: the addresses that are out although a wider entry holds them.
func (s Scope) Excluded() []netip.Prefix {
	if s.not == nil {
		return nil
	}
	return s.not.nets
}

var hostRE = regexp.MustCompile(`(?i)[a-z0-9_](?:[a-z0-9_-]*\.)+[a-z][a-z0-9-]*`)

// NamesIn: the names in text that only a *.domain entry allows. Nothing lists those, so the jail learns them from what
// is run and what came back.
func (s Scope) NamesIn(text string) (out []string) {
	if len(s.wild) == 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, h := range hostRE.FindAllString(text, -1) {
		if h = strings.ToLower(h); !seen[h] && !s.names[h] && s.hasName(h) {
			seen[h], out = true, append(out, h)
		}
	}
	return out
}

var (
	foundMu sync.Mutex
	found   = map[string]lookup{} // names under a *.domain: every command would look them all up again
)

type lookup struct {
	at    time.Time
	addrs []netip.Addr
}

// inside: an address of this machine or its network. A program's DNS must not lead the agent there.
func inside(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// lookUp resolves names under a *.domain, up to 20 at a time, remembered for 5 minutes.
func (s Scope) lookUp(ctx context.Context, names []string) (nets []netip.Prefix, hosts string) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, 20)
	got := make([][]netip.Addr, len(names))
	for i, n := range names {
		foundMu.Lock()
		l, ok := found[n]
		foundMu.Unlock()
		if ok && time.Since(l.at) < 5*time.Minute {
			got[i] = l.addrs
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			as, err := net.DefaultResolver.LookupNetIP(ctx, "ip", n)
			if err != nil && ctx.Err() != nil {
				return // no answer yet is not "no such name"
			}
			for _, a := range as {
				got[i] = append(got[i], a.Unmap().WithZone(""))
			}
			foundMu.Lock()
			found[n] = lookup{time.Now(), got[i]}
			foundMu.Unlock()
		}()
	}
	wg.Wait()
	for i, n := range names {
		for _, a := range got[i] {
			if inside(a) && !s.hasAddr(a) {
				continue
			}
			nets, hosts = append(nets, netip.PrefixFrom(a, a.BitLen())), hosts+a.String()+" "+n+"\n"
		}
	}
	return nets, hosts
}

// Resolve gives the addresses the scope covers, and /etc/hosts lines for its names, looked up now (5 s at most). seen:
// names under its *.domain entries to include. A name that doesn't resolve is left out: nothing can reach it.
func (s Scope) Resolve(ctx context.Context, seen ...string) (nets []netip.Prefix, hosts string) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	nets = slices.Clone(s.nets)
	for n := range s.names {
		if !s.hasName(n) { // excluded too
			continue
		}
		as, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", n)
		for _, a := range as {
			a = a.Unmap().WithZone("")
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
			hosts += a.String() + " " + n + "\n"
		}
	}
	more, lines := s.lookUp(ctx, seen)
	return append(nets, more...), hosts + lines
}

// Mentions: text names a target in scope: a URL, an address, a network or an allowlisted name.
func (s Scope) Mentions(text string) bool {
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\r\n,;'\"`<>()", r) }) {
		w = strings.ToLower(strings.TrimRight(w, ".:!?"))
		if strings.Contains(w, "://") {
			if s.CheckURL(w) == nil {
				return true
			}
			continue
		}
		if _, err := netip.ParsePrefix(w); err == nil {
			if s.checkTarget(w) == nil {
				return true
			}
			continue
		}
		h, _, _ := strings.Cut(w, "/")
		if a, err := netip.ParseAddrPort(h); err == nil {
			h = a.Addr().String()
		} else if strings.Count(h, ":") == 1 {
			h, _, _ = strings.Cut(h, ":")
		}
		if _, err := netip.ParseAddr(h); err == nil || s.hasName(strings.TrimSuffix(h, ".")) { // not inet_aton's short forms: "1.2" is a version
			if s.checkHost(h, true) == nil {
				return true
			}
		}
	}
	return false
}

// CanonicalTarget normalizes a target string into a canonical form for
// consistent scoping across all entry points. This ensures that different
// representations of the same target (e.g., with/without www, with/without
// trailing dots, different URL forms) all resolve to the same canonical form.
// The canonical form is: lowercased, trailing dots stripped, host-only for URLs.
func CanonicalTarget(target string) string {
	// Lowercase first
	t := strings.ToLower(target)
	// Strip trailing dots
	t = strings.TrimRight(t, ".")
	// If it looks like a URL (has ://), extract the host
	if strings.Contains(t, "://") {
		// Find the host portion
		i := strings.Index(t, "://")
		rest := t[i+3:]
		// Strip path, query, fragment
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		// Strip userinfo
		if k := strings.IndexByte(rest, '@'); k >= 0 {
			rest = rest[k+1:]
		}
		// Strip port
		if l := strings.LastIndexByte(rest, ':'); l >= 0 {
			rest = rest[:l]
		}
		return rest
	}
	// For plain names/CIDs: just lowercase and strip trailing dot
	// Remove path-like suffixes (e.g., "example.com/foo" -> "example.com")
	if idx := strings.LastIndex(t, "/"); idx >= 0 && idx > 0 && idx < len(t)-1 {
		t = t[:idx]
	}
	// Strip trailing dot again after any modifications
	t = strings.TrimRight(t, ".")
	return t
}

// CheckURL allows a URL whose host is in scope. No scheme means http (as curl does).
func (s Scope) CheckURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("empty URL")
	}
	h, err := hostOf(raw)
	if err != nil {
		return err
	}
	if s.Empty() { // deny all, even a variable host (V-04)
		return fmt.Errorf("%s is not an allowed target (scope is empty)", raw)
	}
	if h == "" {
		// The host itself is a shell variable (e.g. http://$HOST/). Fail closed:
		// we cannot statically verify that the resolved host is in scope, and the
		// netjail sandbox is not guaranteed to be active at this call site.
		return fmt.Errorf("%s host cannot be statically resolved: shell variable host refused", raw)
	}
	return s.checkHost(h, true)
}

// hostOf pulls the host out of a URL without url.Parse: a variable glued onto the authority
// ("http://127.0.0.1:8101$p", the loop idiom) makes url.Parse reject the port, and the variable
// is a path suffix, not part of the host. "" when the host itself is a variable.
func hostOf(raw string) (string, error) {
	rest := raw
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if rest == "" {
		return "", errors.New("empty URL")
	}
	auth := rest
	if i := strings.IndexAny(auth, "/?#"); i >= 0 {
		auth = auth[:i]
	}
	if i := strings.LastIndexByte(auth, '@'); i >= 0 { // userinfo ends at the last @
		auth = auth[i+1:]
	}
	if i := strings.IndexByte(auth, '$'); i >= 0 {
		auth = auth[:i]
	}
	if i := strings.IndexByte(auth, ']'); i >= 0 { // [::1]:8000 -> [::1]
		auth = auth[:i+1]
	} else if i := strings.IndexByte(auth, ':'); i >= 0 { // host:port -> host
		auth = auth[:i]
	}
	return auth, nil
}

// checkHost allows an in-scope IP (any form) or allowlisted name. numericIP: a bare integer counts as an IP
// (true in URLs; for tool arguments only values >= 2^24 do, so ports and counts are not taken for hosts).
func (s Scope) checkHost(h string, numericIP bool) error {
	h = strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if a, ok := parseIP(h); ok {
		if isDigits(h) && !numericIP && a.As4()[0] == 0 {
			return nil
		}
		if s.hasAddr(a) {
			return nil
		}
		return fmt.Errorf("%s is not an allowed target", h)
	}
	if s.hasName(h) {
		return nil
	}
	return fmt.Errorf("%s is not an allowed target", h)
}

// ScopeDecision classifies a target against a scope for the planner. It is
// advisory only: execution is authorized by Policy.Start's gate, never by this.
// The zero value is ScopeUnknown, so an uninitialized decision cannot be actionable.
type ScopeDecision int

const (
	ScopeUnknown ScopeDecision = iota // unparseable, unresolvable or not a host at all
	ScopeIn
	ScopeOut
)

func (d ScopeDecision) String() string {
	switch d {
	case ScopeIn:
		return "in"
	case ScopeOut:
		return "out"
	default:
		return "unknown"
	}
}

// Actionable: only an in-scope decision that was not rejected may be acted on.
func (d ScopeDecision) Actionable(rejected bool) bool { return d == ScopeIn && !rejected }

// Actionable reports whether decision d (with rejected marking already-known-bad
// records) may be acted on.
func Actionable(d ScopeDecision, rejected bool) bool { return d.Actionable(rejected) }

// Classify decides whether target is in this scope, out of it, or unknown.
// Unparseable targets, variables, paths and names that are not hosts stay
// unknown rather than being guessed either way. An empty scope puts every
// parseable host out (deny all).
func (s Scope) Classify(target string) ScopeDecision {
	t := strings.TrimSpace(target)
	if t == "" {
		return ScopeUnknown
	}
	if strings.Contains(t, "://") {
		h, err := hostOf(t)
		if err != nil || h == "" {
			return ScopeUnknown
		}
		return s.classifyHost(h, true)
	}
	if _, err := netip.ParsePrefix(t); err == nil {
		if s.checkTarget(t) == nil {
			return ScopeIn
		}
		return ScopeOut
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if t == "" || strings.ContainsAny(t[:1], "/.~$") {
		return ScopeUnknown // a path or a variable, not a host
	}
	h, _, _ := strings.Cut(t, "/")
	if strings.HasPrefix(h, "[") {
		h, _, _ = strings.Cut(h[1:], "]")
	} else if strings.Count(h, ":") == 1 {
		h, _, _ = strings.Cut(h, ":")
	}
	return s.classifyHost(h, false)
}

func (s Scope) classifyHost(h string, numericIP bool) ScopeDecision {
	l := strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
	if a, ok := parseIP(l); ok {
		if isDigits(l) && !numericIP && a.As4()[0] == 0 {
			return ScopeUnknown // a bare small integer is a port/count, not a host (as in checkHost)
		}
		if s.checkHost(h, numericIP) == nil {
			return ScopeIn
		}
		return ScopeOut
	}
	if nameRE.MatchString(l) && strings.ContainsAny(l, "abcdefghijklmnopqrstuvwxyz") {
		if s.checkHost(h, numericIP) == nil {
			return ScopeIn
		}
		return ScopeOut
	}
	return ScopeUnknown
}

// parseIP accepts IPv6, and IPv4 in any inet_aton form: 1-4 parts, each decimal, 0x-hex or 0-octal.
func parseIP(h string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap(), true
	}
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	var v uint64
	for i, p := range parts {
		base := 10
		if strings.HasPrefix(p, "0x") {
			p, base = p[2:], 16
		} else if len(p) > 1 && p[0] == '0' {
			p, base = p[1:], 8
		}
		if p == "" || strings.ContainsAny(p, "+-_") {
			return netip.Addr{}, false
		}
		n, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		if i < len(parts)-1 { // leading parts are single bytes; the last fills the rest
			if n > 255 {
				return netip.Addr{}, false
			}
			v = v<<8 | n
		} else {
			rest := uint(8 * (4 - i))
			if rest < 32 && n >= 1<<rest {
				return netip.Addr{}, false
			}
			v = v<<rest | n
		}
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// netTools: programs whose positional arguments are hosts/URLs, with their flags that take a value
// (skipped when looking for hosts). Flags whose value IS a host (curl -x, ssh -J, nc -x) are left out on purpose.
