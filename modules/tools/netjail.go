package tools

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"caesar-osm/modules/scope"
)

// A job with network gets its own network namespace, not the host's: slirp4netns carries its traffic out through
// ordinary sockets, and nftables rules inside it allow only the scope's addresses. The command runs in a
// nested user namespace, so it can't change those rules. This is what holds for hosts the text check can't see
// (python sockets, sqlmap -u, a redirect), and it cuts abstract unix sockets, the X11 display's among them, which
// belong to the network namespace and not to the filesystem.
//
// netScript, in order: a holder makes the namespaces and says its pid; slirp attaches to them; the holder loads the
// routes and rules, then becomes the jail. The wrapper stops slirp after the holder exits.
const netScript = `slirp=$1 loopback=$2 bwrap=$3; shift 3
exec 5>&1
coproc J { exec "$bwrap" --bind / / --dev-bind /dev /dev --unshare-user --uid 0 --gid 0 --unshare-net --cap-add ALL --die-with-parent -- bash -c '
	nft=$1 ip=$2 hosts=$3 routes=$4 rules=$5 regs=$6; shift 6
	echo $$
	read -r go && [ "$go" = go ] || exit 125
	exec >&5 5>&- </dev/null
	echo "0 0" 2>/dev/null >/proc/sys/net/ipv4/ping_group_range
	if [ "$routes" = yes ]; then
		"$ip" route del local 127.0.0.1 dev lo 2>/dev/null || :
		"$ip" route del local 127.0.0.0/8 dev lo 2>/dev/null || :
		"$ip" route add 127.0.0.0/8 via 10.0.2.2 dev tap0 || { echo "(network sandbox: loopback route setup failed)"; exit 125; }
	fi
	"$nft" "$rules" || { echo "(network sandbox: the firewall rules did not load)"; exit 125; }
	exec 7<<<"$hosts"
	exec "$@"' holder "$@"; }
pid=$J_PID
read -r ns <&"${J[0]}" || { echo "(network sandbox: no network namespace)"; exit 125; }
coproc S { exec "$slirp" --configure --enable-ipv6 --ready-fd=3 "$ns" tap0 3>&1 >/dev/null 2>&1 5>&-; }
if ! IFS= read -r -n 1 ready <&"${S[0]}" || [ "$ready" != 1 ]; then
	echo "(network sandbox: slirp4netns failed to configure the network)"
	exit 125
fi
echo go >&"${J[1]}"
exec 5>&- >/dev/null
wait "$pid"
rc=$?
kill "$S_PID" 2>/dev/null || :
wait "$S_PID" 2>/dev/null || :
exit "$rc"`

// netTool finds a network-jail dependency; nft and ip often live in sbin, which a user's $PATH may lack.
func netTool(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath(filepath.Join("/usr/sbin", name)); err == nil {
		return p, nil
	}
	return "", errors.New(name + " is not installed: install it with your OS package manager, then run ./setup.sh")
}

// NetJailWorks: nil when a job can get network, else why not. It starts one, so it is the real thing that is tested.
// The result is memoized: the network namespace probe runs once per process, not once per test.
var NetJailWorks = sync.OnceValue(func() error {
	dir, err := os.MkdirTemp("", "osm-net-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sc, _ := scope.Parse("127.0.0.1")
	out, code := Box{Dir: dir, Home: dir, Net: true, Policy: scope.NewPolicy(sc, scope.SourceUnknown), Timeout: 10 * time.Second}.Run(context.Background(), "echo", "net-ok")
	if code != 0 || !strings.HasSuffix(strings.TrimSpace(out), "net-ok") {
		return fmt.Errorf("network jail self-test exited %d with output %q", code, out)
	}
	return nil
})

// wildNames: names under the scope's *.domains in the command, in files of the work folder it names, and seen before.
func (b Box) wildNames(argv []string) []string {
	text := strings.Join(argv, " ")
	sc := b.scope()
	if !sc.Wild() {
		return nil
	}
	names := sc.NamesIn(text)
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune(" \t\n'\"=<>|;&()", r) }) {
		p := w
		if !filepath.IsAbs(p) {
			p = filepath.Join(b.Dir, p)
		}
		if st, err := os.Lstat(p); err == nil && st.Mode().IsRegular() && st.Size() < 1<<20 && strings.HasPrefix(p, b.Dir+"/") {
			text, _ := os.ReadFile(p)
			names = append(names, sc.NamesIn(string(text))...)
		}
	}
	for i := len(b.Names) - 1; i >= 0; i-- { // newest first
		names = append(names, b.Names[i])
	}
	seen := map[string]bool{}
	names = slices.DeleteFunc(names, func(n string) bool { dup := seen[n]; seen[n] = true; return dup })
	return names[:min(len(names), maxHosts)]
}

// netCommand wraps the jail's argv (bwrap's, without a network flag) in a namespace that reaches only the scope.
func (b Box) netCommand(ctx context.Context, jail []string) (string, []string, error) {
	bwrap, err := bwrapBinary()
	if err != nil {
		return "", nil, err
	}
	final := append([]string{bwrap, "--unshare-user", "--uid", fmt.Sprint(os.Getuid()), "--gid", fmt.Sprint(os.Getgid())}, jail...)
	return b.netCommandFinal(ctx, final)
}

// netCommandFinal runs a caller-supplied final sandbox command inside the
// initialized scoped network namespace. The caller must provide its own
// nested user namespace and drop privileges before executing target code.
func (b Box) netCommandFinal(ctx context.Context, final []string) (string, []string, error) {
	bwrap, err := bwrapBinary()
	if err != nil {
		return "", nil, err
	}
	slirp, err := netTool("slirp4netns")
	if err != nil {
		return "", nil, err
	}
	nft, err := netTool("nft")
	if err != nil {
		return "", nil, err
	}
	ip, err := netTool("ip")
	if err != nil {
		return "", nil, err
	}
	nets, names := b.scope().Resolve(ctx, b.wildNames(final)...)
	loop4 := netip.MustParsePrefix("127.0.0.0/8")
	gateway4 := netip.MustParsePrefix("10.0.2.2/32")
	loopbacks := make([]netip.Prefix, 0, 2)
	for _, p := range nets {
		if p.Addr().Is4() && prefixesOverlap(p, loop4) {
			loopbacks = append(loopbacks, narrowerPrefix(p, loop4))
		}
	}
	deny := ""
	if b.Rate > 0 { // a dropped SYN is sent again a second later: scanners slow down instead of failing
		deny = fmt.Sprintf("tcp flags & (syn|ack) == syn limit rate over %d/second burst %d packets drop\n", b.Rate, b.Rate)
	}
	for _, p := range b.scope().Excluded() {
		deny += fmt.Sprintf("%s daddr %s reject\n", map[bool]string{true: "ip", false: "ip6"}[p.Addr().Is4()], p.Masked())
	}
	if b.Deny > 0 {
		deny += fmt.Sprintf("oif lo tcp dport %d reject\n", b.Deny)
	}
	var r strings.Builder
	if len(loopbacks) > 0 {
		r.WriteString("table ip osm_nat { chain output { type nat hook output priority -100; policy accept;\n")
		for _, p := range loopbacks {
			fmt.Fprintf(&r, "ip daddr %s dnat to 10.0.2.2\n", p)
		}
		r.WriteString("}\n}\n")
	}
	r.WriteString("table inet osm { chain out { type filter hook output priority 0; policy drop;\n" +
		"ip daddr 127.0.0.53 reject\n" + // the host's DNS stub isn't in here: fail at once, not after a timeout
		"ct original ip daddr 127.0.0.53 reject\n" +
		deny + // loopback destinations are admitted only by the scoped address rules below
		"icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept\n")
	if b.AllowToolRegistries {
		// Tool-manager installer jobs only: DNS via slirp plus current IPs of
		// allowlisted package registries. Target scope is still enforced for
		// every other destination and for every non-installer call.
		r.WriteString("ip daddr 10.0.2.3 udp dport 53 accept\n")
		for _, a := range registryIPs(ctx) {
			fam := "ip6"
			if a.Is4() {
				fam = "ip"
			}
			fmt.Fprintf(&r, "%s daddr %s tcp dport { 80, 443 } accept\n", fam, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	for _, p := range nets {
		if p.Addr().Is4() {
			allowed := []netip.Prefix{p.Masked()}
			allowed = subtractPrefixSet(allowed, gateway4)
			if prefixesOverlap(p, loop4) {
				loop := narrowerPrefix(p, loop4)
				for _, excluded := range b.scope().Excluded() {
					if excluded.Addr().Is4() && prefixesOverlap(excluded, loop) {
						fmt.Fprintf(&r, "ct original ip daddr %s reject\n", narrowerPrefix(excluded, loop))
					}
				}
				if b.Deny > 0 {
					fmt.Fprintf(&r, "ct original ip daddr %s tcp dport %d reject\n", loop, b.Deny)
				}
				fmt.Fprintf(&r, "ip daddr 10.0.2.2 ct original ip daddr %s accept\n", loop)
				allowed = subtractPrefixSet(allowed, loop)
			}
			for _, part := range allowed {
				fmt.Fprintf(&r, "ip daddr %s accept\n", part)
			}
			continue
		}
		fmt.Fprintf(&r, "ip6 daddr %s accept\n", p.Masked())
	}
	r.WriteString("reject with icmpx type admin-prohibited\n}\n}")
	hosts, _ := os.ReadFile("/etc/hosts")
	if b.AllowToolRegistries && b.Dir != "" {
		// slirp4netns serves DNS at 10.0.2.3; the host's systemd-resolved
		// 127.0.0.53 is rejected by the jail firewall. Overlay a registry-only
		// resolver inside the tool-installer jail.
		resolv := filepath.Join(b.Dir, ".osm-registry-resolv.conf")
		if os.WriteFile(resolv, []byte("nameserver 10.0.2.3\n"), 0o600) == nil {
			insert := -1
			for i, a := range final {
				if a == "--new-session" {
					insert = i + 1 // last bwrap flag, before prlimit/argv
					break
				}
			}
			if insert >= 0 {
				target := "/etc/resolv.conf"
			if real, err := filepath.EvalSymlinks(target); err == nil && real != "" {
				target = real
			}
			binds := []string{"--ro-bind", resolv, target}
				final = append(final[:insert], append(binds, final[insert:]...)...)
			}
		}
	}
	argv := append([]string{"-c", netScript, "netjail", slirp, map[bool]string{true: "yes", false: "no"}[len(loopbacks) > 0], bwrap, nft, ip, string(hosts) + "\n" + names, map[bool]string{true: "yes", false: "no"}[len(loopbacks) > 0], r.String(), "no"}, final...)
	return "bash", argv, nil
}

// toolRegistryHosts are the only package/CDN endpoints reachable by the tool
// manager's allowlisted installers when AllowToolRegistries is set.
var toolRegistryHosts = []string{
	"pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org",
	"github.com", "api.github.com", "codeload.github.com", "objects.githubusercontent.com",
	"github-releases.githubusercontent.com", "release-assets.githubusercontent.com",
	"registry.npmjs.org", "api.nuget.org", "nuget.org", "az764295.vo.msecnd.net",
}

func registryIPs(ctx context.Context) []netip.Addr {
	resolver := net.DefaultResolver
	// Each host gets its own bounded probe: one shared 3s context starves
	// later allowlisted registries (e.g. api.nuget.org) when earlier lookups
	// are slow. Lookups run concurrently to keep setup fast.
	addrsByHost := make([][]netip.Addr, len(toolRegistryHosts))
	var wg sync.WaitGroup
	for i, host := range toolRegistryHosts {
		wg.Add(1)
		go func(i int, host string) {
			defer wg.Done()
			probe, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			entries, err := resolver.LookupIPAddr(probe, host)
			if err != nil {
				return
			}
			for _, a := range entries {
				na, ok := netip.AddrFromSlice(a.IP)
				if !ok {
					continue
				}
				ip := na.Unmap()
				if ip.IsGlobalUnicast() && !ip.IsLoopback() {
					addrsByHost[i] = append(addrsByHost[i], ip)
				}
			}
		}(i, host)
	}
	wg.Wait()
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, addrs := range addrsByHost {
		for _, ip := range addrs {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	return out
}

func prefixesOverlap(a, b netip.Prefix) bool {
	return a.Addr().Is4() == b.Addr().Is4() && (a.Contains(b.Addr()) || b.Contains(a.Addr()))
}

func narrowerPrefix(a, b netip.Prefix) netip.Prefix {
	if a.Bits() >= b.Bits() {
		return a.Masked()
	}
	return b.Masked()
}

// subtractPrefix returns CIDRs in p that do not include any address from cut.
func subtractPrefix(p, cut netip.Prefix) []netip.Prefix {
	if !prefixesOverlap(p, cut) {
		return []netip.Prefix{p}
	}
	if cut.Bits() <= p.Bits() {
		return nil
	}
	var out []netip.Prefix
	branch := p.Masked()
	cutAddr := cut.Addr().As4()
	for bits := p.Bits() + 1; bits <= cut.Bits(); bits++ {
		base := branch.Addr().As4()
		right := base
		byteIndex := (bits - 1) / 8
		mask := byte(1 << (7 - ((bits - 1) % 8)))
		right[byteIndex] |= mask
		leftPrefix := netip.PrefixFrom(netip.AddrFrom4(base), bits).Masked()
		rightPrefix := netip.PrefixFrom(netip.AddrFrom4(right), bits).Masked()
		if leftPrefix.Contains(netip.AddrFrom4(cutAddr)) {
			out = append(out, rightPrefix)
			branch = leftPrefix
		} else {
			out = append(out, leftPrefix)
			branch = rightPrefix
		}
	}
	return out
}

func subtractPrefixSet(in []netip.Prefix, cut netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		out = append(out, subtractPrefix(p, cut)...)
	}
	return out
}
