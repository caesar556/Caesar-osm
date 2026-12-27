package tools

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/scope"
)

// needNet skips where slirp4netns, nft, or usable namespaces are missing, except in CI.
func needNet(t *testing.T) {
	t.Helper()
	if err := NetJailWorks(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
}

func TestLoopbackFirewallPrefixesDoNotExposeSlirpGateway(t *testing.T) {
	all := netip.MustParsePrefix("0.0.0.0/0")
	gateway := netip.MustParsePrefix("10.0.2.2/32")
	loopback := netip.MustParsePrefix("127.0.0.0/8")
	allowed := subtractPrefixSet([]netip.Prefix{all}, gateway)
	allowed = subtractPrefixSet(allowed, loopback)
	for _, blocked := range []netip.Addr{netip.MustParseAddr("10.0.2.2"), netip.MustParseAddr("127.0.0.1")} {
		for _, p := range allowed {
			if p.Contains(blocked) {
				t.Fatalf("generated allow prefix %s contains blocked address %s", p, blocked)
			}
		}
	}
	for _, reachable := range []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("192.0.2.1")} {
		found := false
		for _, p := range allowed {
			found = found || p.Contains(reachable)
		}
		if !found {
			t.Fatalf("generated allow prefixes unexpectedly exclude %s", reachable)
		}
	}
}

// reach tries a TCP connection from python: the text check can't see it, so only the sandbox can stop it.
const reach = `python3 - <<'P'
import socket
for dev in (None, "each"):
    for name in ([None] if dev is None else [n for _, n in socket.if_nameindex()]):
        s = socket.socket(); s.settimeout(0.5)
        try:
            if name: s.setsockopt(socket.SOL_SOCKET, 25, name.encode()) # SO_BINDTODEVICE skips the routing table
            s.connect(ADDR); print("REACHED", name)
        except OSError as e: print("cut", e)
P`

func TestNetworkReachesOnlyTheScope(t *testing.T) {
	t.Parallel()
	needNet(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hi")) }))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	try := func(allow, addr string) string {
		tl := newTools(t, true)
		bindTestScope(tl, allow)
		return call(tl, "run_shell", map[string]string{"command": strings.Replace(reach, "ADDR", addr, 1)}).Out
	}
	local := `("` + host + `", ` + port + `)`
	if out := try("127.0.0.1", local); !strings.Contains(out, "REACHED None") {
		t.Fatalf("in scope, not reached: %s", out)
	}
	if out := try("0.0.0.0/0,::/0", local); !strings.Contains(out, "REACHED None") {
		t.Fatalf("a scope of everything holds loopback too: %s", out)
	}
	if out := try("localhost", local); !strings.Contains(out, "REACHED None") {
		t.Fatalf("in scope by name, not reached: %s", out)
	}
	if out := try("192.0.2.1", local); strings.Contains(out, "REACHED") || !strings.Contains(out, "cut") {
		t.Fatalf("the host's loopback is out of scope: %s", out)
	}
	t0 := time.Now()
	if out := try("127.0.0.1", `("192.0.2.1", 80)`); strings.Contains(out, "REACHED") || !strings.Contains(out, "cut") {
		t.Fatalf("out of scope: %s", out)
	}
	if d := time.Since(t0); d > 8*time.Second {
		t.Fatalf("a cut connection should fail at once, took %v", d)
	}
}

func TestScopedNetworkBlocksOutOfScopeHTTPFixture(t *testing.T) {
	needNet(t)
	listener, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind out-of-scope loopback fixture: %v", err)
	}
	reached := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached <- struct{}{}
		_, _ = w.Write([]byte("OUT_OF_SCOPE_REACHED"))
	}))
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	tl := newTools(t, true)
	bindTestScope(tl, "127.0.0.1")
	r := call(tl, "run_shell", map[string]string{"command": "curl -sS --max-time 2 " + srv.URL})
	if strings.Contains(r.Out, "OUT_OF_SCOPE_REACHED") {
		t.Fatalf("out-of-scope HTTP response reached the sandbox: %q", r.Out)
	}
	select {
	case <-reached:
		t.Fatal("out-of-scope fixture received a request")
	default:
	}
}

func TestScopedNetworkBlocksOutOfScopeIPv6LoopbackFixture(t *testing.T) {
	needNet(t)
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback fixture unavailable: %v", err)
	}
	reached := make(chan struct{}, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached <- struct{}{}
		_, _ = w.Write([]byte("OUT_OF_SCOPE_IPV6_REACHED"))
	}))
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	tl := newTools(t, true)
	bindTestScope(tl, "127.0.0.1")
	r := call(tl, "run_shell", map[string]string{"command": "curl -g -sS --max-time 2 http://[::1]:" + strings.TrimPrefix(srv.Listener.Addr().String(), "[::1]:") + "/"})
	if strings.Contains(r.Out, "OUT_OF_SCOPE_IPV6_REACHED") {
		t.Fatalf("out-of-scope IPv6 fixture was reachable: %q", r.Out)
	}
	select {
	case <-reached:
		t.Fatal("out-of-scope IPv6 fixture received a request")
	default:
	}
}

func TestRedirectCannotEscapeScopedNetworkJail(t *testing.T) {
	needNet(t)
	outListener, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind out-of-scope redirect fixture: %v", err)
	}
	reached := make(chan struct{}, 1)
	out := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached <- struct{}{}
		_, _ = w.Write([]byte("OUT_OF_SCOPE_REDIRECT_REACHED"))
	}))
	out.Listener = outListener
	out.Start()
	defer out.Close()

	inListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	in := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, out.URL, http.StatusFound)
	}))
	in.Listener = inListener
	in.Start()
	defer in.Close()

	tl := newTools(t, true)
	bindTestScope(tl, "127.0.0.1")
	r := call(tl, "run_shell", map[string]string{"command": "curl -sS -L --max-time 3 " + in.URL})
	if strings.Contains(r.Out, "OUT_OF_SCOPE_REDIRECT_REACHED") {
		t.Fatalf("redirect escaped the scope: %q", r.Out)
	}
	select {
	case <-reached:
		t.Fatal("redirect target received an out-of-scope request")
	default:
	}
}

func TestFailedNetworkSandboxInitializationIsBlocked(t *testing.T) {
	if NetJailWorks() == nil {
		t.Skip("network jail works; initialization failure is unavailable to reproduce")
	}
	sc, err := scope.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: time.Second}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUnknown))
	r := call(tl, "http_request", map[string]string{"method": "GET", "url": "http://127.0.0.1:1/", "body": ""})
	if r.Ran || r.Blocked != "OSM network sandbox unavailable" || !strings.Contains(r.Out, "network sandbox:") {
		t.Fatalf("sandbox initialization failure must be reported as blocked, got %+v", r)
	}
}

func TestNetworkSandboxFailureBlocksRetriesAcrossTools(t *testing.T) {
	tl := &Tools{}
	tl.rememberNetworkFailure("(network sandbox: slirp4netns failed to configure the network)")
	for _, tc := range []struct{ name, args string }{
		{"http_request", `{"method":"GET","url":"http://127.0.0.1/"}`},
		{"crawl", `{"url":"http://127.0.0.1/"}`},
		{"os_exec", `{"command":"curl http://127.0.0.1/"}`},
		{"run_shell", `{"command":"curl http://127.0.0.1/"}`},
	} {
		r := tl.call(context.Background(), tc.name, tc.args)
		if r.Ran || r.Blocked != "OSM network sandbox unavailable" || r.Exit != 125 || !strings.Contains(r.Out, "refusing further target-capable tool calls") {
			t.Fatalf("%s retried after network sandbox failure: %+v", tc.name, r)
		}
	}
}

func TestNetworkJailCutsAbstractSockets(t *testing.T) {
	t.Parallel()
	needNet(t)
	l, err := net.Listen("unix", "@osm-test-display") // as X11's @/tmp/.X11-unix/X0
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	tl := newTools(t, true)
	r := call(tl, "run_shell", map[string]string{"command": `python3 -c '
import socket

try:
    socket.socket(socket.AF_UNIX).connect("\0osm-test-display")
    print("OSM_ABSTRACT_SOCKET_CONNECTED")
except OSError as e:
    print("OSM_ABSTRACT_SOCKET_BLOCKED", type(e).__name__, e)'`})
	connected, blocked := false, false
	for _, line := range strings.Split(r.Out, "\n") {
		line = strings.TrimSpace(line)
		connected = connected || line == "OSM_ABSTRACT_SOCKET_CONNECTED"
		blocked = blocked || strings.HasPrefix(line, "OSM_ABSTRACT_SOCKET_BLOCKED ")
	}
	if connected || !blocked {
		t.Fatalf("a host abstract socket is reachable: %s", r.Out)
	}
}

func TestNetworkJailStaysAJail(t *testing.T) {
	t.Parallel()
	needNet(t)
	tl := newTools(t, true)
	r := call(tl, "run_shell", map[string]string{"command": `grep CapEff /proc/self/status; id -u; touch /etc/x 2>&1; PATH=$PATH:/usr/sbin nft flush ruleset 2>&1 | head -1; exit 7`})
	for _, want := range []string{"CapEff:\t0000000000000000", "Read-only file system", "not permitted"} {
		if !strings.Contains(r.Out, want) {
			t.Fatalf("want %q in %s", want, r.Out)
		}
	}
	if r.Exit != 7 {
		t.Fatalf("exit code lost: %+v", r)
	}
	tl.Box.Timeout = time.Second
	t0 := time.Now()
	if r := call(tl, "run_shell", map[string]string{"command": "echo started; sleep 30 | cat"}); time.Since(t0) > 5*time.Second || !strings.Contains(r.Out, "started") || !strings.Contains(r.Out, "timed out") {
		t.Fatalf("took %v: %+v", time.Since(t0), r)
	}
}

func TestNoSlirpMeansNoNetworkNotTheHosts(t *testing.T) {
	bin := t.TempDir()
	for _, n := range []string{"bash", "sh"} {
		os.Symlink("/bin/"+n, bin+"/"+n)
	}
	t.Setenv("PATH", bin)
	if _, err := netTool("slirp4netns"); err == nil {
		t.Skip("slirp4netns is in /usr/sbin here")
	}
	out, code := Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: 5 * time.Second}.Run(context.Background(), "echo", "RAN")
	if code != 125 || strings.Contains(out, "RAN") || !strings.Contains(out, "setup.sh") {
		t.Fatalf("got %d %q", code, out)
	}
}
