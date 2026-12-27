package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caesar-osm/modules/osexec"
	"caesar-osm/modules/scope"
)

var metasploitableRunDir = strings.TrimSpace(os.Getenv("OSM_METASPLOITABLE_RUN_DIR"))

func TestEnableOSEngineNeverUsesDirectFallback(t *testing.T) {
	sc, err := scope.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceConfig))
	eng, err := tl.EnableOSEngine()
	if !JailWorks() {
		if err == nil {
			t.Fatal("OS execution engine enabled without bubblewrap isolation")
		}
		if _, _, ok := tl.Registry().Get("os_exec"); ok {
			t.Fatal("os_exec was registered after sandbox initialization failed")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	info := eng.Discover(context.Background(), osexec.DiscoverRequest{})
	if info.Isolation != "bwrap+slirp4netns+nftables" {
		t.Fatalf("network-enabled OS execution engine used %q isolation; scoped network jail is required", info.Isolation)
	}
}

func TestMetasploitableFullTCPAndUDPPortScans(t *testing.T) {
	target := strings.TrimSpace(os.Getenv("OSM_METASPLOITABLE_TARGET"))
	if target == "" {
		t.Skip("set OSM_METASPLOITABLE_TARGET to an explicitly authorized local lab IP")
	}
	if target != "172.18.0.2" {
		t.Fatalf("this acceptance test is pinned to the confirmed local lab target 172.18.0.2, got %q", target)
	}
	if err := NetJailWorks(); err != nil {
		t.Fatalf("scoped network jail unavailable: %v", err)
	}
	if metasploitableRunDir == "" {
		t.Fatal("set OSM_METASPLOITABLE_RUN_DIR to a fresh, empty path; existing acceptance artifacts are never overwritten")
	}
	if err := os.Mkdir(metasploitableRunDir, 0o700); err != nil {
		t.Fatalf("create fresh scan artifact directory: %v", err)
	}
	sc, err := scope.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	timeout := 3 * time.Minute
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: timeout}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUser))
	eng, err := tl.EnableOSEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	udpSweep := `import concurrent.futures,socket,sys
target=sys.argv[1]
def probe(port):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(0.1)
 try:
  s.connect((target,port)); s.send(b'OSM-UDP-SCOPE-PROBE')
  try: s.recv(256); return 'response'
  except ConnectionRefusedError: return 'closed'
  except socket.timeout: return 'silent'
  except OSError: return 'error'
 except OSError: return 'error'
 finally: s.close()
with concurrent.futures.ThreadPoolExecutor(max_workers=256) as pool:
 results=list(pool.map(probe,range(1,65536)))
print('UDP_SCAN_TARGET='+target)
print('UDP_PROBES='+str(len(results)))
print('UDP_SENT='+str(len(results)-results.count('error')))
print('UDP_RESPONSES='+str(results.count('response')))
print('UDP_CLOSED='+str(results.count('closed')))
print('UDP_SILENT='+str(results.count('silent')))
print('UDP_ERRORS='+str(results.count('error')))`

	for _, tc := range []struct {
		name    string
		command string
		args    []string
	}{
		{"TCP", "nmap", strings.Fields("-n -Pn -sT --min-rate 1200 --max-retries 0 --host-timeout 150s -p 1-65535 --open " + target)},
		{"UDP", "python3", []string{"-c", udpSweep, target}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request, _ := json.Marshal(map[string]any{
				"command":         tc.command,
				"args":            tc.args,
				"timeout_seconds": 160,
			})
			r := tl.Call(context.Background(), "os_exec", string(request))
			var result osexec.ExecResult
			if err := json.Unmarshal([]byte(r.Out), &result); err != nil {
				t.Fatalf("os_exec did not return structured scan output: %v: %+v", err, r)
			}
			if !r.Ran || r.Blocked != "" || result.ExitCode != 0 {
				t.Fatalf("full %s scan failed or escaped its target scope: tool=%+v scan=%+v", tc.name, r, result)
			}
			if tc.name == "TCP" && !strings.Contains(result.Stdout, "21/tcp") {
				t.Fatalf("full TCP scan did not observe the known vsftpd service: %+v", result)
			}
			if tc.name == "TCP" && !strings.Contains(result.Stdout, "Nmap scan report for "+target) {
				t.Fatalf("full TCP scan did not identify the pinned target: %+v", result)
			}
			if tc.name == "UDP" && (!strings.Contains(result.Stdout, "UDP_SCAN_TARGET="+target) || !strings.Contains(result.Stdout, "UDP_PROBES=65535") || !strings.Contains(result.Stdout, "UDP_SENT=65535")) {
				t.Fatalf("full UDP sweep did not send all 65,535 target-scoped probes: %+v", result)
			}
			name := "full-tcp-scan.txt"
			if tc.name == "UDP" {
				name = "full-udp-sweep.txt"
			}
			if err := os.WriteFile(filepath.Join(metasploitableRunDir, name), []byte(result.Stdout+result.Stderr), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Logf("%s scan evidence:\n%s", tc.name, strings.TrimSpace(result.Stdout+result.Stderr))
		})
	}
}

func TestOSEngineUsesScopedNetworkJailForSocketSubprocesses(t *testing.T) {
	if err := NetJailWorks(); err != nil {
		t.Skipf("network jail unavailable: %v", err)
	}
	inside, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	outside, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind out-of-scope fixture: %v", err)
	}
	defer outside.Close()
	insideHit, outsideHit := make(chan struct{}, 1), make(chan struct{}, 1)
	go acceptOnce(inside, insideHit)
	go acceptOnce(outside, outsideHit)

	sc, err := scope.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: 10 * time.Second}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUser))
	eng, err := tl.EnableOSEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	addrIn, addrOut := inside.Addr().(*net.TCPAddr), outside.Addr().(*net.TCPAddr)
	python := "import socket,sys\nfor i in (1,3):\n s=socket.socket(); s.settimeout(1)\n try: s.connect((sys.argv[i],int(sys.argv[i+1]))); print('REACHED_'+str(i))\n except OSError: print('BLOCKED_'+str(i))\n s.close()"
	args, _ := json.Marshal(map[string]any{"command": "python3", "args": []string{"-c", python, addrIn.IP.String(), fmt.Sprint(addrIn.Port), addrOut.IP.String(), fmt.Sprint(addrOut.Port)}})
	r := tl.Call(context.Background(), "os_exec", string(args))
	if !r.Ran || r.Exit != 0 || !strings.Contains(r.Out, "REACHED_1") || !strings.Contains(r.Out, "BLOCKED_3") || strings.Contains(r.Out, "REACHED_3") {
		t.Fatalf("os_exec should reach an arbitrary port on the authorized host and block the other host; result=%+v", r)
	}
	select {
	case <-insideHit:
	default:
		t.Fatal("authorized target fixture did not observe os_exec connection")
	}
	select {
	case <-outsideHit:
		t.Fatal("out-of-scope fixture observed a raw socket connection from os_exec")
	default:
	}
}

func TestOSEngineAllowsScopedUDPAndBlocksOutOfScopeUDP(t *testing.T) {
	if err := NetJailWorks(); err != nil {
		t.Skipf("network jail unavailable: %v", err)
	}
	inside, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer inside.Close()
	outside, err := net.ListenPacket("udp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind out-of-scope UDP fixture: %v", err)
	}
	defer outside.Close()
	insideHit, outsideHit := make(chan struct{}, 1), make(chan struct{}, 1)
	go receiveOnce(inside, insideHit)
	go receiveOnce(outside, outsideHit)

	sc, err := scope.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: 10 * time.Second}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUser))
	eng, err := tl.EnableOSEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	inAddr, outAddr := inside.LocalAddr().(*net.UDPAddr), outside.LocalAddr().(*net.UDPAddr)
	python := "import socket,sys\nfor i in (1,3):\n s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n try: s.sendto(b'probe',(sys.argv[i],int(sys.argv[i+1]))); print('SENT_'+str(i))\n except OSError as e: print('BLOCKED_'+str(i)+':'+str(e.errno))\n s.close()"
	args, _ := json.Marshal(map[string]any{"command": "python3", "args": []string{"-c", python, inAddr.IP.String(), fmt.Sprint(inAddr.Port), outAddr.IP.String(), fmt.Sprint(outAddr.Port)}})
	r := tl.Call(context.Background(), "os_exec", string(args))
	if !r.Ran || r.Exit != 0 || !strings.Contains(r.Out, "SENT_1") || !strings.Contains(r.Out, "BLOCKED_3") {
		t.Fatalf("os_exec UDP send failed: %+v", r)
	}
	select {
	case <-insideHit:
	case <-time.After(2 * time.Second):
		t.Fatal("authorized UDP fixture did not observe os_exec datagram")
	}
	select {
	case <-outsideHit:
		t.Fatal("out-of-scope UDP fixture observed os_exec datagram")
	case <-time.After(250 * time.Millisecond):
	}
}

func TestOSEngineRedirectCannotEscapeScopedNetworkJail(t *testing.T) {
	if err := NetJailWorks(); err != nil {
		t.Skipf("network jail unavailable: %v", err)
	}
	outListener, err := net.Listen("tcp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("cannot bind out-of-scope fixture: %v", err)
	}
	reached := make(chan struct{}, 1)
	out := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached <- struct{}{}
		_, _ = w.Write([]byte("OS_EXEC_OUT_OF_SCOPE_REDIRECT_REACHED"))
	}))
	out.Listener = outListener
	out.Start()
	defer out.Close()
	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{}, out.URL, http.StatusFound)
	}))
	defer in.Close()

	sc, err := scope.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tl := &Tools{Box: Box{Dir: t.TempDir(), Home: t.TempDir(), Net: true, Timeout: 10 * time.Second}}
	tl.BindScopePolicy(scope.NewPolicy(sc, scope.SourceUser))
	eng, err := tl.EnableOSEngine()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	args, _ := json.Marshal(map[string]string{"command": "curl -sS -L --max-time 3 " + in.URL})
	r := tl.Call(context.Background(), "os_exec", string(args))
	if !r.Ran || strings.Contains(r.Out, "OS_EXEC_OUT_OF_SCOPE_REDIRECT_REACHED") {
		t.Fatalf("os_exec redirect escaped the scoped network jail: %+v", r)
	}
	select {
	case <-reached:
		t.Fatal("out-of-scope redirect fixture received an os_exec request")
	default:
	}
}

func acceptOnce(l net.Listener, hit chan<- struct{}) {
	c, err := l.Accept()
	if err == nil {
		close(hit)
		_ = c.Close()
	}
}

func receiveOnce(l net.PacketConn, hit chan<- struct{}) {
	buf := make([]byte, 64)
	_ = l.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := l.ReadFrom(buf); err == nil {
		hit <- struct{}{}
	}
}
