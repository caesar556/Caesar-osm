package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"caesar-osm/modules/execution"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/scope"
)

// The two parts of recon that touch a target harder than one look: its ports, and its pages in a browser. Both run in the
// sandbox, so the scope's firewall holds for them too.

const (
	portHosts = 8 // hosts in one recon_ports
	portRate  = 300
	portWait  = 6 * time.Minute
	shotsMost = 12 // screenshots in one recon_probe
	shotWait  = 40 * time.Second
)

// portScript finds open ports with naabu, then asks only those what they are with nmap (Jason: first which, then what).
// Names are resolved from the sandbox's hosts file, which naabu doesn't read. Without naabu, nmap does both.
// shortcut: IPv4 and TCP only; add -6 and -sU when a target needs them.
const portScript = `top=$1 rate=$2; shift 2
ips=
for h; do
	ip=$(getent ahostsv4 "$h" | awk '{print $1; exit}')
	[ -n "$ip" ] || continue
	echo "osm-ip $ip $h"
	case " $ips " in *" $ip "*) ;; *) ips="$ips $ip";; esac
done
[ -n "$ips" ] || exit 0
command -v naabu >/dev/null && naabu=1
if [ -n "$naabu" ]; then
	open=$(timeout 200 naabu -host "$(echo $ips | tr ' ' ,)" -s c -Pn -top-ports "$top" -rate "$rate" -ec -silent -duc -no-stdin </dev/null 2>/dev/null)
	[ $? = 0 ] || echo "osm-short"
	echo "$open" | sed -n 's/^\([0-9.]*:[0-9]*\)$/osm-open \1/p'
fi
nmap=/usr/bin/nmap # the system's first: self-built ones without OpenSSL name no service
[ -x $nmap ] || nmap=$(command -v nmap) || exit 0
for ip in $ips; do
	if [ -n "$naabu" ]; then
		ports=$(echo "$open" | sed -n "s/^$ip://p" | sort -un)
		n=$(echo "$ports" | grep -c .)
		[ "$n" -gt 0 ] && [ "$n" -le 60 ] || continue
		set -- -p "$(echo $ports | tr ' ' ,)"
	else
		set -- --top-ports "$top"
	fi
	timeout 120 "$nmap" -sT -Pn -n -sV --version-light --open --max-rate "$rate" "$@" -oG - "$ip" 2>/dev/null | grep Ports: || echo "osm-short"
done`

var grepable = regexp.MustCompile(`(\d+)/open/tcp/[^/]*/([^/]*)/[^/]*/([^/]*)/`)

// openPorts reads portScript's output: address -> ports, and host -> address.
func openPorts(out string) (ports map[string][]recon.Port, at map[string]string) {
	ports, at = map[string][]recon.Port{}, map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 3 && f[0] == "osm-ip":
			at[f[2]] = f[1]
		case len(f) == 2 && f[0] == "osm-open":
			ip, p, _ := strings.Cut(f[1], ":")
			n, _ := strconv.Atoi(p)
			ports[ip] = append(ports[ip], recon.Port{N: n})
		case len(f) > 1 && f[0] == "Host:":
			for _, g := range grepable.FindAllStringSubmatch(l, -1) {
				n, _ := strconv.Atoi(g[1])
				p := recon.Port{N: n, Name: strings.ReplaceAll(g[2], "|", "/"), Product: cut(strings.TrimSpace(g[3]), 60)} // nmap writes ssl|http
				if i := slices.IndexFunc(ports[f[1]], func(x recon.Port) bool { return x.N == n }); i >= 0 {
					ports[f[1]][i] = p
				} else {
					ports[f[1]] = append(ports[f[1]], p)
				}
			}
		}
	}
	for _, ps := range ports {
		slices.SortFunc(ps, func(a, b recon.Port) int { return a.N - b.N })
	}
	return ports, at
}

func (t *Tools) reconPorts(ctx context.Context, m *recon.Map, targets string) Result {
	list := strings.Fields(strings.ToLower(strings.ReplaceAll(targets, ",", " ")))
	slices.Sort(list)
	list = slices.Compact(list)
	in := "ports of " + strings.Join(list, " ")
	if len(list) == 0 || len(list) > portHosts {
		return t.refuse(in, fmt.Sprintf("give 1 to %d hosts or addresses: the ones worth it, not all", portHosts))
	}
	for _, h := range list {
		_, port, err := hostPort(h)
		if a, bad := netip.ParseAddr(h); err != nil || port != "" || bad == nil && !a.Is4() {
			return t.refuse(in, h+" is no host name or IPv4 address")
		}
		if err := t.Policy().Scope().CheckURL("https://" + h); err != nil {
			return t.scopeBlocked(in, err)
		}
		if t.stopped("https://" + h) {
			return t.refuse(in, h+" shut osm out"+stopRule)
		}
	}
	if !t.Box.Net {
		reason := t.Box.NetReason
		if reason == "" {
			reason = "network is not enabled in this execution context"
		}
		return t.refuse(in, "recon_ports cannot touch the target: "+reason+". Current scope: "+t.Policy().Scope().String()+". recon_lookup ports still works because it asks public sources and does not touch the target")
	}
	if _, err := exec.LookPath("naabu"); err != nil {
		if _, err := exec.LookPath("nmap"); err != nil {
			return t.refuse(in, "neither naabu nor nmap is installed. The user can install them with /install-tools")
		}
	}
	box := t.box()
	rate, top := portRate, "1000"
	if box.Rate > 0 && box.Rate < rate {
		rate = box.Rate
	}
	if rate < 50 { // a program's low rate: the usual ports only, or it takes an hour
		top = "100"
	}
	if r, ok := t.allowed(ctx, "recon_ports", fmt.Sprintf("scan the %s usual TCP ports, %d a second, of: %s", top, rate, strings.Join(list, " "))); !ok {
		return r
	}
	start := time.Now()
	box.Timeout = portWait
	job := t.executeBox(ctx, box, "recon_ports", in, func(sc scope.Scope) error {
		for _, h := range list {
			if err := sc.CheckURL("https://" + h); err != nil {
				return err
			}
		}
		return nil
	}, append([]string{"bash", "-c", portScript, "ports", top, strconv.Itoa(rate)}, list...)...)
	if job.State == execution.Blocked {
		return t.scopeBlocked(in, fmt.Errorf("%s", job.Blocked))
	}
	scanDone := !job.TimedOut && job.Error == ""
	out := job.Output
	ports, at := openPorts(out)
	a := answer{status: "empty"}
	var lines []string
	if len(at) == 0 { // nothing was looked at
		a.status = "failed"
		lines = append(lines, "no address for these hosts, or the sandbox didn't start: "+cut(strings.TrimSpace(out), 300))
	}
	short := strings.Contains(out, "osm-short") || !scanDone
	for _, h := range list {
		ip, ok := at[h]
		if !ok {
			if len(at) > 0 {
				lines = append(lines, h+": no IPv4 address")
			}
			continue
		}
		ps := ports[ip]
		if len(ps) == 0 {
			lines = append(lines, h+" ("+ip+"): no open port seen")
			continue
		}
		a.status = "ok"
		if len(ps) > 60 {
			lines = append(lines, fmt.Sprintf("%s (%s): %d ports answer. That is a firewall that accepts everything, not services", h, ip, len(ps)))
			continue
		}
		var ss []string
		for _, p := range ps {
			ss = append(ss, p.String())
		}
		lines = append(lines, h+" ("+ip+"): "+strings.Join(ss, ", "))
		if n, k := recon.Normal(h); k != "" {
			a.facts = append(a.facts, recon.Fact{To: n, Kind: k, Note: recon.OpenPorts + cut(strings.Join(ss, ", "), 300)})
		}
	}
	if short {
		lines = append(lines, "(the scan ended early or in part: a port that isn't listed may still be open)")
		if a.status == "empty" {
			a.status = "failed"
		}
	}
	lines = append(lines, "Of a CDN's address only 80 and 443 are scanned: those ports are the CDN's, not theirs.")
	a.text = strings.Join(lines, "\n")
	mark := m.Mark()
	for _, h := range list {
		if ps := ports[at[h]]; len(ps) <= 60 {
			m.Open(h, ps)
		}
	}
	opened := m.Since(mark)
	r := t.reconDone(m, "recon_ports", in, "scan", strings.Join(list, " "), "recon_ports", a, time.Since(start))
	if opened != "" {
		r.Out += "\nThis opens:" + opened
	}
	return r
}

// shoot saves screenshots of pages for the user: url -> file name. It opens each page as crawl does: reads only, at the
// program's rate, with its headers, and never past the page's own site.
func (t *Tools) shoot(ctx context.Context, dir string, pages map[string]string) (n int, failure string) {
	chrome, err := Browser()
	if err != nil || len(pages) == 0 || os.MkdirAll(dir, 0o700) != nil {
		if err != nil {
			return 0, err.Error()
		}
		if len(pages) == 0 {
			return 0, "no pages were eligible for screenshots"
		}
		return 0, "could not create the screenshot directory"
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string
	slots := make(chan struct{}, probeSlots)
	if t.box().Rate > 0 { // each browser keeps to the rate by itself
		slots = make(chan struct{}, 1)
	}
	for _, u := range sortedNames(pages) {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			if t.stopped(u) || ctx.Err() != nil {
				return
			}
			png, why := t.shot(ctx, chrome, u)
			if png != nil {
				if err := os.WriteFile(filepath.Join(dir, pages[u]), png, 0o600); err != nil {
					why = "could not save screenshot: " + err.Error()
				} else {
					mu.Lock()
					n++
					mu.Unlock()
					return
				}
			}
			if why != "" {
				mu.Lock()
				failures = append(failures, why)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(failures) > 0 {
		return n, cut(failures[0], 240)
	}
	return n, ""
}

func (t *Tools) shot(ctx context.Context, chrome, u string) ([]byte, string) {
	box := t.box()
	opts := t.crawlOpts(box, 1, 25)
	opts["shot"] = true
	o, _ := json.Marshal(opts)
	_, cookies := browserLogin(t.Extra.Headers)
	c, _ := json.Marshal(append([][2]string{}, cookies...))
	t.pace(ctx)
	box.Timeout = shotWait
	job := t.executeBox(ctx, box, "recon_shot", "GET "+u, func(sc scope.Scope) error { return sc.CheckURL(u) },
		"python3", "-I", "-c", browserPy, chrome, u, origin(u), "{}", string(c), string(o))
	if job.State == execution.Blocked {
		return nil, strings.TrimSpace(strings.Join([]string{job.Blocked, job.Error, job.Output}, ": "))
	}
	output := job.FullOutput
	if output == "" {
		output = job.Output
	}
	_, line, ok := strings.Cut(output, "osm-shot ")
	line, _, _ = strings.Cut(line, "\n")
	png, err := base64.StdEncoding.DecodeString(line)
	if !ok || err != nil || !strings.HasPrefix(string(png), "\x89PNG") {
		return nil, fmt.Sprintf("browser exited %d without a PNG: %s", job.ExitCode, cut(strings.TrimSpace(output+" "+job.Error), 180))
	}
	return png, ""
}
