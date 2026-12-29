package tools

import (
	"caesar-osm/modules/recon"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

type rr struct {
	Name string
	Type int
	Data string
}

var rrTypes = map[string]int{"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}

func (t *Tools) doh(ctx context.Context, name, typ string) (rs []rr, exists bool, err error) {
	var r struct {
		Status int
		Answer []rr
	}
	if err := t.askJSON(ctx, &r, "GET", "https://cloudflare-dns.com/dns-query?name="+url.QueryEscape(name)+"&type="+typ, "", "Accept", "application/dns-json"); err != nil {
		return nil, false, err
	}
	if r.Status != 0 && r.Status != 3 {
		return nil, false, fmt.Errorf("DNS error %d: its name server is broken or refuses", r.Status)
	}
	for i := range r.Answer {
		if r.Answer[i].Type != rrTypes["TXT"] {
			r.Answer[i].Data = strings.ToLower(strings.TrimSuffix(r.Answer[i].Data, "."))
		}
	}
	return r.Answer, r.Status == 0, nil
}

func ofType(rs []rr, typ string) (out []string) {
	for _, r := range rs {
		if r.Type == rrTypes[typ] {
			out = append(out, r.Data)
		}
	}
	return out
}

// addresses of a name, and the names it stands for.
func (t *Tools) addresses(ctx context.Context, name string) (ips, alias []string, exists bool, err error) {
	rs, exists, err := t.doh(ctx, name, "A")
	if err != nil {
		return nil, nil, false, err
	}
	ips, alias = ofType(rs, "A"), ofType(rs, "CNAME")
	if len(ips) == 0 && exists {
		if rs, _, err := t.doh(ctx, name, "AAAA"); err == nil {
			ips = ofType(rs, "AAAA")
		}
	}
	return ips, alias, exists, nil
}

// srcDNS: addresses and their networks of host names; of a domain every record (Jason: dnschecker.org, state.gov's mail server).
func (t *Tools) srcDNS(ctx context.Context, m *recon.Map, q string) answer {
	names := strings.Fields(q)
	type found struct {
		ips, alias []string
		exists     bool
		err        error
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	got, wild := map[string]found{}, map[string][]string{}
	look := func(n string) {
		mu.Lock()
		if _, ok := got[n]; ok {
			mu.Unlock()
			return
		}
		got[n] = found{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			var f found
			f.ips, f.alias, f.exists, f.err = t.addresses(ctx, n)
			mu.Lock()
			got[n] = f
			mu.Unlock()
		}()
	}
	var b [6]byte
	rand.Read(b[:])
	odd := "osm-" + hex.EncodeToString(b[:])
	for _, n := range names {
		look(n)
		if recon.Apex(n) != n {
			_, zone, _ := strings.Cut(n, ".")
			wild[zone] = nil
		}
	}
	zones := sortedNames(wild)
	for _, z := range zones { // a zone that answers for every name proves nothing about one
		look(odd + "." + z)
	}
	wg.Wait()
	for _, z := range zones {
		wild[z] = got[odd+"."+z].ips
	}

	var a answer
	var lines []string
	records := map[string]string{}
	for _, n := range names {
		if recon.Apex(n) != n {
			continue
		}
		var parts []string
		for _, typ := range []string{"MX", "NS", "TXT"} {
			rs, _, err := t.doh(ctx, n, typ)
			if err != nil {
				parts = append(parts, typ+": no answer")
				continue
			}
			for _, d := range ofType(rs, typ) {
				switch typ {
				case "MX":
					if f := strings.Fields(d); len(f) == 2 {
						d = f[1]
						a.name(m, n, "mail server", d, "")
						look(d)
					}
				case "NS":
					a.name(m, n, "name server", d, "")
				case "TXT":
					if strings.Contains(d, "v=spf1") {
						for _, x := range recon.Names(d) {
							a.name(m, n, "mail sender", x, "")
						}
					}
				}
				if len(parts) < 25 {
					parts = append(parts, typ+" "+cut(d, 160))
				}
			}
		}
		wg.Wait()
		records[n] = strings.Join(parts, "\n  ")
	}

	nets := map[string][3]string{} // address -> AS, holder, prefix
	for n, f := range got {
		if !strings.HasPrefix(n, odd) {
			for _, ip := range f.ips[:min(len(f.ips), 4)] {
				nets[ip] = [3]string{}
			}
		}
	}
	for _, ip := range sortedNames(nets) { // a copy: the answers are written in meanwhile
		if x, err := netip.ParseAddr(ip); err != nil || !public(x) {
			continue
		}
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			as, holder, prefix, err := t.network(ctx, ip)
			if err == nil {
				mu.Lock()
				nets[ip] = [3]string{as, holder, prefix}
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	down := 0
	line := func(n string, f found) string {
		s := n + ":"
		if len(f.alias) > 0 {
			s += " alias of " + strings.Join(f.alias, " -> ")
		}
		for i, ip := range f.ips {
			if i == 4 {
				s += fmt.Sprintf(" and %d more", len(f.ips)-i)
				break
			}
			s += " " + ip
			if x, err := netip.ParseAddr(ip); err == nil && !public(x) {
				s += " (private)"
				a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n), Note: "private address " + ip + ": an internal name in public DNS"})
				continue
			}
			nw := nets[ip]
			a.facts = append(a.facts, recon.Fact{From: n, Rel: "address", To: ip, Kind: "ip"})
			if nw[0] != "" {
				s += " (" + nw[0] + " " + cut(nw[1], 50) + ")"
				a.facts = append(a.facts, recon.Fact{From: ip, Rel: "in network", To: nw[0], Kind: "asn", Note: nw[1]})
			}
		}
		return s
	}
	asked := map[string]bool{}
	for _, n := range names {
		f := got[n]
		asked[n] = true
		switch {
		case f.err != nil:
			down++
			lines = append(lines, n+": no answer ("+cut(f.err.Error(), 80)+")")
			continue
		case !f.exists && len(f.alias) > 0:
			lines = append(lines, n+": alias of "+strings.Join(f.alias, " -> ")+", which does not exist: whoever can register that takes the name over")
			a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n), Note: "alias of " + f.alias[len(f.alias)-1] + ", which does not exist"})
		case len(f.ips) == 0 && records[n] == "":
			lines = append(lines, n+": no address")
			continue
		default:
			_, zone, _ := strings.Cut(n, ".")
			if w := wild[zone]; len(w) > 0 && sameSet(w, f.ips) {
				lines = append(lines, n+": same as any name under "+zone+" (a wildcard), so this shows nothing")
				a.status = cmp.Or(a.status, "empty")
				continue
			}
			lines = append(lines, line(n, f))
			for _, x := range f.alias {
				a.name(m, n, "alias of", x, "")
			}
			if len(f.ips) > 0 {
				a.resolved = append(a.resolved, n)
			}
		}
		if records[n] != "" {
			lines = append(lines, "  "+records[n])
		}
		a.facts = append(a.facts, recon.Fact{To: n, Kind: kindOf(n)})
		a.status = "ok"
	}
	for _, n := range sortedNames(got) { // the mail servers
		if f := got[n]; !asked[n] && !strings.HasPrefix(n, odd) && len(f.ips) > 0 {
			lines = append(lines, "mail server "+line(n, f))
		}
	}
	a.text = strings.Join(lines, "\n")
	if a.status == "" {
		a.status = "empty"
	}
	if down == len(names) {
		a.status = "failed"
	}
	return a
}

func kindOf(n string) string { _, k := recon.Normal(n); return k }

func sameSet(a, b []string) bool {
	return len(b) > 0 && !slices.ContainsFunc(b, func(x string) bool { return !slices.Contains(a, x) })
}

// srcCerts: names in certificate transparency logs (Jason: Gungnir), of a domain, or by the organisation in the certificate (Jason: the O field).
func (t *Tools) srcCerts(ctx context.Context, m *recon.Map, q string) answer {
	type cert struct {
		Names string   `json:"name_value"`
		CN    string   `json:"common_name"`
		DNS   []string `json:"dns_names"`
		End   string   `json:"not_after"`
	}
	var cs []cert
	service, part := "crt.sh", ""
	_, kind := recon.Normal(q)
	if kind == "" {
		if err := t.askJSON(ctx, &cs, "GET", "https://crt.sh/?O="+url.QueryEscape(q)+"&output=json", ""); err != nil {
			return failed(service, err)
		}
	} else if err := t.askJSON(ctx, &cs, "GET", "https://crt.sh/?q="+q+"&output=json", ""); err != nil {
		service, part = "Cert Spotter", "\n(crt.sh did not answer; Cert Spotter gives only its first page, so there may be more)"
		if err2 := t.askJSON(ctx, &cs, "GET", "https://api.certspotter.com/v1/issuances?domain="+q+"&include_subdomains=true&expand=dns_names", ""); err2 != nil {
			return failed("crt.sh ("+cut(err.Error(), 60)+") and Cert Spotter", err2)
		}
	}
	last := map[string]string{} // name -> end of its newest certificate
	beside := map[string]bool{}
	for _, c := range cs {
		ns := append(strings.Fields(c.Names), c.DNS...)
		apexes := map[string]bool{}
		for _, n := range append(ns, c.CN) {
			n, k := recon.Normal(n)
			if k != "host" && k != "domain" {
				continue
			}
			apexes[recon.Apex(n)] = true
			if kind == "" || recon.Apex(n) == q {
				last[n] = max(last[n], c.End[:min(len(c.End), 10)])
			}
		}
		if len(apexes) <= 10 { // more is a hoster's certificate for its customers
			for x := range apexes {
				if x != q && kind != "" {
					beside[x] = true
				}
			}
		}
	}
	if len(last) == 0 {
		return answer{status: "empty", text: "no certificate was ever logged for " + q + part}
	}
	a := answer{status: "ok"}
	if kind == "" {
		doms := map[string]int{}
		for n := range last {
			doms[recon.Apex(n)]++
		}
		a.text = fmt.Sprintf("Certificates that name %q as their organisation are for:", q)
		for i, x := range sortedNames(doms) {
			if i < 60 {
				a.text += fmt.Sprintf(" %s (%d names)", x, doms[x])
				a.name(m, m.Target, "organisation in the certificate of", x, "")
			}
		}
		return a
	}
	a.facts = []recon.Fact{{To: q, Kind: "domain"}}
	old, now := 0, time.Now().Format("2006-01-02")
	var show []string
	for _, n := range sortedNames(last) {
		note := ""
		if last[n] != "" && last[n] < now {
			note = recon.Ended + last[n]
			old++
		}
		if n != q {
			show = append(show, n)
			a.facts = append(a.facts, recon.Fact{From: q, Rel: "certificate names", To: n, Kind: kindOf(n), Note: note})
		}
	}
	ranked := m.Rank(show)
	if len(ranked) > subdomainsShown {
		ranked = ranked[:subdomainsShown:subdomainsShown]
	}
	a.text = fmt.Sprintf("%s: %d certificates for %s name %d hosts, %d of them only on certificates that ran out.\n%s", service, len(cs), q, len(show), old, strings.Join(ranked, " "))
	if left := len(show) - len(ranked); left > 0 {
		a.text += fmt.Sprintf("\n… and %d more names, in the map: ask recon_map about the domain, or dns for the ones that matter", left)
	}
	if len(beside) > 0 {
		bs := sortedNames(beside)
		if len(bs) > subdomainsShown {
			bs = bs[:subdomainsShown:subdomainsShown]
		}
		a.text += "\nOther domains on the same certificates: " + strings.Join(bs, " ")
		if left := len(beside) - len(bs); left > 0 {
			a.text += fmt.Sprintf(" … and %d more", left)
		}
		for _, x := range sortedNames(beside) {
			a.name(m, q, "shares a certificate with", x, "")
		}
	}
	a.text += part
	return a
}
