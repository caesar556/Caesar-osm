package tools

import (
	"caesar-osm/modules/recon"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The public sources of recon_lookup. They run outside the sandbox, so each one goes to a fixed service, never to the
// target, and what may be asked is checked in reconLookup: a question must not carry anything else out.

// answer is what a source said: text for the model and as evidence, facts for the map.
type answer struct {
	text     string
	status   string // ok, empty, failed
	facts    []recon.Fact
	resolved []string            // hosts that have an address
	signs    map[string][]string // host -> what its page looks like
}

// name puts a host name that turned up next to from in the answer: a host if its domain is known to be theirs or is
// from's own, else only the domain, whose owner is then a question.
func (a *answer) name(m *recon.Map, from, rel, n, note string) {
	n, kind := recon.Normal(n)
	if kind != "host" && kind != "domain" || n == from {
		return
	}
	x := recon.Apex(n)
	if x == recon.Apex(from) || m.Ours(x) {
		a.facts = append(a.facts, recon.Fact{From: from, Rel: rel, To: n, Kind: kind, Note: note})
	} else if !recon.Provider(x) || recon.Alike(x, m.Target) {
		a.facts = append(a.facts, recon.Fact{From: from, Rel: rel, To: x, Kind: "domain", Note: note})
	}
}

var reconSources = map[string]func(*Tools, context.Context, *recon.Map, string) answer{
	"asn": (*Tools).srcASN, "related": (*Tools).srcRelated, "ranges": (*Tools).srcRanges, "dns": (*Tools).srcDNS,
	"certs": (*Tools).srcCerts, "subdomains": (*Tools).srcSubdomains, "ports": (*Tools).srcPorts,
	"tenant": (*Tools).srcTenant, "github": (*Tools).srcGitHub,
}

const (
	dnsMost   = 20 // names in one dns lookup
	portsMost = 64 // addresses in one ports lookup
	// factsMost caps the facts one lookup records in the map. Link and host
	// accounting is indexed now, so a large enumeration can name its best few
	// thousand hosts without quadratic cost; the artifact files keep them all.
	factsMost = 4000
)

var (
	repoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
	termRE = regexp.MustCompile(`^[\pL\pN][\pL\pN .,&'()-]{1,59}$`)
)

func (t *Tools) reconLookup(ctx context.Context, m *recon.Map, source, about string) Result {
	in := source + " " + about
	f := reconSources[source]
	if f == nil {
		return t.refuse(in, "source is one of "+strings.Join(sortedNames(reconSources), ", "))
	}
	q, why := reconQuestion(m, source, about)
	if why == "" && t.maskLogins(q) != q {
		why = "it holds a login"
	}
	if why != "" {
		return t.refuse(in, why)
	}
	in = source + " " + q
	if s, ok := m.Earlier("recon_lookup", in); ok {
		return Result{Input: in, Out: fmt.Sprintf("(asked already today, step %d, %s) ", s.ID, s.Status) + t.Box.Limit(s.Out, 0)}
	}
	start := time.Now()
	wait := 3 * time.Minute
	if source == "subdomains" { // it may have to wait for its turn
		wait = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	a := f(t, ctx, m, q)
	if len(a.facts) > factsMost {
		a.facts = a.facts[:factsMost]
		a.text += fmt.Sprintf("\n(only the first %d went into the map)", factsMost)
	}
	if ctx.Err() != nil && a.status == "" {
		a.status, a.text = "failed", "stopped before it answered"
	}
	about = q
	if source == "dns" && !strings.Contains(q, " ") && recon.Apex(q) != q {
		if ls := m.Unresolved(recon.Apex(q), 8); len(ls) > 3 {
			a.text += "\n(one dns lookup takes 20 names. Not asked yet: " + strings.Join(ls, " ") + ")"
		}
	}
	if source == "asn" && recon.Alike(m.Target, q) { // the target's name in another spelling
		m.Close("asn", m.Target, a.status, "asked as "+q, 0)
	}
	return t.reconDone(m, "recon_lookup", in, source, about, source, a, time.Since(start))
}

// reconQuestion: what goes to the service for about, or why nothing does.
func reconQuestion(m *recon.Map, source, about string) (q, why string) {
	inside := func(n, kind string) bool {
		switch kind {
		case "ip":
			a, _ := netip.ParseAddr(n)
			return !public(a)
		case "range":
			p, _ := netip.ParsePrefix(n)
			return !public(p.Addr())
		case "host", "domain":
			return insideName.MatchString(n)
		}
		return false
	}
	bad := "private and internal addresses and names are not looked up in public services"
	one, kind := recon.Normal(about)
	if inside(one, kind) {
		return "", bad
	}
	switch source {
	case "asn":
		if kind == "ip" {
			return one, ""
		}
		if kind == "domain" || kind == "host" {
			one, _, _ = strings.Cut(recon.Apex(one), ".")
			return one, ""
		}
		if kind != "" || !termRE.MatchString(about) {
			return "", "asn takes a company's name or an address. For an AS number: related, ranges"
		}
		return about, ""
	case "related", "ranges":
		if kind != "asn" {
			return "", source + " takes an AS number, such as AS64500"
		}
		return one, ""
	case "certs":
		if kind == "" && termRE.MatchString(about) {
			return about, ""
		}
		fallthrough
	case "subdomains", "tenant":
		if kind != "domain" && kind != "host" {
			return "", source + " takes a domain"
		}
		if one = recon.Apex(one); len(one) > 80 {
			return "", "that is no domain"
		}
		return one, ""
	case "github":
		if repoRE.MatchString(about) {
			if _, ok := m.Get(about); !ok {
				return "", "that repo is not in the map: look up a domain first"
			}
			return about, ""
		}
		if kind != "domain" && kind != "host" {
			return "", "github takes a domain, a host name, or a repo from the map"
		}
	}
	var qs []string
	most := map[string]int{"dns": dnsMost, "ports": portsMost, "github": 1}[source]
	for _, w := range strings.FieldsFunc(about, func(r rune) bool { return r == ' ' || r == ',' }) {
		n, k := recon.Normal(w)
		switch {
		case inside(n, k):
			return "", bad
		case k == "host" || k == "domain":
			if _, ok := m.Get(n); !ok && !m.Ours(n) && !m.Known(recon.Apex(n)) { // the name's own server would see it
				return "", n + " is not in the map and not under a domain in it: look up certs of " + recon.Apex(n) + " first, which tells whether it exists"
			}
		case source == "ports" && k == "range" && !m.Holds(strings.Split(n, "/")[0]):
			return "", n + " is not known to be theirs: in a cloud or at a hoster it holds strangers. Ask about their hosts, or a range that ranges showed for a confirmed network"
		case source == "ports" && (k == "ip" || k == "range"):
		default:
			return "", fmt.Sprintf("%s takes %s, not %q", source, map[string]string{"dns": "host names", "ports": "addresses, a range or host names"}[source], w)
		}
		if !slices.Contains(qs, n) {
			qs = append(qs, n)
		}
	}
	if len(qs) == 0 || len(qs) > most {
		return "", fmt.Sprintf("give 1 to %d of them", most)
	}
	return strings.Join(qs, " "), ""
}

var insideName = regexp.MustCompile(`(?i)(^|\.)(local|localhost|internal|intranet|lan|home|corp|localdomain|htb|thm|home\.arpa|in-addr\.arpa|ip6\.arpa|onion)$`)

func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && a.IsGlobalUnicast() && !a.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

var reconSlots = make(chan struct{}, 6) // requests to the services at once, over all lookups

// ask fetches one address of a public service. base: a stand-in for all of them, in tests and benchmarks.
// These are fixed public services, not the target: the gate's check does not apply (recon_lookup must work
// whatever the scope), but the fetch is still registered, so a scope change cancels it like any other send.
func (t *Tools) ask(ctx context.Context, method, rawURL, body string, headers ...string) ([]byte, int, error) {
	var b []byte
	var code int
	var err error
	if gerr := t.gated(ctx, nil, func(opCtx context.Context) error {
		b, code, err = t.askRaw(opCtx, method, rawURL, body, headers...)
		return nil
	}); gerr != nil {
		return nil, 0, gerr
	}
	return b, code, err
}

func (t *Tools) askRaw(ctx context.Context, method, rawURL, body string, headers ...string) ([]byte, int, error) {
	if b := t.Extra.ReconBase; b != "" {
		rawURL = strings.TrimSuffix(b, "/") + "/" + strings.TrimPrefix(rawURL, "https://")
	}
	select {
	case reconSlots <- struct{}{}:
		defer func() { <-reconSlots }()
	case <-ctx.Done():
		return nil, 0, ctx.Err()
	}
	c := &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || r.URL.Host != via[0].URL.Host { // a login or a token header goes nowhere else
			return http.ErrUseLastResponse
		}
		return nil
	}}
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, rawURL, strings.NewReader(body))
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("User-Agent", "osm-recon")
		for i := 0; i+1 < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		r, err := c.Do(req)
		if err != nil {
			var u *url.Error
			if errors.As(err, &u) {
				err = u.Err
			}
			return nil, 0, err
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 30<<20))
		r.Body.Close()
		if (r.StatusCode == 429 || r.StatusCode >= 500) && try == 0 {
			select {
			case <-time.After(2 * time.Second):
				continue
			case <-ctx.Done():
				return nil, 0, ctx.Err()
			}
		}
		return b, r.StatusCode, err
	}
}

func (t *Tools) askJSON(ctx context.Context, into any, method, rawURL, body string, headers ...string) error {
	b, code, err := t.ask(ctx, method, rawURL, body, headers...)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("HTTP %d", code)
	}
	if json.Unmarshal(b, into) != nil {
		return errors.New("no JSON in the answer")
	}
	return nil
}

func failed(service string, err error) answer {
	return answer{status: "failed", text: service + " did not answer (" + cut(err.Error(), 120) + "): this says nothing about the target"}
}
