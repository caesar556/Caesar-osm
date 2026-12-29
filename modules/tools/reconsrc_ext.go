package tools

import (
	"caesar-osm/modules/recon"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// nameTools list a domain's subdomains from their own sources. None of them opens a connection to the target; bbot and amass
// also resolve what they find, through public resolvers. bbot's certificate modules stay out: certs asks those logs.
var nameTools = []struct {
	name string
	args func(domain, dir string) []string
}{
	{"subfinder", func(d, _ string) []string {
		return []string{"-d", d, "-silent", "-duc", "-timeout", "15", "-max-time", "2"}
	}},
	{"bbot", func(d, dir string) []string {
		return []string{"-t", d, "-p", "subdomain-enum", "-rf", "passive", "-ef", "slow", "-em", "crt", "crt_db", "certspotter", "--no-deps", "-y",
			"-c", "dns.minimal=true", "--brief", "--event-types", "DNS_NAME", "DNS_NAME_UNRESOLVED", "-o", dir}
	}},
	{"amass", func(d, dir string) []string {
		return []string{"enum", "-d", d, "-timeout", "1", "-nocolor", "-dir", dir}
	}},
}

var reconArtifactNameRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

type subdomainSourceArtifact struct {
	Tool   string `json:"tool"`
	Count  int    `json:"count"`
	Status string `json:"status"`
}

type subdomainArtifactManifest struct {
	Domain      string                    `json:"domain"`
	CollectedAt time.Time                 `json:"collected_at"`
	UniqueNames int                       `json:"unique_names"`
	Sources     []subdomainSourceArtifact `json:"sources"`
}

func (t *Tools) saveSubdomainArtifacts(domain string, got [][]string, errs []error) (string, error) {
	if t.Extra == nil || strings.TrimSpace(t.Extra.RunDir) == "" {
		return "", nil
	}
	dirName := strings.Trim(reconArtifactNameRE.ReplaceAllString(domain, "-"), ".-")
	if dirName == "" {
		dirName = "domain"
	}
	dir := filepath.Join(t.Extra.RunDir, "recon-data", dirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	all := map[string]bool{}
	manifest := subdomainArtifactManifest{Domain: domain, CollectedAt: time.Now().UTC()}
	for i, tool := range nameTools {
		status := "ok"
		if i < len(errs) && errs[i] != nil {
			status = "failed"
		}
		var names []string
		if i < len(got) {
			names = got[i]
		}
		for _, name := range names {
			all[name] = true
		}
		manifest.Sources = append(manifest.Sources, subdomainSourceArtifact{Tool: tool.name, Count: len(names), Status: status})
		if err := writeSubdomainArtifact(filepath.Join(dir, tool.name+".txt"), strings.Join(names, "\n")+"\n"); err != nil {
			return "", err
		}
	}
	names := sortedNames(all)
	manifest.UniqueNames = len(names)
	if err := writeSubdomainArtifact(filepath.Join(dir, "all.txt"), strings.Join(names, "\n")+"\n"); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", err
	}
	if err := writeSubdomainArtifact(filepath.Join(dir, "manifest.json"), string(b)+"\n"); err != nil {
		return "", err
	}
	return dir, nil
}

func writeSubdomainArtifact(path, content string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

const nameWait = 90 * time.Second // for one of them; what it found by then counts

// subdomainsShown caps how many of a source's names go into the model-visible
// answer; the rest stay in the artifacts and recon lists.
const subdomainsShown = 80

var nameSlots = make(chan struct{}, 6) // two domains at a time: bbot alone starts several processes

// listNames runs one of nameTools through the gate with no target check: the enumeration tools ask public
// sources about a domain; they do not touch the target. What it prints besides names stays here: its errors
// may hold the user's keys.
func (t *Tools) listNames(ctx context.Context, tool string, args func(domain, dir string) []string, domain string) ([]string, error) {
	var found []string
	var err error
	if gerr := t.gated(ctx, nil, func(opCtx context.Context) error {
		found, err = listNamesRaw(opCtx, tool, args, domain)
		return nil
	}); gerr != nil {
		return nil, gerr
	}
	return found, err
}

func listNamesRaw(ctx context.Context, tool string, args func(domain, dir string) []string, domain string) ([]string, error) {
	if _, err := exec.LookPath(tool); err != nil {
		return nil, exec.ErrNotFound
	}
	select {
	case nameSlots <- struct{}{}:
		defer func() { <-nameSlots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	dir, err := os.MkdirTemp("", "osm-names-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(ctx, nameWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args(domain, dir)...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGINT) } // bbot then still prints what it has
	cmd.WaitDelay = 15 * time.Second
	var out Capped
	cmd.Stdout = &out
	err = cmd.Run()
	if cmd.Process != nil {
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // its helpers
	}
	found := map[string]bool{}
	for _, l := range strings.Split(out.String(), "\n") {
		for _, n := range recon.Names(l) {
			if n, k := recon.Normal(n); k == "host" && recon.Apex(n) == domain {
				found[n] = true
			}
		}
	}
	if len(found) > 0 || ctx.Err() == context.DeadlineExceeded { // it had its time
		err = nil
	}
	return sortedNames(found), err
}

// srcSubdomains asks every tool of nameTools that is installed, at the same time (Jason runs bbot beside subfinder: each
// has sources the other lacks).
func (t *Tools) srcSubdomains(ctx context.Context, m *recon.Map, q string) answer {
	got, errs := make([][]string, len(nameTools)), make([]error, len(nameTools))
	var wg sync.WaitGroup
	for i, x := range nameTools {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i], errs[i] = t.listNames(ctx, x.name, x.args, q)
		}()
	}
	wg.Wait()
	by := map[string][]string{}
	var counts, absent, broken []string
	for i, x := range nameTools {
		switch {
		case errors.Is(errs[i], exec.ErrNotFound):
			absent = append(absent, x.name)
			continue
		case errs[i] != nil:
			broken = append(broken, x.name)
			continue
		}
		for _, n := range got[i] {
			by[n] = append(by[n], x.name)
		}
	}
	for i, x := range nameTools {
		if errs[i] == nil {
			alone := 0
			for _, n := range got[i] {
				if len(by[n]) == 1 {
					alone++
				}
			}
			counts = append(counts, fmt.Sprintf("%s %d (%d only there)", x.name, len(got[i]), alone))
		}
	}
	missing := ""
	if len(absent) > 0 {
		missing += "\n(not installed, so names are missing: " + strings.Join(absent, ", ") + ". The user can install them with /install-tools)"
	}
	if len(broken) > 0 {
		missing += "\n(did not run through: " + strings.Join(broken, ", ") + ")"
	}
	if ks := subfinderLacks(); len(ks) > 0 {
		missing += "\n(subfinder has no key for " + strings.Join(ks, ", ") + ", so names are missing. The user can add free ones)"
	}
	artifactDir, artifactErr := t.saveSubdomainArtifacts(q, got, errs)
	artifactNote := ""
	if artifactErr != nil {
		artifactNote = "\n(complete subdomain artifacts could not be saved: " + artifactErr.Error() + ")"
	} else if artifactDir != "" {
		artifactNote = "\nComplete per-source and merged subdomain lists saved in " + artifactDir
	}
	if len(counts) == 0 {
		return answer{status: "failed", text: "no tool for this ran. certs covers a part of it" + missing + artifactNote}
	}
	if len(by) == 0 {
		return answer{status: "empty", text: strings.Join(counts, ", ") + ": no subdomain of " + q + missing + artifactNote}
	}
	names := m.Rank(sortedNames(by)) // the map takes the first ones
	// The model sees the names most worth a look; the whole list lives in the
	// artifacts and the recon lists, so a 22k-name domain cannot flood context.
	shown := names
	if len(shown) > subdomainsShown {
		shown = shown[:subdomainsShown:subdomainsShown]
	}
	text := fmt.Sprintf("%d subdomains of %s: %s%s\n%s", len(by), q, strings.Join(counts, ", "), missing, strings.Join(shown, " "))
	if left := len(names) - len(shown); left > 0 {
		text += fmt.Sprintf("\n… and %d more: all of them are in ~/recon-names.txt and the artifact folder; ask recon_map or dns for the ones that matter", left)
	}
	text += artifactNote
	a := answer{status: "ok", text: text, facts: []recon.Fact{{To: q, Kind: "domain"}}}
	for _, n := range names {
		a.facts = append(a.facts, recon.Fact{From: q, Rel: "subdomain", To: n, Kind: "host"})
	}
	return a
}

// subfinderLacks: which of the three keys Jason calls most worth it are not set. Only names leave this function.
func subfinderLacks() (out []string) {
	dir, _ := os.UserConfigDir()
	b, err := os.ReadFile(filepath.Join(dir, "subfinder", "provider-config.yaml"))
	if err != nil {
		return nil
	}
	for _, k := range []string{"chaos", "github", "shodan"} {
		if regexp.MustCompile(`(?m)^` + k + `:\s*(\[\s*\])?\s*(\n[^\s-]|\z)`).Match(b) {
			out = append(out, k)
		}
	}
	return out
}

// srcPorts: what Shodan's own scans saw (Jason: smap), so the target sees nothing.
func (t *Tools) srcPorts(ctx context.Context, m *recon.Map, q string) answer {
	var ips, notes []string
	of := map[string]string{} // address -> the host asked about
	for _, w := range strings.Fields(q) {
		if p, err := netip.ParsePrefix(w); err == nil {
			n := 0
			for x := p.Addr(); p.Contains(x) && n < portsMost; x, n = x.Next(), n+1 {
				ips = append(ips, x.String())
			}
			if size := p.Addr().BitLen() - p.Bits(); size > 6 {
				notes = append(notes, fmt.Sprintf("only the first %d addresses of %s were looked up: ask for further parts, such as %s/26", portsMost, w, ips[len(ips)-1]))
			}
		} else if _, err := netip.ParseAddr(w); err == nil {
			ips = append(ips, w)
		} else {
			as := m.Linked(w, "address", false)
			if len(as) == 0 {
				notes = append(notes, w+" has no known address: look up its dns first")
			}
			for _, ip := range as {
				ips, of[ip] = append(ips, ip), w
			}
		}
	}
	if len(ips) == 0 {
		return answer{status: "failed", text: strings.Join(notes, "\n")}
	}
	ips = ips[:min(len(ips), portsMost)]
	type seen struct {
		Ports                 []int
		Hostnames, CPEs, Tags []string
		Vulns                 []string
		err                   error
		none                  bool
	}
	got := make([]seen, len(ips))
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			b, code, err := t.ask(ctx, "GET", "https://internetdb.shodan.io/"+ip, "")
			switch {
			case err != nil:
				got[i].err = err
			case code == 404:
				got[i].none = true
			case code != 200:
				got[i].err = fmt.Errorf("HTTP %d", code)
			default:
				got[i].err = json.Unmarshal(b, &got[i])
			}
		}(i, ip)
	}
	wg.Wait()
	var a answer
	var lines []string
	none, bad := 0, 0
	for i, ip := range ips {
		g := got[i]
		if g.err != nil {
			bad++
			continue
		}
		if g.none || len(g.Ports) == 0 {
			none++
			continue
		}
		ports := strings.Trim(strings.ReplaceAll(fmt.Sprint(g.Ports), " ", ", "), "[]")
		l := ip
		if h := of[ip]; h != "" {
			l += " (" + h + ")"
		}
		l += ": ports " + ports
		if len(g.CPEs) > 0 {
			l += "; " + strings.Join(g.CPEs[:min(len(g.CPEs), 6)], " ")
		}
		if len(g.Vulns) > 0 {
			l += fmt.Sprintf("; %d CVEs by version alone, unchecked", len(g.Vulns))
		}
		if len(g.Hostnames) > 0 {
			l += "; names " + strings.Join(g.Hostnames[:min(len(g.Hostnames), 6)], " ")
		}
		lines = append(lines, l)
		a.facts = append(a.facts, recon.Fact{To: ip, Kind: "ip", Note: "Shodan saw ports " + ports})
		if h := of[ip]; h != "" {
			a.facts = append(a.facts, recon.Fact{To: h, Kind: kindOf(h), Note: "Shodan saw ports " + ports})
		}
		for _, n := range g.Hostnames { // at a hoster other names on the address are strangers
			if m.Ours(strings.ToLower(n)) || m.Holds(ip) {
				a.name(m, ip, "reverse name", n, "")
			}
		}
	}
	if none > 0 {
		lines = append(lines, fmt.Sprintf("%d addresses: Shodan knows nothing, which does not mean nothing runs there", none))
	}
	if bad > 0 {
		lines = append(lines, fmt.Sprintf("%d addresses: Shodan did not answer", bad))
	}
	a.status = "ok"
	if len(a.facts) == 0 {
		a.status = map[bool]string{true: "failed", false: "empty"}[bad == len(ips)]
	}
	a.text = strings.Join(append(lines, notes...), "\n")
	return a
}

var tenantRE = regexp.MustCompile(`/([0-9a-f]{8}-[0-9a-f-]{27})/`)

// srcTenant: the Microsoft tenant of a domain. Two domains in one tenant belong together. (Jason lists a tenant's
// domains with CheckMDI; Microsoft has stopped answering that.)
func (t *Tools) srcTenant(ctx context.Context, m *recon.Map, q string) answer {
	var c struct {
		Issuer string
		Error  string
	}
	b, code, err := t.ask(ctx, "GET", "https://login.microsoftonline.com/"+q+"/.well-known/openid-configuration", "")
	if err == nil && json.Unmarshal(b, &c) != nil {
		err = fmt.Errorf("HTTP %d", code)
	}
	if err != nil {
		return failed("Microsoft", err)
	}
	id := tenantRE.FindStringSubmatch(c.Issuer)
	if id == nil {
		if c.Error == "" {
			return failed("Microsoft", fmt.Errorf("HTTP %d", code))
		}
		return answer{status: "empty", text: q + " has no Microsoft tenant"}
	}
	var r struct{ FederationBrandName string }
	t.askJSON(ctx, &r, "GET", "https://login.microsoftonline.com/getuserrealm.srf?login=a@"+q+"&json=1", "") // only a nicer name
	a := answer{status: "ok", text: fmt.Sprintf("%s is in Microsoft tenant %s", q, id[1]), facts: []recon.Fact{{To: q, Kind: "domain"}, {From: q, Rel: "tenant", To: id[1], Kind: "tenant", Note: r.FederationBrandName}}}
	if r.FederationBrandName != "" {
		a.text += fmt.Sprintf(", which calls itself %q", r.FederationBrandName)
	}
	for _, d := range m.Linked(id[1], "tenant", true) {
		if d != q {
			a.text += "\nsame tenant as " + d
		}
	}
	for _, d := range m.Tenanted() {
		if d[0] != q && d[1] != id[1] {
			a.text += "\nnot the tenant of " + d[0] + ": this speaks against one owner, though a bought company may keep its own"
			break
		}
	}
	return a
}

var leakRE = regexp.MustCompile(`(?i)(^|/)(\.env[^/]*|\.npmrc|\.htpasswd|\.git-credentials|\.pypirc|\.netrc|id_[rd]sa|id_ed25519|[^/]*\.(pem|key|p12|pfx|jks|ovpn|kdbx|tfstate)|credentials|secrets?\.[a-z]+|wp-config\.php)$`)

// srcGitHub: who else writes about a domain (Jason: developers' own repos, not the company's). What a file holds stays
// there: only its path and the host names in it come back, never a key.
func (t *Tools) srcGitHub(ctx context.Context, m *recon.Map, q string) answer {
	repo := ""
	term := q
	if repoRE.MatchString(q) {
		repo, term = q, m.Target
		for _, d := range m.Linked(q, "mentions", false) {
			if m.Ours(d) {
				term = d
			}
		}
	}
	token := cmp.Or(os.Getenv("GITHUB_TOKEN"), os.Getenv("GH_TOKEN"))
	if token == "" {
		l := "https://github.com/search?type=code&q=" + url.QueryEscape(`"`+term+`"`)
		return answer{status: "failed", text: "GitHub's code search needs a token (GITHUB_TOKEN, no rights needed). Without one the user can open these:\n" +
			l + "\n" + l + "+password\n" + l + "+path%3A.npmrc\n" + l + "+NOT+is%3Afork+jenkins\nThe interesting repos are developers' own, not the company's"}
	}
	hdr := []string{"Authorization", "Bearer " + token, "Accept", "application/vnd.github.text-match+json"}
	query := `"` + term + `"`
	if repo != "" {
		query += " repo:" + repo
	}
	var r struct {
		Total int `json:"total_count"`
		Items []struct {
			Path string
			URL  string `json:"url"`
			Repo struct {
				Full  string `json:"full_name"`
				Fork  bool
				Owner struct{ Type string }
			} `json:"repository"`
			Matches []struct{ Fragment string } `json:"text_matches"`
		}
	}
	if err := t.askJSON(ctx, &r, "GET", "https://api.github.com/search/code?per_page=50&q="+url.QueryEscape(query), "", hdr...); err != nil {
		return failed("GitHub", err)
	}
	if len(r.Items) == 0 {
		return answer{status: "empty", text: "no public code on GitHub names " + term}
	}
	a := answer{status: "ok"}
	var lines []string
	others := map[string]bool{}
	for i, it := range r.Items {
		who := map[bool]string{true: "personal", false: "company"}[it.Repo.Owner.Type == "User"]
		text := ""
		for _, x := range it.Matches {
			text += x.Fragment + "\n"
		}
		if repo != "" && i < 3 && strings.HasPrefix(it.URL, "https://api.github.com/repos/") { // the whole file names more
			if b, code, err := t.ask(ctx, "GET", it.URL, "", "Authorization", "Bearer "+token, "Accept", "application/vnd.github.raw+json"); err == nil && code == 200 {
				text = string(b[:min(len(b), 1<<20)])
			}
		}
		a.facts = append(a.facts, recon.Fact{To: it.Repo.Full, Kind: "repo", Note: who + " repo"},
			recon.Fact{From: it.Repo.Full, Rel: "mentions", To: term, Kind: kindOf(term)})
		l := it.Repo.Full + " (" + who + ") " + it.Path
		if leakRE.MatchString(it.Path) {
			l += " [a kind of file that holds secrets: the user should look]"
			a.facts = append(a.facts, recon.Fact{To: it.Repo.Full, Kind: "repo", Note: "has " + it.Path})
		}
		var ns []string
		for _, n := range recon.Names(text) {
			x := recon.Apex(n)
			if n == term || recon.Provider(x) || len(ns) >= 40 {
				continue
			}
			if ns = append(ns, n); m.Ours(x) {
				a.name(m, it.Repo.Full, "mentions", n, "")
			} else if (repo != "" || recon.Alike(x, m.Target)) && len(others) < 25 {
				others[x] = true
				a.name(m, it.Repo.Full, "mentions", n, "")
			}
		}
		if len(ns) > 0 {
			l += ": names " + strings.Join(ns, " ")
		}
		if len(lines) < 30 {
			lines = append(lines, l)
		}
	}
	a.text = fmt.Sprintf("%d files name %s:\n%s", r.Total, term, strings.Join(lines, "\n"))
	return a
}
