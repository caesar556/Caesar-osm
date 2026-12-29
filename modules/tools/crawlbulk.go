package tools

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"caesar-osm/modules/execution"
	"caesar-osm/modules/recon"
	"caesar-osm/modules/scope"
)

// Bulk crawling: when the investigation's live, in-scope hosts are too many for
// one browser crawl per app, katana walks them all in one jailed run. Scope is
// checked per host before katana starts and again by the sandbox while it runs;
// the model sees only counts and the stand-out endpoints, and the whole
// endpoint list lands in an artifact file, so the context cannot flood.

// bulkTargets turns the crawl tool's targets argument into absolute URLs:
// either a list file (~/recon-targets.txt by convention) or hosts and URLs with
// spaces or newlines between. Only scope-checked, not-stopped, in-batch-unique
// targets come back, with a note for everything left out.
func (t *Tools) bulkTargets(targets string) (urls []string, skipped, stoppedCount int, err error) {
	var lines []string
	if p := bulkTargetsFile(targets, t.Box.Home); p != "" {
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil, 0, 0, fmt.Errorf("read the targets file %s: %w", p, rerr)
		}
		lines = strings.Split(strings.ReplaceAll(string(b), "\r", ""), "\n")
	} else {
		lines = strings.Fields(targets)
	}
	sc := t.Policy().Scope()
	seen := map[string]bool{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if !strings.Contains(l, "://") {
			l = "https://" + l
		}
		u, perr := url.Parse(l)
		if perr != nil || u.Host == "" || u.User != nil {
			skipped++
			continue
		}
		if u.Path == "" {
			l += "/"
		}
		if sc.CheckURL(l) != nil {
			skipped++
			continue
		}
		if t.stopped(l) {
			stoppedCount++
			continue
		}
		if seen[l] {
			continue
		}
		seen[l] = true
		urls = append(urls, l)
	}
	return urls, skipped, stoppedCount, nil
}

// bulkTargetsFile resolves a targets argument that names a file: an absolute
// path, ~/name under the jail's home, or a bare name looked up there.
func bulkTargetsFile(targets string, home string) string {
	f := strings.TrimSpace(targets)
	if !strings.Contains(f, "\n") && !strings.Contains(f, " ") && strings.HasSuffix(strings.ToLower(f), ".txt") {
		switch {
		case strings.HasPrefix(f, "~/"):
			return filepath.Join(home, strings.TrimPrefix(f, "~"))
		case filepath.IsAbs(f):
			return f
		default:
			return filepath.Join(home, f)
		}
	}
	return ""
}

// bulkRank scores an endpoint by its shape: parameters first, then the words
// that mark a surface worth a look.
func bulkRank(endpoint string) int {
	n := 0
	if strings.Contains(endpoint, "?") || strings.Contains(endpoint, "=") {
		n += 2
	}
	for _, w := range []string{"login", "signin", "admin", "api", "upload", "config", "user", "account", "debug", "graphql", "rest"} {
		if strings.Contains(strings.ToLower(endpoint), w) {
			n++
			break
		}
	}
	return n
}

func (t *Tools) crawlBulk(ctx context.Context, name, targets string) Result {
	in := "bulk crawl of " + strings.TrimSpace(targets) + " as " + name + " (katana)"
	if _, err := lookKatana(); err != nil {
		return t.refuse(in, err.Error())
	}
	urls, skipped, stoppedCount, err := t.bulkTargets(targets)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	if len(urls) == 0 {
		return Result{Input: in, Out: fmt.Sprintf(
			"no in-scope target to crawl (skipped %d out of scope or unusable, %d stopped by the target)", skipped, stoppedCount)}
	}
	if len(urls) > crawlMost {
		urls = urls[:crawlMost]
	}
	if r, ok := t.allowed(ctx, "crawl", fmt.Sprintf("%s: %d hosts (of %d given)", in, len(urls), len(urls)+skipped)); !ok {
		return r
	}
	start := time.Now()
	box := t.box()
	listPath := ""
	if err := box.place("katana-targets.txt", strings.Join(urls, "\n")+"\n"); err == nil {
		listPath = filepath.Join(box.Home, "katana-targets.txt")
	}
	rate := bulkRate
	if t.Extra != nil && t.Extra.Rate > 0 {
		rate = t.Extra.Rate
	}
	box.Timeout = bulkCrawlSeconds
	job := t.executeBox(ctx, box, "crawl", in, func(sc scope.Scope) error {
		for _, u := range urls {
			if err := sc.CheckURL(u); err != nil {
				return fmt.Errorf("%w (%s)", err, u)
			}
		}
		return nil
	}, bulkKatanaArgv(listPath, urls, rate)...)
	if job.State == execution.Blocked {
		return t.scopeBlocked(in, fmt.Errorf("%s", job.Blocked))
	}
	out := job.FullOutput
	if job.State == execution.Cancelled {
		return Result{Input: in, Blocked: job.Error, Out: "(not run: " + job.Error + ")"}
	}
	return t.bulkAnswer(in, urls, out, skipped, stoppedCount, job.ExitCode, time.Since(start), job.TimedOut)
}

// bulkKatanaArgv builds katana's command line: the target list, a bounded depth
// and rate, field scope pinned to each starting host so the crawl never leaves
// it, and silent output so only endpoints print.
func bulkKatanaArgv(listPath string, urls []string, rate int) []string {
	argv := []string{"katana", "-silent", "-d", "2", "-rl", fmt.Sprint(rate), "-timeout", "10", "-retries", "1", "-fs", "fqdn"}
	if listPath != "" {
		return append(argv, "-list", listPath)
	}
	return append(argv, urls...)
}

func lookKatana() (string, error) {
	if p, err := exec.LookPath("katana"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("katana is not installed: the user can install it with /install-tools katana")
}

// bulkAnswer turns katana's endpoint lines into the model-visible report, the
// recon map facts and the run-dir artifact. The model never sees the raw list.
func (t *Tools) bulkAnswer(in string, urls []string, out string, skipped, stoppedCount, code int, took time.Duration, timedOut bool) Result {
	hosts := map[string][]string{}
	for _, l := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || !strings.Contains(l, "://") {
			continue
		}
		if u, err := url.Parse(l); err == nil && u.Host != "" {
			hosts[strings.ToLower(u.Host)] = append(hosts[strings.ToLower(u.Host)], l)
		}
	}
	artifact := ""
	if t.Extra != nil && strings.TrimSpace(t.Extra.RunDir) != "" {
		dir := filepath.Join(t.Extra.RunDir, "recon-data", "crawl")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			p := filepath.Join(dir, "katana-endpoints.txt")
			if err := os.WriteFile(p, []byte(strings.Join(flattenEndpoints(hosts), "\n")+"\n"), 0o600); err == nil {
				artifact = p
			}
		}
	}
	facts := []recon.Fact{}
	for host, eps := range hosts {
		facts = append(facts, recon.Fact{To: host, Kind: "host", Note: fmt.Sprintf("bulk crawl saw %d endpoints", len(eps))})
	}
	answer := t.bulkReport(urls, hosts, skipped, stoppedCount, code, timedOut, artifact, len(out))
	if t.Extra != nil && t.Extra.Recon != nil {
		t.scopeRecon()
		t.Extra.Recon.Record("crawl", in, "katana", "ok", cutBulk(out), facts)
		t.Extra.Recon.Save()
	}
	return Result{Out: t.Box.Limit(t.maskLogins(answer), 0), Input: in, Ran: true, Exit: code, Took: took, TimedOut: timedOut}
}

func cutBulk(s string) string {
	if r := []rune(s); len(r) > 3000 {
		return string(r[:3000])
	}
	return s
}

func flattenEndpoints(hosts map[string][]string) []string {
	var out []string
	for _, eps := range hosts {
		out = append(out, eps...)
	}
	sort.Strings(out)
	return out
}

// bulkReport renders the bounded summary: per-host counts first, then the
// stand-out endpoints ranked by their shape, then where the whole list lives.
func (t *Tools) bulkReport(urls []string, hosts map[string][]string, skipped, stoppedCount, code int, timedOut bool, artifact string, rawLen int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Bulk crawl of %d hosts (skipped %d out of scope, %d stopped): %d hosts answered with endpoints",
		len(urls), skipped, stoppedCount, len(hosts))
	if timedOut {
		b.WriteString("; the crawl reached its time cap, so later hosts may be missing")
	}
	if code != 0 && len(hosts) == 0 {
		b.WriteString(fmt.Sprintf("; katana exited %d", code))
	}
	type hc struct {
		host string
		n    int
	}
	var counts []hc
	for h, eps := range hosts {
		counts = append(counts, hc{h, len(eps)})
	}
	sort.Slice(counts, func(i, j int) bool {
		if counts[i].n != counts[j].n {
			return counts[i].n > counts[j].n
		}
		return counts[i].host < counts[j].host
	})
	if len(counts) > 20 {
		counts = counts[:20]
	}
	for _, c := range counts {
		fmt.Fprintf(&b, "\n  %s: %d endpoints", c.host, c.n)
	}
	if len(hosts) > 20 {
		fmt.Fprintf(&b, "\n  and %d more hosts", len(hosts)-20)
	}
	var eps []string
	for _, e := range flattenEndpoints(hosts) {
		eps = append(eps, e)
	}
	sort.SliceStable(eps, func(i, j int) bool { return bulkRank(eps[i]) > bulkRank(eps[j]) })
	if len(eps) > 40 {
		eps = eps[:40]
	}
	if len(eps) > 0 {
		b.WriteString("\nEndpoints worth a look first (parameters, logins, APIs):")
		for _, e := range eps {
			b.WriteString("\n  " + e)
		}
	}
	if artifact != "" {
		fmt.Fprintf(&b, "\nEvery endpoint katana found is in %s (%d bytes of raw output)", artifact, rawLen)
	} else {
		b.WriteString("\nThe complete endpoint list could not be saved; ask again per host if you need the whole of one app")
	}
	b.WriteString("\nA bulk crawl reads pages only: forms and what scripts ask for still need the browser crawl (url) on the app that matters")
	return b.String()
}
