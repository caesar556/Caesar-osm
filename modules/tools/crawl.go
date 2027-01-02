package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"caesar-osm/modules/execution"
	"caesar-osm/modules/scope"
)

// crawl opens an app in a real browser: its scripts then ask for the addresses that no page or script names in full.

const (
	crawlPages   = 15
	crawlSeconds = 90
	// crawlCallsShown bounds the request log inside one browser crawl's answer.
	crawlCallsShown = 40
)

// verb: a link that says it changes something, whatever its address: "Delete", "Log out".
const verb = `(?i)^\W*` + drasticWord + `\b`

// crawlMost bounds what a bulk crawl takes on: hosts per katana run.
const crawlMost = 200

// bulkCrawlSeconds bounds one bulk crawl run inside the sandbox.
const bulkCrawlSeconds = 8 * time.Minute

// bulkRate is katana's default requests-per-second when the program set none.
const bulkRate = 15

func crawlSchema(who string) []string {
	if _, err := Browser(); err != nil {
		// No Chromium in PATH: still offer a read-only static crawl so route
		// and JS-bundle discovery is not silently dropped from the schema.
		return []string{`{"type": "function", "function": {"name": "crawl", "description": "Static crawl fallback (Chrome/Chromium is not installed, so no real browser is available). Fetch the start HTML page as account (` + who + `), list its in-scope links, extract API/Worker/Cloud Function addresses and static JS findings from inline and linked scripts, and report cross-origin backends as scope expansion candidates. It only reads. Pass the full absolute http(s) start URL copied from the in-scope target; do not pass a relative path.", "parameters": {"type": "object", "properties": {"account": {"type": "string"}, "url": {"type": "string", "description": "Full absolute http(s) URL, including host and port; never a relative path"}}, "required": ["account", "url"]}}}`}
	}
	return []string{`{"type": "function", "function": {"name": "crawl", "description": "Open the app in a real browser, logged in as account (` + who + `), follow its links (up to ` + fmt.Sprint(crawlPages) + ` pages) and list every address its pages and scripts ask for, with forms. It only reads. Call it once early in a hunt, with the full absolute http(s) start URL copied from the in-scope target; do not pass a relative path. For a target with many in-scope hosts, pass targets instead: a bulk crawl (katana) of the whole list at once, endpoints summarized and saved to a file, one call instead of one crawl per host.", "parameters": {"type": "object", "properties": {"account": {"type": "string"}, "url": {"type": "string", "description": "Full absolute http(s) URL, including host and port; never a relative path"}, "targets": {"type": "string", "description": "Bulk mode: a list file such as ~/recon-targets.txt, or hosts and full URLs with spaces between. Only in-scope hosts are crawled; leave url empty"}}, "required": ["account"]}}}`}
}

var hrefRE = regexp.MustCompile(`(?i)<a[^>]+href=["']?([^"' >#]+)`)

// crawlStatic is the non-browser fallback when Chromium is unavailable: it
// reads the start page, lists its links, and runs the same script/API/static JS
// analysis the browser crawl would trigger. It never requests out-of-scope URLs.
func (t *Tools) crawlStatic(ctx context.Context, name, rawURL string, browserErr error) Result {
	in := "GET " + rawURL + " as " + name + ", static crawl (no browser)"
	a, err := t.login(name, rawURL)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	if r, ok := t.allowed(ctx, "crawl", in); !ok {
		return r
	}
	start := time.Now()
	page, code := t.fetch(ctx, a, "GET", rawURL, "")
	if code != 0 || !strings.HasPrefix(status(page), "2") {
		return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start),
			Out: "Static crawl fallback (" + browserErr.Error() + "): the start page did not answer: " + t.Box.Limit(page, 0)}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Static crawl fallback (%v): no real browser is installed; read the start page and its scripts instead.\n", browserErr)
	b.WriteString("Start page: " + rawURL + " HTTP " + status(page) + "\n")
	base, err := url.Parse(rawURL)
	var links []string
	if err == nil {
		for _, m := range hrefRE.FindAllStringSubmatch(bodyOf(page), -1) {
			u, perr := base.Parse(m[1])
			if perr != nil || strings.HasPrefix(u.String(), "data:") || strings.HasPrefix(u.String(), "javascript:") {
				continue
			}
			links = uniqueLimited(links, u.String(), 40)
		}
	}
	for _, l := range links {
		if t.CurrentScope().CheckURL(l) == nil {
			b.WriteString("  link (in scope): " + l + "\n")
		} else {
			b.WriteString("  link (out of scope, not requested): " + l + "\n")
		}
	}
	b.WriteString(t.scripts(ctx, rawURL, page))
	return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start), Out: t.Box.Limit(b.String(), 0)}
}

// crawlOpts: what browser.py needs to open pages and only read.
func (t *Tools) crawlOpts(box Box, pages, seconds int) map[string]any {
	program, _ := browserLogin(t.Extra.Headers)
	acts := drasticRE.String()
	if re := t.described(); re != nil {
		acts += "|" + re.String()
	}
	every := 0.0
	if box.Rate > 0 {
		every = 1 / float64(box.Rate)
	}
	return map[string]any{"pages": pages, "seconds": seconds, "every": every, "program": program, "acts": acts, "verb": verb,
		"path": pathRE.String(), "api": apiRE.String(), "asset": assetRE.String()}
}

func (t *Tools) crawl(ctx context.Context, name, rawURL, targets string) Result {
	if strings.TrimSpace(targets) != "" {
		return t.crawlBulk(ctx, name, targets)
	}
	rawURL = tidy.Replace(rawURL)
	in := "GET " + rawURL + " as " + name + ", and the pages it links to, in a browser"
	a, err := t.login(name, rawURL)
	if err != nil {
		return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
	}
	chrome, err := Browser()
	if err != nil {
		return t.crawlStatic(ctx, name, rawURL, err)
	}
	if r, ok := t.allowed(ctx, "crawl", in); !ok {
		return r
	}
	start := time.Now()
	// The pre-fetch only renews an expired login; an anonymous crawl would just
	// request the same page twice, once here and once in the browser.
	if len(a.Headers) > 0 {
		first, code := t.fetch(ctx, a, "GET", rawURL, "")
		if code != 0 {
			return Result{Input: in, Ran: true, Exit: code, Took: time.Since(start), Out: "the page didn't answer: " + t.Box.Limit(first, 0)}
		}
		if t.stopped(rawURL) {
			return Result{Input: in, Ran: true, Took: time.Since(start), Out: "the start page answered HTTP " + status(first)}
		}
		a, _ = t.current(a)
	}
	headers, cookies := browserLogin(a.Headers)
	_, more := browserLogin(t.Extra.Headers)
	box := t.box()
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	opts := js(t.crawlOpts(box, crawlPages, crawlSeconds))
	t.pace(ctx)
	box.Timeout = (crawlSeconds + 60) * time.Second
	job := t.executeBox(ctx, box, "crawl", in, func(sc scope.Scope) error { return sc.CheckURL(rawURL) },
		"python3", "-I", "-c", browserPy, chrome, rawURL, origin(rawURL), js(headers), js(append(more, cookies...)), opts)
	if job.State == execution.Blocked {
		return t.scopeBlocked(in, fmt.Errorf("%s", job.Blocked))
	}
	out, runErr := job.Output, job.Error
	var got struct {
		Pages, Left, API []string
		Calls            [][2]any
		Unsent, Forms    [][3]any
		Stop             string
	}
	_, line, ok := strings.Cut(out, "osm-crawl ")
	line, _, _ = strings.Cut(line, "\n")
	if !ok || json.Unmarshal([]byte(line), &got) != nil {
		return Result{Input: in, Ran: true, Exit: 1, Took: time.Since(start), Out: fmt.Sprintf("the browser failed (%v): %.300s", runErr, t.maskLogins(out))}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d pages opened, %d more linked. Addresses the app asked for:\n", len(got.Pages), len(got.Left))
	// The request log is the least decision-relevant part and the longest on a
	// real app: bound it, and put forms, API addresses and held-back requests
	// first so the output cap cannot cut them off.
	calls := got.Calls
	if len(calls) > crawlCallsShown {
		calls = calls[:crawlCallsShown:crawlCallsShown]
	}
	for _, c := range calls {
		u, st := fmt.Sprint(c[0]), fmt.Sprint(c[1])
		fmt.Fprintf(&b, "%s  %s %s\n", u, name, st)
		// the guard learns of refusals as if osm had sent these itself
		t.observe(ctx, a, "GET", u, "", "HTTP/1.1 "+st+"\n\n")
	}
	if left := len(got.Calls) - len(calls); left > 0 {
		fmt.Fprintf(&b, "… %d more requests asked for\n", left)
	}
	t.tooFast("HTTP/1.1 " + got.Stop + "\n\n")
	list := func(title string, l []string) {
		if len(l) > 60 {
			l = append(l[:60:60], fmt.Sprintf("… %d more", len(l)-60))
		}
		if len(l) > 0 {
			b.WriteString("\n" + title + ":\n" + strings.Join(l, "\n") + "\n")
		}
	}
	var forms, unsent []string
	for _, f := range got.Forms {
		forms = append(forms, fmt.Sprintf("%v %v %v", f[0], f[1], f[2]))
	}
	for _, u := range got.Unsent {
		unsent = append(unsent, strings.TrimSpace(fmt.Sprintf("%v %v %v", u[0], u[1], u[2])))
	}
	list("Forms", forms)
	list("API addresses in the scripts it loaded", got.API)
	list("Held back, as these may change something", unsent)
	list("Linked, not opened", got.Left)
	if got.Stop != "" {
		b.WriteString("\n(the crawl ended early: the target answered HTTP " + got.Stop + ")\n")
	}
	b.WriteString("\nNothing was clicked, so what only a button opens is missing. Test these with request_as.")
	text := b.String()
	if u, err := url.QueryUnescape(text); err == nil && t.maskLogins(u) != u { // a login in an address, encoded
		text = u
	}
	return Result{Out: t.Box.Limit(t.maskLogins(text), 0), Input: in, Ran: true, Took: time.Since(start)}
}
