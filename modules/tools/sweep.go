package tools

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"caesar-osm/modules/evidence"
)

// Fewer, smaller steps for a hunt: one request_as call asks as every account and over a range of ids, a page's scripts
// are read for API addresses, and answers lose the headers that never matter.

const (
	everyone  = "all" // request_as: every account and anonymous
	maxSweep  = 30    // ids in one range
	atOnce    = 4     // requests at a time
	maxProofs = 6     // replayed per call
	maxPieces = 60    // scripts read because another names them, per page
	sample    = 1200  // chars shown of each different answer
)

// SameForAll notes ids that all got one and the same answer: whatever the server does there, it isn't looking up that id.
const SameForAll = "the same answer for each of these ids"

var (
	rangeRE  = regexp.MustCompile(`\{(\d{1,15})-(\d{1,15})\}`)
	scriptRE = regexp.MustCompile("(?i)<script[^>]+src=[\"']?([^\"' >]+)|<link[^>]+href=[\"']?([^\"' >]+\\.m?js)[\"' >]|import\\([\"'`]([^\"'`]+\\.m?js)[\"'`]\\)")
	importRE = regexp.MustCompile("[\"'`](\\.{0,2}/?[\\w./@-]+\\.m?js)[\"'`]") // a script naming another: the pieces an app is split into
	prefixRE = regexp.MustCompile("[\"'`](/?[A-Za-z][\\w-]{2,}/)[\"'`]")
	paramRE  = regexp.MustCompile("[?&]([A-Za-z][\\w-]{1,30})=[\"'`$]") // "?report_id=" + id
	inlineRE = regexp.MustCompile(`base64,[A-Za-z0-9+/=]+`)             // pictures: random text full of slashes
	// a path in a page, a script or an answer; only those with an api-like part count
	pathRE  = regexp.MustCompile(`(?:https?://[\w.:-]+)?/?[A-Za-z_][\w-]*(?:/(?:[\w.-]|\$?\{[\w.]+\}|<\w+>|:\w+)+)+`)
	apiRE   = regexp.MustCompile(`(?i)(^|/)(api|rest|graphql|v\d+|functions|firestore|identitytoolkit)(/|$)|\.workers\.dev|\.firebaseio\.com|\.cloudfunctions\.net|\.appspot\.com`)
	// fetch/axios calls name endpoints even when they have no api-like prefix.
	callPathRE = regexp.MustCompile("(?i)\\b(?:fetch|axios\\.(?:get|post|put|patch|delete))\\s*\\(\\s*[\"'`](/[^\"'\\s`]{1,160})[\"'`]")
	assetRE = regexp.MustCompile(`(?i)\.(js|css|map|png|jpe?g|svg|gif|ico|woff2?|html?|py|txt|md)$`)
	// headers that say nothing about the app
	dullRE = regexp.MustCompile(`(?i)^(date|connection|keep-alive|transfer-encoding|content-length|vary|etag|age|expires|pragma|cache-control|accept-ranges|last-modified|strict-transport-security|referrer-policy|permissions-policy|x-frame-options|x-content-type-options|x-xss-protection|x-dns-prefetch-control|x-download-options|x-permitted-cross-domain-policies|cross-origin-\S+|origin-agent-cluster|feature-policy|x-recruiting):`)
)

// APIPaths: the API-like addresses in s, as written, each once.
func APIPaths(s string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range pathRE.FindAllString(s, -1) {
		if !seen[p] && apiRE.MatchString(p) && !assetRE.MatchString(p) {
			seen[p], out = true, append(out, p)
		}
	}
	for _, m := range callPathRE.FindAllStringSubmatch(s, -1) {
		p := m[1]
		if !seen[p] && !assetRE.MatchString(p) {
			seen[p], out = true, append(out, p)
		}
	}
	return out
}

// brief drops a response's dull headers.
func brief(out string) string {
	if !strings.HasPrefix(out, "HTTP/") {
		return out
	}
	head, body, ok := strings.Cut(strings.ReplaceAll(out[:min(len(out), 16<<10)], "\r\n", "\n"), "\n\n")
	if !ok {
		body = ""
	}
	if len(out) > 16<<10 {
		body += out[16<<10:]
	}
	ls := slices.DeleteFunc(strings.Split(head, "\n"), dullRE.MatchString)
	return strings.TrimSpace(strings.Join(ls, "\n") + "\n\n" + body)
}

func bodyOf(out string) string {
	_, b, ok := strings.Cut(out, "\r\n\r\n")
	if !ok {
		_, b, _ = strings.Cut(out, "\n\n")
	}
	return b
}

// Common in a URL stands for each of commonPaths: lists apps have for staff and often don't link.
const Common = "{common}"

var commonPaths = strings.Fields(`users users/all users/list accounts accounts/all customers customers/all members profiles
	admin admin/users admin/users/all admin/accounts admin/orders admin/logs admin/stats management management/users
	management/users/all management/orders manage/users internal/users staff/users orders/all export logs debug config`)

var underID = regexp.MustCompile(`/\d+/`)

// expand: the URLs of one {1-20} range or of {common}; the URL itself without one.
func expand(rawURL string) ([]string, error) {
	if before, after, ok := strings.Cut(rawURL, Common); ok {
		if rangeRE.MatchString(rawURL) || !strings.HasSuffix(before, "/") || after != "" || underID.MatchString(before) {
			return nil, fmt.Errorf("%s goes at the end of an API's root, as /api/%s, not under one object or with a range", Common, Common)
		}
		var us []string
		for _, p := range commonPaths {
			us = append(us, before+p)
		}
		return us, nil
	}
	m := rangeRE.FindStringSubmatchIndex(rawURL)
	if m == nil {
		return []string{rawURL}, nil
	}
	from, _ := strconv.Atoi(rawURL[m[2]:m[3]])
	to, _ := strconv.Atoi(rawURL[m[4]:m[5]])
	if to < from || to-from >= maxSweep {
		return nil, fmt.Errorf("a range goes up, over at most %d ids", maxSweep)
	}
	var us []string
	for i := from; i <= to; i++ {
		us = append(us, rawURL[:m[0]]+strconv.Itoa(i)+rawURL[m[1]:])
	}
	return us, nil
}

// sweeps: this request_as call is one for sweep.
func (t *Tools) sweeps(name, rawURL string) bool {
	_, own := t.Extra.Accounts[everyone] // an account that has the name
	return name == everyone && !own || rangeRE.MatchString(rawURL) || strings.Contains(rawURL, Common)
}

// sweep GETs every URL of a range as every account asked for, says who got what and whose data it holds, and proves the
// leaks. A line per URL: "URL  alice 200, bob 403; ...", which the hunt's log is read back from.
func (t *Tools) sweep(ctx context.Context, name, method, rawURL, body string) Result {
	in := method + " " + rawURL + " as " + name
	refuse := func(why string) Result { return Result{Input: in, Out: "(not run: " + why + ")"} }
	if method != "GET" || body != "" {
		return refuse("account all and a {1-20} range are for GET without a body")
	}
	if t.Extra.Look && len(t.accountNames()) == 0 && rangeRE.MatchString(rawURL) { // without own accounts every record found is a stranger's
		return refuse("a read-only hunt never walks through ids: they are other people's records. Send one that can't exist, such as OSM-NOT-REAL-0")
	}
	urls, err := expand(rawURL)
	if err != nil {
		return refuse(err.Error())
	}
	names := []string{name}
	if _, own := t.Extra.Accounts[everyone]; name == everyone && !own {
		names = append(t.accountNames(), anonymous)
	}
	who := make([]Account, len(names))
	for _, u := range urls { // each one: a range may sit in the host
		for i, n := range names {
			if who[i], err = t.login(n, u); err != nil {
				return Result{Input: in, Blocked: err.Error(), Out: "(not run: " + err.Error() + ")"}
			}
		}
	}
	again := len(urls) > 1
	for _, u := range urls {
		for _, n := range names {
			again = again && t.asked[n+" "+u]
		}
	}
	if again {
		return refuse("you asked for exactly these as " + strings.Join(names, ", ") + " before and nothing was changed since: the answers are the same. Go on with another address, or finish")
	}
	shape, lo, hi := "", 0, 0
	if m := rangeRE.FindStringSubmatchIndex(rawURL); m != nil {
		shape = rawURL[:m[0]] + "{}" + rawURL[m[1]:]
		lo, _ = strconv.Atoi(rawURL[m[2]:m[3]])
		hi, _ = strconv.Atoi(rawURL[m[4]:m[5]])
		if w := t.walk[shape]; w[1] >= 2 && lo == w[0]+1 {
			return refuse(fmt.Sprintf("the last %d ranges here found nothing, so going on up won't either. Use ids near ones you have seen in answers, or go on with another address", w[1]))
		}
	}
	if r, ok := t.allowed(ctx, "request_as", in); !ok {
		return r
	}
	headOnly := t.Extra.Look && len(t.accountNames()) == 0 && strings.Contains(rawURL, Common)
	if headOnly { // an open staff list would send every stranger's record: its headers show that it's open
		method = "HEAD"
	}
	start := time.Now()
	outs := make([][]string, len(urls))
	slots, leak := make(chan struct{}, atOnce), atomic.Int32{} // leak: the address whose answer ends the range
	leak.Store(int32(len(urls)))
	if t.Extra.OneBug { // one at a time, and no more of other people's records than show the bug
		slots = make(chan struct{}, 1)
	}
	var wg sync.WaitGroup
	for i, u := range urls {
		outs[i] = make([]string, len(names))
		for j := range names {
			wg.Add(1)
			slots <- struct{}{}
			go func(i, j int, u string) {
				defer func() { <-slots; wg.Done() }()
				if t.stopped(u) || i > int(leak.Load()) {
					return
				}
				outs[i][j], _ = t.fetch(ctx, who[j], method, u, "")
				for _, owner := range t.accountNames() {
					if t.Extra.OneBug && owner != names[j] && leaked(t.usable(t.Extra.Accounts[owner], u), outs[i][j]) != "" {
						leak.Store(int32(i))
					}
				}
			}(i, j, u)
		}
	}
	wg.Wait()
	cut := ""
	for i, u := range urls { // stopped half-way: what wasn't asked must not read as asked
		if (t.stopped(u) || i > int(leak.Load())) && slices.Contains(outs[i], "") {
			cut = fmt.Sprintf("\n(%d of %d addresses were not requested: osm stopped)", len(urls)-i, len(urls))
			if urls, outs = urls[:i], outs[:i]; i == 0 {
				return Result{Input: in, Out: strings.TrimSpace(cut), Took: time.Since(start)}
			}
			break
		}
	}
	for _, u := range urls {
		for _, n := range names {
			if t.asked == nil {
				t.asked = map[string]bool{}
			}
			t.asked[n+" "+u] = true
		}
	}

	if shape != "" {
		if t.walk == nil {
			t.walk = map[string][2]int{}
		}
		empty := !slices.ContainsFunc(outs, func(o []string) bool {
			return slices.ContainsFunc(o, func(s string) bool { return strings.HasPrefix(status(s), "2") })
		})
		if n := t.walk[shape][1]; empty {
			t.walk[shape] = [2]int{hi, n + 1}
		} else {
			delete(t.walk, shape)
		}
	}

	res := Result{Input: in, Ran: true}
	var lines, samples []string
	last, from := "", 0 // ids in a row where nobody got anything, or all got the same: one line
	var proofs strings.Builder
	shown, proved := map[string]bool{}, 0
	for i, u := range urls {
		var st, notes []string
		first := map[string]string{} // answer -> who got it first
		for j, n := range names {
			out := outs[i][j]
			code := status(out)
			if code == "" {
				code = "000" // no answer
			}
			st = append(st, n+" "+code)
			b := bodyOf(out)
			if code[0] == '2' && b != "" {
				if f, same := first[b]; same {
					notes = append(notes, n+" gets the same as "+f)
				} else {
					first[b] = n
				}
			}
			for _, owner := range t.accountNames() {
				if leaked(t.usable(t.Extra.Accounts[owner], u), out) != "" {
					notes = append(notes, n+" sees "+owner+"'s private data")
				}
			}
			// every different answer for one URL; for a range one object is enough to know its fields
			if !shown[b] && (len(urls) == 1 || len(shown) == 0 && code[0] == '2') {
				shown[b] = true
				s := []rune(brief(out))
				text := string(s[:min(len(s), sample)])
				if len(s) > sample {
					text += fmt.Sprintf("… [%d more chars: request it as %s alone]", len(s)-sample, n)
				}
				samples = append(samples, "--- as "+n+": "+u+"\n"+text)
			}
			if p := (*Result)(nil); proved < maxProofs && !t.stopped(u) {
				if p = t.spot(ctx, n, u, out); p != nil {
					proved++
					proofs.WriteString("\n\n[osm] checked:\n" + p.Out)
					res.Also = append(res.Also, p.Verdict)
				}
			}
		}
		all := strings.Join(st, ", ")
		if m := rangeRE.FindStringSubmatchIndex(rawURL); m != nil {
			lo, _ := strconv.Atoi(rawURL[m[2]:m[3]])
			now := all
			if strings.Contains(all, " 2") {
				for _, out := range outs[i] {
					now += "\x00" + bodyOf(out)
				}
			}
			if now != last {
				last, from = now, lo+i
			} else {
				lines = lines[:len(lines)-1]
				u = fmt.Sprintf("%s{%d-%d}%s", rawURL[:m[0]], from, lo+i, rawURL[m[1]:])
				if now != all {
					notes = append([]string{SameForAll}, notes...)
				}
			}
		}
		l := u + "  " + all
		if len(notes) > 0 {
			l += "; " + strings.Join(notes, "; ")
		}
		lines = append(lines, l)
	}
	if strings.Contains(rawURL, Common) {
		lines = foldCommon(urls, outs, lines)
	}
	res.Also = slices.DeleteFunc(res.Also, func(v *evidence.Verdict) bool { return v == nil })
	if headOnly {
		cut += "\n(only headers were asked for: a 200 with JSON may be an open list. Report it, and read no more than one record, with limit=1 or the like if the API has that)"
	}
	res.Out = strings.Join(lines, "\n") + cut + "\n\n" + strings.Join(samples, "\n\n") + proofs.String()
	if len(urls) == 1 {
		for _, out := range outs[0] {
			res.Out += t.scripts(ctx, rawURL, out)
		}
	}
	res.Took = time.Since(start)
	return res
}

// sizeRE tells answers without a body (HEAD) apart.
var sizeRE = regexp.MustCompile(`(?im)^content-(length|type):[^\r\n]*`)

// foldCommon: guesses that nobody got, or that got the page this app gives for any address, are one line.
func foldCommon(urls []string, outs [][]string, lines []string) []string {
	n := map[string]int{}
	key := func(i int) string {
		k, ok := "", false
		for _, o := range outs[i] {
			ok = ok || strings.HasPrefix(status(o), "2")
		}
		for _, o := range outs[i] {
			if k += status(o) + " "; ok {
				k += bodyOf(o) + strings.Join(sizeRE.FindAllString(o, -1), " ") + "\x00"
			}
		}
		return k
	}
	for i := range urls {
		n[key(i)]++
	}
	var out []string
	rest := 0
	for i := range urls {
		if n[key(i)] > 3 {
			rest++
			continue
		}
		out = append(out, lines[i])
	}
	if rest > 0 {
		out = append(out, fmt.Sprintf("(%d other common addresses: nothing there)", rest))
	}
	return out
}
