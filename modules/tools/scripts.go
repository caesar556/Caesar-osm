package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// changesRE: a description or an operation's name that starts with such a word: "Creates and populates the database".
var changesRE = regexp.MustCompile(`(?i:^\W*` + drasticWord + `)(?:(?:s|es)?\b|_|[A-Z])`)

// spec lists the addresses in an OpenAPI or Swagger description, reads first; "" when out isn't one. acts: the paths
// whose GET changes something, by what is written about it.
func spec(out string) (text string, acts []string) {
	var d struct {
		OpenAPI, Swagger, BasePath string
		Paths                      map[string]map[string]json.RawMessage
	}
	if json.Unmarshal([]byte(bodyOf(out)), &d) != nil || d.OpenAPI+d.Swagger == "" || len(d.Paths) == 0 {
		return "", nil
	}
	var gets, others []string
	for p, ops := range d.Paths {
		for m, raw := range ops {
			var op struct {
				Summary, Description, OperationID string
				Parameters                        []struct {
					Name, In string
				}
			}
			json.Unmarshal(raw, &op) // "parameters" and "summary" stand beside the methods: skipped below
			q := ""
			for _, a := range op.Parameters {
				if a.In == "query" {
					q += map[bool]string{true: "?", false: "&"}[q == ""] + a.Name + "="
				}
			}
			switch m = strings.ToUpper(m); m {
			case "GET":
				full := strings.TrimSuffix(d.BasePath, "/") + p
				if len(full) > 1 && slices.ContainsFunc([]string{op.Summary, op.Description, op.OperationID[strings.LastIndex(op.OperationID, ".")+1:]}, changesRE.MatchString) {
					acts, others = append(acts, full), append(others, "GET "+full)
					continue
				}
				gets = append(gets, strings.TrimSuffix(d.BasePath, "/")+p+q)
			case "POST", "PUT", "PATCH", "DELETE":
				others = append(others, m+" "+strings.TrimSuffix(d.BasePath, "/")+p)
			}
		}
	}
	slices.Sort(gets)
	slices.Sort(others)
	list := func(l []string) string {
		if len(l) > 100 {
			l = append(l[:100], fmt.Sprintf("… %d more", len(l)-100))
		}
		return strings.Join(l, "\n")
	}
	return "\n\n[osm] Every address in this API description, so there is no need to parse it.\nGET:\n" + list(gets) + "\nThese change something:\n" + list(others), acts
}

// maxTopScripts bounds how many script tags on one page are fetched directly;
// imported chunks are still followed by pieces up to maxPieces.
const maxTopScripts = 24

// scripts lists the API addresses in an API description or in a page's scripts, each once per agent and fetched once per
// job; "" = nothing new.
func (t *Tools) scripts(ctx context.Context, pageURL, out string) string {
	if s, acts := spec(out); s != "" {
		t.learnActs(acts)
		if t.told[pageURL] {
			return ""
		}
		if t.told == nil {
			t.told = map[string]bool{}
		}
		t.told[pageURL] = true
		return s
	}
	page, err := url.Parse(pageURL)
	if err != nil || !strings.Contains(strings.ToLower(out[:min(len(out), 4096)]), "text/html") {
		return ""
	}
	var b, code strings.Builder // code: the page, inline scripts, and its fetched scripts
	code.WriteString(out)
	for _, m := range inlineScrRE.FindAllStringSubmatch(out, -1) {
		if strings.Contains(strings.ToLower(m[1]), "src=") {
			continue
		}
		code.WriteString("\n")
		code.WriteString(m[2])
	}
	n := 0
	for _, m := range scriptRE.FindAllStringSubmatch(out, -1) {
		src, err := page.Parse(m[1] + m[2] + m[3])
		if err != nil || src.Host != page.Host || n == maxTopScripts {
			continue
		}
		u := src.String()
		if _, err := t.login(anonymous, u); t.told[u] || err != nil {
			continue
		}
		if t.told == nil {
			t.told = map[string]bool{}
		}
		t.told[u] = true
		s := t.shared()
		s.sentMu.Lock()
		text, done := s.read[u]
		s.sentMu.Unlock()
		if done {
			b.WriteString(text)
			continue
		}
		if _, ok := t.allowed(ctx, "http_request", "curl -s -i -m 20 -X GET "+u); !ok {
			continue
		}
		n++
		js := t.pieces(ctx, src)
		if paths := APIPaths(js); len(paths) > 0 {
			text = scriptText(src.Path, js, paths)
		}
		code.WriteString(js)
		s.sentMu.Lock()
		if s.read == nil {
			s.read = map[string]string{}
		}
		s.read[u] = text
		s.sentMu.Unlock()
		b.WriteString(text)
	}
	places := ""
	if t.Loaded("prove_xss") {
		if places = spots(code.String()); places != "" {
			places = "\n\n[osm] Try these with the proofs:" + places
		}
	}
	// Static analysis always runs, with or without a browser or loaded proofs.
	static := jsFindings(code.String())
	if b.Len() == 0 {
		return places + static
	}
	return places + static + "\n\n[osm] API addresses in this page's scripts, so there is no need to search them:" + b.String()
}

var (
	readsRE = regexp.MustCompile("([\\w$]*)(\\)?)\\.get\\(\\s*[\"'`]([\\w.-]{1,40})[\"'`]")
	queryRE = regexp.MustCompile(`([\w$]+)\s*=\s*(?:new\s+URLSearchParams\b|new\s+URL\([^;]{0,80}\)\.searchParams)`)
	inPlace = regexp.MustCompile(`URLSearchParams\([^;]{0,80}$`)
	sendsRE = regexp.MustCompile("(?i)fetch\\(\\s*[\"'`]([^\"'`\\s]{2,120})[\"'`][^;]{0,600}?JSON\\.stringify\\(\\s*\\{([^{}]{0,300})\\}")
	placeRE = regexp.MustCompile(`(?i)\b(\w*(?:url|uri|webhook|callback|endpoint|feed)\w*)["']?\s*:`)
)

// spots names the places in a page's code worth a proof: address parameters its scripts read, and requests that send an
// address. "" when there are none.
// shortcut: only URLSearchParams and fetch with JSON, as most apps write them, and a name means the same in the whole page; add a pattern when a hunt misses one.
func spots(code string) string {
	var reads, sends []string
	names := []string{"searchParams", "urlParams"}
	for _, m := range queryRE.FindAllStringSubmatch(code, -1) {
		names = append(names, m[1])
	}
	for _, m := range readsRE.FindAllStringSubmatchIndex(code, -1) {
		who, name := code[m[2]:m[3]], code[m[6]:m[7]]
		query := slices.Contains(names, who) || m[4] >= 0 && inPlace.MatchString(code[max(0, m[0]-120):m[0]])
		if query && !slices.Contains(reads, name) && len(reads) < 20 {
			reads = append(reads, name)
		}
	}
	for _, m := range sendsRE.FindAllStringSubmatch(code, -1) {
		if f := placeRE.FindStringSubmatch(m[2]); f != nil && len(sends) < 20 {
			if s := m[1] + " (" + f[1] + ")"; !slices.Contains(sends, s) {
				sends = append(sends, s)
			}
		}
	}
	out := ""
	if len(reads) > 0 {
		out += "\n- prove_xss: a script here reads these address parameters: " + strings.Join(reads, ", ")
	}
	if len(sends) > 0 {
		out += "\n- prove_callback: these requests send an address, as JSON: " + strings.Join(sends, ", ")
	}
	return out
}

// pieces is a script and those it names, and so on: bundlers split an app into dozens, and the pages' addresses are in
// the last ones. Same host only, each once per agent.
func (t *Tools) pieces(ctx context.Context, first *url.URL) string {
	var all strings.Builder
	seen := map[string]bool{first.String(): true}
	for batch := []*url.URL{first}; len(batch) > 0; {
		got := make([]string, len(batch))
		slots := make(chan struct{}, atOnce)
		var wg sync.WaitGroup
		for i, u := range batch {
			wg.Add(1)
			slots <- struct{}{}
			go func() {
				defer func() { <-slots; wg.Done() }()
				out, _ := t.fetch(ctx, Account{}, "GET", u.String(), "")
				if strings.HasPrefix(status(out), "2") {
					got[i] = inlineRE.ReplaceAllString(bodyOf(out), "")
				}
			}()
		}
		wg.Wait()
		var next []*url.URL
		for i, js := range got {
			all.WriteString(js + "\n")
			for _, m := range importRE.FindAllStringSubmatch(js, -1) {
				u, err := batch[i].Parse(m[1])
				if err != nil || u.Host != first.Host || seen[u.String()] || t.told[u.String()] || len(seen) > maxPieces {
					continue
				}
				if _, err := t.login(anonymous, u.String()); err != nil {
					continue
				}
				seen[u.String()], t.told[u.String()] = true, true
				next = append(next, u)
			}
		}
		batch = next
	}
	return all.String()
}

func scriptText(name, js string, paths []string) string {
	if len(paths) > 80 {
		paths = append(paths[:80], "…")
	}
	text := "\n" + name + ":\n" + strings.Join(paths, "  ")
	few := func(re *regexp.Regexp, label string) {
		var l []string
		for _, m := range re.FindAllStringSubmatch(js, -1) {
			if !slices.Contains(l, m[1]) && len(l) < 15 {
				l = append(l, m[1])
			}
		}
		if len(l) > 0 {
			text += "\n(" + label + ": " + strings.Join(l, "  ") + ")"
		}
	}
	few(prefixRE, "if an address gives 404, put one of these in front of it")
	few(paramRE, "query parameters there")
	return text
}
