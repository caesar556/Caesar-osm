package tools

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// readOnlyCmds: commands that only read, each with the flags that would make it write or run something else.
var readOnlyCmds = map[string][]string{
	"ls": nil, "cat": nil, "head": nil, "tail": nil, "strings": nil, "grep": nil, "wc": nil, "stat": nil, "pwd": nil,
	"echo": nil, "cd": nil, "base64": nil, "base32": nil, "sha256sum": nil, "sha1sum": nil, "md5sum": nil, "od": nil,
	"hexdump": nil, "tr": nil, "cut": nil, "rev": nil, "readelf": nil, "objdump": nil, "nm": nil, "diff": nil, "cmp": nil,
	"id": nil, "uname": nil, "true": nil, "which": nil, "du": nil, "jq": nil, "sort": nil, "uniq": nil,
	"file": {"-C", "--compile"},
	"find": {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls"},
}

const (
	drasticWord = `(?:cancel|clear|create|deactivate|delete|destroy|disable|drop|flush|populate|purge|re-?init|reboot|remove|reset|restart|revoke|seed|shutdown|truncate|unsubscribe|wipe|log-?_?out|sign-?_?out)`
	drasticEnd  = `(?:[/?#&\s"']|$)`
	// a part of the path that starts with such a word, or ends with one: /createdb, /users/delete_all, /db-reset
	drasticPath = `/(?:[^\s?#"']*/)?(?:` + drasticWord + `[^\s/]*|[^\s/?#"']*[-_]` + drasticWord + drasticEnd + `)`
)

var (
	// and in the query: ?action=delete, ?delete=7
	drasticRE = regexp.MustCompile(`(?i)https?://[^\s/?#]+(?:` + drasticPath + `|[^\s#]*[?&](?:(?:_?method|act|action|cmd|command|do|op|operation|task)=)?` + drasticWord + `(?:[-_]?(?:all|id|user))?(?:=|` + drasticEnd + `))`)
	// in a script the host is often a variable: "$B/createdb", B + "/createdb"
	varPathRE = regexp.MustCompile(`(?i)(?:^|[\s"'}]|\$\w+)` + drasticPath)
	clientRE  = regexp.MustCompile(`(?i)\b(curl|wget|httpx?|requests|urllib|http\.client|aiohttp|fetch|ffuf|wfuzz)\b`)
)

// Drastic: a request for an address that by its name changes something, whatever the method: GET /createdb empties a
// database. input is what Ask gets.
func Drastic(tool, input string) bool {
	if strings.HasPrefix(strings.TrimSpace(input), "PRIVILEGED_INSTALL ") {
		return true
	}
	switch tool {
	case "http_request", "request_as", "prove_access", "crawl":
		return drasticRE.MatchString(input)
	case "run_shell", "job_start":
		return clientRE.MatchString(input) && (drasticRE.MatchString(input) || varPathRE.MatchString(input))
	}
	return false
}

// Acts: Drastic, or an address whose API description says that a GET there changes something.
func (t *Tools) Acts(tool, input string) bool {
	if Drastic(tool, input) {
		return true
	}
	if shell := tool == "run_shell" || tool == "job_start"; shell && !clientRE.MatchString(input) ||
		!shell && !slices.Contains([]string{"http_request", "request_as", "prove_access", "crawl"}, tool) {
		return false
	}
	re := t.described()
	return re != nil && re.MatchString(input)
}

// described: the addresses learnAct was told of, nil for none.
func (t *Tools) described() *regexp.Regexp {
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	return s.acts
}

var paramPart = regexp.MustCompile(`\\\{[^/]*?\\\}`) // {id}, after QuoteMeta

// learnActs notes the paths of an API description whose GET changes something, such as /setup: "Creates the database".
func (t *Tools) learnActs(paths []string) {
	s := t.shared()
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	for _, p := range paths {
		one := paramPart.ReplaceAllString(regexp.QuoteMeta(p), `[^/?#\s"']+`) + `/?(?:[?#&\s"']|$)`
		if s.acts != nil {
			if strings.Contains(s.acts.String(), one) {
				continue
			}
			one = s.acts.String() + "|" + one
		}
		s.acts = regexp.MustCompile(one)
	}
}

var (
	guesserRE = regexp.MustCompile(`(?i)(?:^|[\s;|&(])(?:hydra|medusa|ncrack|patator)\s[^\n;|]*-[a-zA-Z]`)
	loopRE    = regexp.MustCompile(`(?i)\bfor\s+\(?\w+(?:\s*,\s*\w+)*\)?\s+in\b|\b(?:while|until|xargs|parallel|ffuf|wfuzz)\b`)
	signinRE  = regexp.MustCompile(`(?i)log-?_?in\b|sign-?_?in\b|/(?:token|sessions?|auth(?:enticate)?)\b`)
	passRE    = regexp.MustCompile(`(?i)pass(?:word|wd)?|pwd|\bpin\b|\botp\b`)
)

// Guesses: a command that by its text tries logins in a row. osm can't count the failed ones there, and a handful locks
// an account.
func Guesses(tool, input string) bool {
	return (tool == "run_shell" || tool == "job_start") && (guesserRE.MatchString(input) ||
		clientRE.MatchString(input) && loopRE.MatchString(input) && signinRE.MatchString(input) && passRE.MatchString(input))
}

// ReadOnly: the call only reads, so /mode auto runs it without asking. input is what Ask gets. Fails closed:
// whatever these rules can't read asks.
// shortcut: no shell parser, only quotes (plainShell); variables and $(…) ask.
func (t *Tools) ReadOnly(tool, input string) bool {
	t.regMu.RLock()
	reg := t.reg
	t.regMu.RUnlock()
	if reg != nil {
		if def, _, ok := reg.Get(tool); ok && def.ReadOnly != nil {
			return def.ReadOnly(input)
		}
	}
	if t.Extra != nil && strings.HasPrefix(tool, "mcp__") {
		t.Extra.mu.Lock() // a helper may be loading some
		defer t.Extra.mu.Unlock()
		m, ok := t.Extra.mcpTools[tool]
		return ok && m.tool.Annotations.ReadOnlyHint
	}
	switch tool {
	case "read", "grep", "glob", "caido_search", "caido_read", "caido_show", "caido_docs",
		"recon_lookup", "recon_probe", "recon_map", "recon_note", "msf_search", "msf_info":
		return true
	case "http_request": // "curl -s -i -m 20 -X METHOD URL", with no body
		f := strings.Fields(input)
		return len(f) == 8 && (f[6] == "GET" || f[6] == "HEAD") && !t.Acts(tool, input)
	case "request_as":
		return !strings.Contains(input, "\n") && (strings.HasPrefix(input, "GET ") || strings.HasPrefix(input, "HEAD ")) && !t.Acts(tool, input)
	case "prove_access", "crawl":
		return !t.Acts(tool, input)
	case "run_shell", "job_start":
		return readOnlyShell(input)
	}
	return false
}

// Independent: the call only reads, so it can run at the same time as others like it.
func (t *Tools) Independent(c Call) bool {
	t.regMu.RLock()
	reg := t.reg
	t.regMu.RUnlock()
	if reg != nil {
		if def, _, ok := reg.Get(c.Name); ok && def.Independent != nil {
			return def.Independent(c.Args)
		}
	}
	var a struct{ Command, Method, URL string }
	json.Unmarshal([]byte(c.Args), &a)
	switch c.Name {
	case "read", "grep", "glob", "caido_search", "caido_read", "caido_show", "caido_docs", "recon_lookup", "msf_search", "msf_info":
		return true
	case "http_request":
		m := strings.ToUpper(a.Method)
		return (m == "" || m == "GET" || m == "HEAD") && !t.Acts(c.Name, a.URL)
	case "run_shell":
		return readOnlyShell(a.Command)
	}
	return false
}

// noErrors: "2>/dev/null" and "2>&1" as whole words, which write nothing.
var noErrors = regexp.MustCompile(`\s2>(/dev/null|&1)(\s|[;|]|$)`)

// plainShell takes the quotes away: what stood inside them stays part of its word, with the characters that mean something
// to a shell as "_". ok is false for what it doesn't follow: $, backquotes, comments, more lines, an open quote.
func plainShell(in string) (out string, ok bool) {
	var b strings.Builder
	quote := rune(0)
	rs := []rune(in)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		text := quote != 0
		switch {
		case r == '\n' || r == '\r':
			return "", false
		case quote == '\'' && r != '\'': // everything is text
		case r == quote && text:
			quote = 0
			continue
		case !text && (r == '\'' || r == '"'):
			quote = r
			continue
		case r == '`' || r == '$' && !(text && i+1 < len(rs) && rs[i+1] == '"'): // "x$" ends a pattern
			return "", false
		case r == '\\':
			if i++; i == len(rs) || rs[i] == '\n' || rs[i] == '\r' {
				return "", false
			}
			r, text = rs[i], true
		case r == '#' && !text:
			return "", false
		}
		if text && (unicode.IsSpace(r) || strings.ContainsRune("<>|;&(){}", r)) {
			r = '_'
		}
		b.WriteRune(r)
	}
	return b.String(), quote == 0
}

// readArgs: what these may get, as each has a way to write a file: sort -o (and --compress-program runs one), uniq IN OUT.
var readArgs = map[string]*regexp.Regexp{
	"sort": regexp.MustCompile(`^(-[bcdfghimnrsuzCMRV]+|-k[\d,.]*[bdfgiMhnrRV]*|-t.?|[^-].*)$`),
	"uniq": regexp.MustCompile(`^-[cdiuz]+$`),
}

func readOnlyShell(input string) bool {
	input, ok := plainShell(input)
	if !ok {
		return false
	}
	input = noErrors.ReplaceAllString(input, " $2")
	if strings.ContainsAny(input, "<>(){}") { // {-delete,-print} is a flag too
		return false
	}
	input = strings.NewReplacer("&&", ";", "||", ";", "|", ";").Replace(input)
	if strings.Contains(input, "&") { // a background job
		return false
	}
	ran := false
	for _, seg := range strings.Split(input, ";") {
		f := strings.Fields(seg)
		if len(f) == 0 {
			continue
		}
		banned, ok := readOnlyCmds[f[0]]
		if !ok {
			return false
		}
		for _, a := range f[1:] {
			if re := readArgs[f[0]]; re != nil && !re.MatchString(a) {
				return false
			}
			for _, b := range banned {
				if a == b || strings.HasPrefix(a, b+"=") || len(a) > 2 && strings.HasPrefix(a, "--") && strings.HasPrefix(b, a) { // --comp is --compile
					return false
				}
			}
		}
		ran = true
	}
	return ran
}

// Call parsed from reply text, for when the server left a <tool_call> unparsed. Args is a JSON object string.
type Call struct{ Name, Args, Err string }

var (
	callRE  = regexp.MustCompile(`(?s)<tool_call>\s*(.*?)\s*</tool_call>`)
	xmlCall = regexp.MustCompile(`(?s)^<function=([^>\n]+)>(.*?)</function>$`)
	xmlArg  = regexp.MustCompile(`(?s)<parameter=([^>\n]+)>\n?(.*?)\n?</parameter>`)
)

// StripCalls removes the <tool_call> blocks TextCalls parses.
func StripCalls(text string) string { return strings.TrimSpace(callRE.ReplaceAllString(text, "")) }

// TextCalls parses Qwen3 '<tool_call>{json}</tool_call>' and Qwen4 '<tool_call><function=N><parameter=K>V
// </parameter></function></tool_call>' blocks (port of qwen_agent.py calls()).
func TextCalls(text string) []Call {
	var out []Call
	for _, m := range callRE.FindAllStringSubmatch(text, -1) {
		if x := xmlCall.FindStringSubmatch(strings.TrimSpace(m[1])); x != nil {
			args := map[string]string{}
			for _, p := range xmlArg.FindAllStringSubmatch(x[2], -1) {
				args[strings.TrimSpace(p[1])] = p[2]
			}
			b, _ := json.Marshal(args)
			out = append(out, Call{Name: strings.TrimSpace(x[1]), Args: string(b)})
			continue
		}
		var c struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal([]byte(m[1]), &c); err != nil {
			out = append(out, Call{Name: "?", Args: "{}", Err: "invalid tool call (neither JSON nor <function=...>)"})
			continue
		}
		var buf bytes.Buffer
		if json.Compact(&buf, c.Arguments) != nil {
			buf.Reset()
			buf.WriteString("{}")
		}
		out = append(out, Call{Name: c.Name, Args: buf.String()})
	}
	return out
}
