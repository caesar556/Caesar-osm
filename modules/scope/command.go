package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"strings"
)

var netTools = map[string]string{
	"curl": "-o -D -d -H -b -c -A -u -X -m -w -F -e -T -K -E -r -C -Y -y -z --output --data --data-raw --data-binary " +
		"--data-urlencode --header --cookie --cookie-jar --user-agent --user --request --max-time --write-out " +
		"--form --referer --upload-file --config --connect-timeout --retry --dump-header --output-dir --remote-name --remote-name-all",
	"wget": "-O -o -a -U -P -t -T -i -e --header --user-agent --post-data --post-file --body-data --method " +
		"--output-document --tries --timeout --directory-prefix",
	"nc":         "-p -w -i -q -e -c -s -X -I -O -T",
	"ncat":       "-p -w -i -q -e -c -s -X -I -O -T",
	"netcat":     "-p -w -i -q -e -c -s -X -I -O -T",
	"nmap":       "-p -oN -oX -oG -oA -oS -iL -e -g --script --script-args --exclude --excludefile --max-rate --min-rate --max-retries --host-timeout --max-scan-delay --scan-delay --initial-rtt-timeout --min-rtt-timeout --max-rtt-timeout --min-parallelism --max-parallelism --top-ports --source-port",
	"ping":       "-c -i -W -w -s -t -I -l -p -Q",
	"ping6":      "-c -i -W -w -s -t -I -l -p -Q",
	"ssh":        "-p -i -l -o -L -R -D -F -E -c -m -b -e -O -Q -S -W -w",
	"telnet":     "",
	"ftp":        "",
	"dig":        "-p -t -c -q -k -f",
	"host":       "-t -c -W -R -N",
	"nslookup":   "",
	"traceroute": "-m -p -q -w -f -i -s",
}

// wrappers run the command after them (shell keywords too); their own flags and numbers are skipped.
var wrappers = map[string]bool{"sudo": true, "timeout": true, "env": true, "nohup": true, "time": true,
	"nice": true, "stdbuf": true, "command": true, "exec": true, "xargs": true, "watch": true, "proxychains": true,
	"proxychains4": true, "torsocks": true, "if": true, "then": true, "else": true, "elif": true, "do": true,
	"while": true, "until": true, "!": true, "{": true, "}": true}

var shells = map[string]bool{"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true}

var dnsTypes = map[string]bool{"A": true, "AAAA": true, "MX": true, "NS": true, "TXT": true, "CNAME": true, "SOA": true, "PTR": true, "SRV": true, "ANY": true, "CAA": true, "DNSKEY": true, "DS": true, "RRSIG": true, "TLSA": true}

var (
	urlRE    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s'"<>()|;&` + "`" + `]+`)
	substRE  = regexp.MustCompile(`\$\(([^()]*)\)|` + "`([^`]*)`")
	assignRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
)

// CheckCommand allows a shell command only if every host it would contact is in scope.
func (s Scope) CheckCommand(cmd string) error {
	if strings.TrimSpace(cmd) == "" {
		return errors.New("empty command")
	}
	for _, m := range urlRE.FindAllString(cmd, -1) {
		h, err := hostOf(m)
		if err != nil {
			return err
		}
		if h != "" && h != "[^" {
			if err := s.checkHost(h, true); err != nil {
				return err
			}
		} else if h == "" && strings.Contains(m, "$") {
			// host is a shell variable: fail closed
			return fmt.Errorf("%s host cannot be statically resolved: shell variable host refused", m)
		}
	}
	// command substitutions run too: check their insides, innermost first
	for rest := cmd; ; {
		m := substRE.FindStringSubmatchIndex(rest)
		if m == nil {
			break
		}
		at := 2 // $(...)
		if rest[m[0]] == '`' {
			at = 4
		}
		inner := rest[m[at]:m[at+1]] // may be empty: `` in a text the command writes
		if strings.TrimSpace(inner) != "" {
			if err := s.CheckCommand(inner); err != nil {
				return err
			}
		}
		rest = rest[:m[0]] + " _ " + rest[m[1]:]
	}
	words, err := split(cmd)
	if err != nil {
		return err
	}
	stage := []string{}
	for _, w := range append(words, sep) {
		if w != sep {
			stage = append(stage, w)
			continue
		}
		if err := s.checkStage(stage); err != nil {
			return err
		}
		stage = stage[:0]
	}
	return nil
}

func (s Scope) checkStage(st []string) error {
	i := 0
	for i < len(st) && (assignRE.MatchString(st[i]) || wrappers[st[i]]) {
		w := wrappers[st[i]]
		i++
		for w && i < len(st) && (strings.HasPrefix(st[i], "-") || isDigits(strings.TrimRight(st[i], ".smhd"))) {
			i++
		}
	}
	if i >= len(st) {
		return nil
	}
	prog, args := path.Base(st[i]), st[i+1:]
	if prog == "eval" {
		return s.CheckCommand(strings.Join(args, " "))
	}
	if shells[prog] {
		for j, a := range args {
			if j+1 < len(args) && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "c") {
				return s.CheckCommand(args[j+1])
			}
		}
		return nil
	}
	vf, ok := netTools[prog]
	if !ok {
		return nil
	}
	valueFlags := " " + vf + " "
	for j := 0; j < len(args); j++ {
		a := args[j]
		if strings.HasPrefix(a, "+") && (prog == "dig" || prog == "host" || prog == "nslookup") {
			continue
		}
		if a == "--" {
			for _, t := range args[j+1:] {
				if err := s.checkTarget(t); err != nil {
					return err
				}
			}
			return nil
		}
		if strings.HasPrefix(a, "-") {
			if takesValue(a, valueFlags) {
				j++
			}
			continue
		}
		if (prog == "dig" || prog == "host" || prog == "nslookup") && dnsTypes[strings.ToUpper(a)] {
			continue
		}
		if err := s.checkTarget(a); err != nil {
			return err
		}
	}
	return nil
}

// takesValue: the flag consumes the next argument. -sX: X is last, so yes; -XPOST: the value is glued on.
func takesValue(f, valueFlags string) bool {
	if strings.Contains(f, "=") {
		return false
	}
	if strings.Contains(valueFlags, " "+f+" ") {
		return true
	}
	if strings.HasPrefix(f, "--") || len(f) < 2 {
		return false
	}
	for k := 1; k < len(f); k++ {
		if strings.Contains(valueFlags, " -"+string(f[k])+" ") {
			return k == len(f)-1
		}
	}
	return false
}

// checkTarget checks one positional argument of a network tool: URL, [user@]host[:port][/path], or CIDR.
func (s Scope) checkTarget(t string) error {
	if strings.Contains(t, "://") {
		return s.CheckURL(t)
	}
	if s.Empty() { // deny all, even a path or variable argument (V-04)
		return fmt.Errorf("%s is not an allowed target (scope is empty)", t)
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if p, err := netip.ParsePrefix(t); err == nil {
		for _, n := range s.nets {
			if n.Contains(p.Addr().Unmap()) && p.Bits()-(p.Addr().BitLen()-p.Addr().Unmap().BitLen()) >= n.Bits() {
				return nil
			}
		}
		return fmt.Errorf("%s is not inside the allowed targets", t)
	}
	if t == "" || strings.ContainsAny(t[:1], "/.~$") {
		return nil // a path or a variable, not a host
	}
	h, _, _ := strings.Cut(t, "/")
	if strings.HasPrefix(h, "[") {
		h, _, _ = strings.Cut(h[1:], "]")
	} else if strings.Count(h, ":") == 1 {
		h, _, _ = strings.Cut(h, ":")
	}
	if _, ok := parseIP(strings.ToLower(h)); ok {
		return s.checkHost(h, false)
	}
	l := strings.ToLower(strings.TrimSuffix(h, "."))
	if nameRE.MatchString(l) && strings.ContainsAny(l, "abcdefghijklmnopqrstuvwxyz") {
		return s.checkHost(h, false)
	}
	return nil
}

const sep = "\x00"

// split tokenizes like a shell: quotes and backslashes honoured, operators | ; & ( ) < > and newline become sep.
// An unclosed quote is an error (a truncated argument).
func split(cmd string) ([]string, error) {
	var out []string
	var cur strings.Builder
	var heredocs []string // delimiters whose bodies start at the next newline ("\t" prefix: <<- strips tabs)
	inWord := false
	flush := func() {
		if inWord {
			out = append(out, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(cmd[i+1:], '\'')
			if j < 0 {
				return nil, errors.New("unclosed ' quote (truncated command?)")
			}
			cur.WriteString(cmd[i+1 : i+1+j])
			inWord, i = true, i+1+j
		case c == '"':
			i++
			for ; i < len(cmd) && cmd[i] != '"'; i++ {
				if cmd[i] == '\\' && i+1 < len(cmd) && strings.IndexByte("$`\"\\\n", cmd[i+1]) >= 0 {
					i++
				}
				cur.WriteByte(cmd[i])
			}
			if i >= len(cmd) {
				return nil, errors.New("unclosed \" quote (truncated command?)")
			}
			inWord = true
		case c == '\\' && i+1 < len(cmd):
			i++
			cur.WriteByte(cmd[i])
			inWord = true
		case c == ' ' || c == '\t':
			flush()
		case strings.HasPrefix(cmd[i:], "<<<"): // here-string: a plain word follows
			flush()
			out, i = append(out, sep), i+2
		case strings.HasPrefix(cmd[i:], "<<"):
			flush()
			out = append(out, sep)
			j, tabs := i+2, ""
			if j < len(cmd) && cmd[j] == '-' {
				j, tabs = j+1, "\t"
			}
			for j < len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t') {
				j++
			}
			k := j
			for k < len(cmd) && strings.IndexByte(" \t\n;|&<>()", cmd[k]) < 0 {
				k++
			}
			d := strings.Trim(cmd[j:k], `'"\`)
			if d == "" {
				return nil, errors.New("<< without a delimiter (truncated command?)")
			}
			heredocs = append(heredocs, tabs+d)
			i = k - 1
		case c == '\n' && len(heredocs) > 0:
			// skip each body (not shell syntax) up to its delimiter line; unterminated runs to the end, as in bash
			flush()
			out = append(out, sep)
			p := i + 1
			for _, d := range heredocs {
				for p < len(cmd) {
					e := strings.IndexByte(cmd[p:], '\n')
					if e < 0 {
						e = len(cmd) - p
					}
					line := cmd[p : p+e]
					p += e + 1
					if strings.HasPrefix(d, "\t") {
						line = strings.TrimLeft(line, "\t")
					}
					if line == strings.TrimPrefix(d, "\t") {
						break
					}
				}
			}
			heredocs, i = nil, p-1
		case strings.IndexByte("|;&()<>\n", c) >= 0:
			flush()
			out = append(out, sep)
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return out, nil
}
