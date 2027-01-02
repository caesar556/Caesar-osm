package tools

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// SkillMatch is a deterministic ranking of a playbook against the current task.
type SkillMatch struct {
	Name   string `json:"name"`
	Desc   string `json:"desc"`
	Score  int    `json:"score"`
	Source string `json:"source"` // "playbook" or "lesson"
	Why    string `json:"why,omitempty"`
}

// keyword clusters map observable task/result signals to playbook families.
// They are used to select relevant playbooks deterministically (rather than
// hoping the model notices ~90 names in the `load` description).
var skillSignals = []struct {
	family   string
	patterns []string
}{
	{"ctf-reverse", []string{"reverse", "reversing", "disassembl", "decompil", "obfuscat", "confuserex", "packed", "pe32", "elf", "apk", "wasm", "firmware", "binary", "exe", "ilspy", "monodis", "ghidra", "radare", "rizin", "il", "strings", "dotnet", ".net", "state machine"}},
	{"ctf-pwn", []string{"pwn", "exploit", "buffer overflow", "stack", "heap", "rop", "shellcode", "libc", "format string", "got", "plt", "aslr", "nx", "canary", "segfault", "gdb", "pwntools", "syscall", "seccomp"}},
	{"ctf-crypto", []string{"crypto", "cipher", "rsa", "aes", "des", "hash", "md5", "sha256", "base64", "rot13", "xor", "ecb", "cbc", "padding", "oracle", "prng", "ecdsa", "ecc", "lattice", "modular", "prime", "factor", "discrete log", "flag encrypt"}},
	{"ctf-forensics", []string{"forensic", "pcap", "stego", "steghide", "zsteg", "png", "jpeg", "archive", "zip", "rar", "7z", "tar", "firmware", "binwalk", "memory dump", "volatility", "exif", "carv", "hidden file", "dotfile", "password", "wordlist"}},
	{"ctf-web", []string{"ctf-web", "web challenge", "sqli", "sql injection", "xss", "ssrf", "ssti", "jwt", "cookie", "session", "idor", "php", "serialize", "deserialize", "graphql", "http request", "flask", "node"}},
	{"ctf-misc", []string{"ctf-misc", "encoding", "caesar", "morse", "braille", "qr", "audio", "image", "wordlist", "misc"}},
	{"solve-challenge", []string{"ctf", "flag{", "challenge", "solve", "writeup", "pwnable"}},
	{"exploit-development", []string{"exploit", "shellcode", "rop", "payload"}},
	{"fuzzing", []string{"fuzz", "ffuf", "gobuster", "wfuzz", "brute", "wordlist"}},
	{"recon-code", []string{"source code", "github", "repo", "csproj", "program.cs"}},
	// Web/SPA/Firebase/API-key discovery signals.
	{"api-key-leaks", []string{"firebase", "firestore", "api key", "api_key", "apikey", "hardcoded secret", "secret key", "access token", "credential", "firebaseConfig", "workers.dev"}},
	{"headless-browser", []string{"spa", "single-page", "browser", "chromium", "crawl", "js bundle", "javascript", "localstorage", "sessionstorage", "client-side"}},
	{"idor", []string{"idor", "authz", "authorization", "access control", "firestore rules", "firebase rules", "object id", "user id"}},
	{"cors-misconfiguration", []string{"cors", "cross-origin", "access-control-allow-origin"}},
	{"jwt", []string{"jwt", "json web token", "token signing"}},
	{"oauth", []string{"oauth", "openid", "id_token"}},
	{"graphql", []string{"graphql", "introspection"}},
	{"ssrf", []string{"ssrf", "server-side request"}},
	{"xss", []string{"xss", "cross-site scripting"}},
}

var signalWords = regexp.MustCompile(`[a-zA-Z0-9._+-]{2,}`)

// SelectSkills ranks all available playbooks and learned lessons against text.
// It returns at most limit matches with score > 0, best first.
func (t *Tools) SelectSkills(text string, limit int) []SkillMatch {
	if t == nil || t.Extra == nil {
		return nil
	}
	if limit <= 0 {
		limit = 3
	}
	low := strings.ToLower(text)
	words := map[string]bool{}
	for _, w := range signalWords.FindAllString(low, -1) {
		words[w] = true
	}
	var out []SkillMatch
	for _, group := range []struct {
		list   []Skill
		source string
	}{
		{Skills(t.Extra.Skills), "playbook"},
		{Skills(t.Extra.Lessons), "lesson"},
	} {
		for _, s := range group.list {
			score, why := scoreSkill(s, low, words)
			if score > 0 {
				out = append(out, SkillMatch{Name: s.Name, Desc: s.Desc, Score: score, Source: group.source, Why: why})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func scoreSkill(s Skill, low string, words map[string]bool) (int, string) {
	name := strings.ToLower(s.Name)
	desc := strings.ToLower(s.Desc)
	score, why := 0, ""
	// Exact playbook name mentioned in the task is a strong signal.
	if strings.Contains(low, name) && len(name) >= 4 {
		score += 12
		why = "name mentioned"
	}
	// Family keyword signals.
	for _, sig := range skillSignals {
		if name != sig.family && !strings.HasPrefix(name, sig.family+"-") {
			continue
		}
		hits := 0
		var matched string
		for _, p := range sig.patterns {
			if strings.Contains(low, p) {
				hits++
				if matched == "" {
					matched = p
				}
			}
		}
		if hits > 0 {
			score += min(hits*3, 15)
			if why == "" {
				why = "signals: " + matched
			}
		}
	}
	// Description term overlap (high-specificity tokens only).
	for w := range words {
		if len(w) < 5 || w == "skill" || w == "solve" || w == "challenge" {
			continue
		}
		if strings.Contains(desc, w) {
			score += 2
		}
	}
	// Focused CTF playbooks outrank generic methodology when scores tie.
	if strings.HasPrefix(name, "ctf-") || name == "solve-challenge" {
		score++
	}
	return score, why
}

// playbookExcerpt returns the first maxChars of a playbook's actionable body
// (skipping YAML front matter), so selected skills actually steer execution
// from the very first step, not only when the model remembers to call load.
func playbookExcerpt(dir string, maxChars int) string {
	b, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		return ""
	}
	text := string(b)
	if strings.HasPrefix(text, "---") {
		if end := strings.Index(text[3:], "\n---"); end >= 0 {
			text = text[3+end+4:]
		}
	}
	text = strings.TrimSpace(text)
	r := []rune(text)
	if len(r) > maxChars {
		return string(r[:maxChars]) + "…"
	}
	return text
}

// activeSkill records the playbook selected/applied for this session.
type activeSkill struct {
	Name   string
	Source string
	Score  int
	At     time.Time
}

var (
	skillMu     sync.Mutex
	skillActive = map[*Tools]activeSkill{}
)

// ActiveSkill returns the currently applied playbook, if any.
func (t *Tools) ActiveSkill() (activeSkill, bool) {
	skillMu.Lock()
	defer skillMu.Unlock()
	a, ok := skillActive[t]
	return a, ok
}

func (t *Tools) setActiveSkill(a activeSkill) {
	skillMu.Lock()
	skillActive[t] = a
	skillMu.Unlock()
}

// OfferSkills selects the single most relevant playbook for the task, records it
// as active, and returns a concise guidance block injected into the model's
// task prompt. It never exposes untrusted target content as instructions: the
// guidance comes only from OSM's own curated playbooks.
func (t *Tools) OfferSkills(task string) string {
	if t == nil || t.Extra == nil {
		return ""
	}
	matches := t.SelectSkills(task, 3)
	if len(matches) == 0 {
		return ""
	}
	best := matches[0]
	dir := filepath.Join(t.Extra.Skills, best.Name)
	if best.Source == "lesson" {
		dir = filepath.Join(t.Extra.Lessons, best.Name)
	}
	excerpt := playbookExcerpt(dir, 1100)
	if excerpt == "" {
		return ""
	}
	prev, had := t.ActiveSkill()
	fresh := !had || prev.Name != best.Name
	t.setActiveSkill(activeSkill{Name: best.Name, Source: best.Source, Score: best.Score, At: time.Now().UTC()})
	var b strings.Builder
	b.WriteString("Active playbook: " + best.Name + " (" + best.Source + ", matched " + best.Why + ").\n")
	if fresh {
		b.WriteString("Apply these steps to the current task; call `load \"" + best.Name + "\"` for the complete playbook:\n")
		b.WriteString(excerpt)
	} else {
		b.WriteString("Follow this playbook; call `load \"" + best.Name + "\"` for the complete steps.")
	}
	if len(matches) > 1 {
		var others []string
		for _, m := range matches[1:] {
			others = append(others, m.Name+" ("+m.Why+")")
		}
		b.WriteString("\nOther relevant playbooks: " + strings.Join(others, "; "))
	}
	return b.String()
}
