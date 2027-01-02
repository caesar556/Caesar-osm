package tools

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Skill is a playbook: ~/.osm/skills/<Name>/SKILL.md, the user's own (never the work folder's: that may be the
// target's text). Desc is its first line, or the description: field of a front matter block.
type Skill struct{ Name, Desc, Dir string }

var skillName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Skills lists the playbooks in dir, sorted by name.
func Skills(dir string) []Skill {
	es, _ := os.ReadDir(dir) // sorted by name
	var out []Skill
	for _, e := range es {
		d := filepath.Join(dir, e.Name())
		if f, err := os.Open(filepath.Join(d, "SKILL.md")); err == nil && skillName.MatchString(e.Name()) {
			out = append(out, Skill{e.Name(), describe(f), d})
			f.Close()
		}
	}
	return out
}

// describe: the description: field of a leading --- block, else the first non-empty line after it.
func describe(f *os.File) string {
	sc := bufio.NewScanner(f)
	front, first := false, ""
	for n := 0; sc.Scan() && n < 50; n++ {
		l := strings.TrimSpace(sc.Text())
		switch {
		case n == 0 && l == "---":
			front = true
		case front && l == "---":
			front = false
		case front:
			if v, ok := strings.CutPrefix(l, "description:"); ok {
				return strings.Trim(strings.TrimSpace(v), `"'`)
			}
		case l != "":
			if first == "" {
				first = l
			}
			return first
		}
	}
	return first
}

// domainPlaybookTags surfaces web/API/Firebase/secret playbooks even when the
// total playbook set is large, so the model can see the relevant names in load's
// description without loading the entire catalog.
var domainPlaybookTags = []string{
	"firebase", "firestore", "spa", "api", "secret", "key", "token", "storage",
	"localstorage", "idor", "oauth", "jwt", "cors", "xss", "ssrf", "graphql",
	"browser", "auth", "access", "cloud", "worker", "web", "javascript",
}

// playbookList: the playbooks for load's description. Past 30, surface the
// domain-tagged names plus the total count instead of hiding every name.
func playbookList(sk []Skill) string {
	if len(sk) > 30 {
		var tagged []string
		for _, s := range sk {
			low := strings.ToLower(s.Name + " " + s.Desc)
			for _, tag := range domainPlaybookTags {
				if strings.Contains(low, tag) {
					tagged = append(tagged, s.Name)
					break
				}
			}
		}
		if len(tagged) > 0 {
			if len(tagged) > 24 {
				tagged = append(tagged[:24], "…")
			}
			return fmt.Sprintf(" Playbooks: %d (domain-relevant: %s; load \"playbooks\" lists them all).", len(sk), strings.Join(tagged, ", "))
		}
		return fmt.Sprintf(" Playbooks: %d (load \"playbooks\" lists them).", len(sk))
	}
	var n []string
	for _, s := range sk {
		n = append(n, s.Name)
	}
	if len(n) == 0 {
		return ""
	}
	return " Playbooks: " + strings.Join(n, ", ") + "."
}

// playbook: load's answer for a playbook name or "playbooks"; ok=false when name is neither.
// Human playbooks live in Skills, learned lessons in Lessons (the agent's own writes); the
// agent loads either the same way, but they never mix in storage.
func (t *Tools) playbook(name string) (string, bool) {
	sk, ls := Skills(t.Extra.Skills), Skills(t.Extra.Lessons)
	if name == "playbooks" {
		var l []string
		for _, s := range sk {
			l = append(l, s.Name+": "+short(s.Desc))
		}
		if len(ls) > 0 {
			l = append(l, "# learned lessons:")
			for _, s := range ls {
				l = append(l, "* "+s.Name+": "+short(s.Desc))
			}
		}
		if len(l) == 0 {
			return "no playbooks, no lessons yet", true
		}
		return strings.Join(l, "\n"), true
	}
	for _, s := range append(append([]Skill{}, sk...), ls...) {
		if s.Name == name {
			b, err := os.ReadFile(filepath.Join(s.Dir, "SKILL.md"))
			if err != nil {
				return "(cannot read playbook " + name + ": " + cause(err).Error() + ")", true
			}
			text := []rune(strings.ToValidUTF8(string(b), "\uFFFD"))
			out := fmt.Sprintf("playbook %s (its folder, read-only in the box: %s):\n%s", name, s.Dir, string(text[:min(len(text), 4000)]))
			if len(text) > 4000 { // long playbooks: the start here, the rest on request
				out += fmt.Sprintf("\n… (the first 4000 of %d chars; read %s for the rest)", len(text), filepath.Join(s.Dir, "SKILL.md"))
			}
			return out, true
		}
	}
	return "", false
}

// short: a description cut for the playbook list (90 of them are sent at once): 120 chars keep the topic and
// the start of its "use when".
func short(d string) string {
	if r := []rune(d); len(r) > 120 {
		return string(r[:119]) + "…"
	}
	return d
}

// lessonList: the learned lessons for load's description, or "" when there are none.
func lessonList(ls []Skill) string {
	if len(ls) == 0 {
		return ""
	}
	var n []string
	for _, s := range ls {
		n = append(n, s.Name)
	}
	return " Lessons (learned): " + strings.Join(n, ", ") + "."
}
