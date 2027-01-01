package tools

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var lessonSlugRE = regexp.MustCompile(`[^a-z0-9]+`)

// flagLiteralRE matches flag-shaped literals (flag{...}, OSM{...}, picoCTF{...}).
// Learned lessons must never persist them: a stored flag literal re-enters later
// sessions through lesson listings and loads, and the evidence gate would then
// accept that old flag as if a tool had derived it in the new challenge.
var flagLiteralRE = regexp.MustCompile(`\b[A-Za-z0-9_]{1,20}\{[^\s{}]{3,100}\}`)

// StripFlags replaces every flag-shaped literal in s with "[flag]".
func StripFlags(s string) string {
	return flagLiteralRE.ReplaceAllString(s, "[flag]")
}

// scrubLesson redacts flag literals and lesson-store references from text that
// is about to be persisted as reusable guidance.
func scrubLesson(s string) string {
	s = StripFlags(s)
	s = strings.ReplaceAll(s, "/.osm/lessons", "<lessons-store>")
	s = strings.ReplaceAll(s, "/.osm/skills", "<skills-store>")
	return strings.TrimSpace(s)
}

// Lesson describes a reusable, execution-verified technique saved for future runs.
type Lesson struct {
	Name        string
	Title       string
	Description string
	Body        string
	Source      string // "local_execution" only; web content is never saved as verified
}

// LessonDir returns the path where a lesson with this name is stored.
func LessonDir(base, name string) string {
	return filepath.Join(base, name)
}

// SaveLesson persists a compact SKILL.md lesson under base (<name>/SKILL.md)
// so Skills()/load can discover it in later sessions. Only verified local
// execution steps are stored; untrusted web text and secrets are stripped.
// Duplicate names are refreshed; the store is capped at 60 lessons.
func SaveLesson(base, name, title, description, body string) (string, error) {
	if base == "" || name == "" || title == "" || description == "" || strings.TrimSpace(body) == "" {
		return "", os.ErrInvalid
	}
	name, title, description, body = scrubLesson(name), scrubLesson(title), scrubLesson(description), scrubLesson(body)
	slug := strings.Trim(lessonSlugRE.ReplaceAllString(strings.ToLower(name), "-"), "-")
	if len(slug) < 4 {
		slug = "lesson-" + slug
	}
	if len(slug) > 48 {
		slug = slug[:48]
	}
	dir := filepath.Join(base, slug)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	text := "---\nname: " + slug + "\ndescription: " + escapeFrontMatter(description) +
		"\nverified_by: local_execution\nsaved_at: " + time.Now().UTC().Format(time.RFC3339) + "\n---\n\n" +
		"# " + escapeFrontMatter(title) + "\n\n" + truncateLesson(body, 4000) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(text), 0o600); err != nil {
		return "", err
	}
	pruneLessons(base, 60)
	return dir, nil
}

func escapeFrontMatter(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	s = strings.Trim(s, `"'`)
	return strings.ReplaceAll(s, ":", " -")
}

// FirstLine returns one bounded, single-line excerpt for compact lesson notes.
func FirstLine(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}

func truncateLesson(s string, max int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

func pruneLessons(base string, limit int) {
	entries, err := os.ReadDir(base)
	if err != nil || len(entries) <= limit {
		return
	}
	// Oldest first by ModTime; never delete the most recent max lessons.
	type item struct {
		name string
		at   time.Time
	}
	var all []item
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err == nil {
			all = append(all, item{e.Name(), info.ModTime()})
		}
	}
	for i := 1; i < len(all); i++ {
		for j := i; j > 0 && all[j].at.Before(all[i-1].at); j-- {
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	for _, it := range all[:max(0, len(all)-limit)] {
		_ = os.RemoveAll(filepath.Join(base, it.name))
	}
}
