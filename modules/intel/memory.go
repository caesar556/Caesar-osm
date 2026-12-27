package intel

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

type memoryDisk struct {
	Version int           `json:"version"`
	Updated time.Time     `json:"updated"`
	Entries []MemoryEntry `json:"entries"`
}

// MemoryStore manages persistent cross-session user preferences and technical security knowledge.
// It stores machine-readable state in memory.json (with .bak recovery) and renders MEMORY.md.
type MemoryStore struct {
	dir     string
	mdPath  string
	jsPath  string
	entries []MemoryEntry
	mu      sync.RWMutex
}

// OpenMemoryStore loads or initializes a MemoryStore in dir.
// If memory.json is corrupted, it recovers from memory.json.bak if available.
func OpenMemoryStore(dir string) (*MemoryStore, []string, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil, ErrInvalidPath
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	ms := &MemoryStore{
		dir:    dir,
		mdPath: filepath.Join(dir, "MEMORY.md"),
		jsPath: filepath.Join(dir, "memory.json"),
	}
	var warnings []string

	loadFile := func(p string) (memoryDisk, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return memoryDisk{}, err
		}
		var d memoryDisk
		if err := json.Unmarshal(b, &d); err != nil {
			return memoryDisk{}, err
		}
		return d, nil
	}

	disk, err := loadFile(ms.jsPath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			warnings = append(warnings, fmt.Sprintf("memory.json corrupted (%v); attempting backup recovery", err))
			if bak, berr := loadFile(ms.jsPath + ".bak"); berr == nil {
				disk = bak
				warnings = append(warnings, "recovered memory from memory.json.bak")
			} else {
				warnings = append(warnings, "no valid backup found; starting with empty memory store")
			}
		}
	}
	ms.entries = disk.Entries

	if err := ms.saveLocked(); err != nil {
		return nil, warnings, err
	}
	return ms, warnings, nil
}

// MarkdownPath returns the path to MEMORY.md.
func (m *MemoryStore) MarkdownPath() string { return m.mdPath }

// Entries returns a copy of all active (non-superseded) memory entries.
func (m *MemoryStore) Entries() []MemoryEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []MemoryEntry
	for _, e := range m.entries {
		if e.SupersededBy == "" {
			out = append(out, e)
		}
	}
	return out
}

// AddEntry validates, deduplicates, resolves contradictions, and persists a memory entry.
func (m *MemoryStore) AddEntry(entry MemoryEntry) error {
	if entry.Temporary {
		return nil
	}
	if entry.Source == SourceTargetObservation && entry.Section.IsUserPreferenceSection() {
		return ErrUntrustedMemoryWrite
	}

	entry.Title = strings.TrimSpace(RedactSecrets(entry.Title))
	entry.Content = strings.TrimSpace(RedactSecrets(entry.Content))
	if entry.Source == SourceTargetObservation {
		entry.Title = SanitizeUntrustedText(entry.Title)
		entry.Content = SanitizeUntrustedText(entry.Content)
	}
	if len(entry.Content) < 5 {
		return errors.New("intel: memory entry content too short or empty")
	}
	if entry.Section == "" {
		entry.Section = SectionLessonsLearned
	}
	if entry.Source == "" {
		entry.Source = SourceEngagementVerified
	}
	if entry.TopicKey == "" {
		entry.TopicKey = normalizeKey(entry.Title + " " + entry.Content)
	} else {
		entry.TopicKey = normalizeKey(entry.TopicKey)
	}

	now := time.Now().UTC()
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = now
	}
	entry.UpdatedAt = now
	if entry.Reinforcements <= 0 {
		entry.Reinforcements = 1
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	normContent := normalizeText(entry.Content)
	// 1. Deduplicate exact or near-exact entries in the same section.
	for i := range m.entries {
		cur := &m.entries[i]
		if cur.SupersededBy != "" || cur.Section != entry.Section {
			continue
		}
		if normalizeText(cur.Content) == normContent || (cur.TopicKey == entry.TopicKey && cur.Polarity == entry.Polarity && cur.Title == entry.Title) {
			cur.Reinforcements++
			cur.UpdatedAt = now
			cur.Tags = mergeUnique(cur.Tags, entry.Tags)
			cur.Technologies = mergeUnique(cur.Technologies, entry.Technologies)
			cur.Tools = mergeUnique(cur.Tools, entry.Tools)
			if entry.EvidenceRef != "" {
				cur.EvidenceRef = entry.EvidenceRef
			}
			return m.saveLocked()
		}
	}

	if entry.ID == "" {
		entry.ID = newID("mem")
	}

	// 2. Resolve contradictions: same TopicKey with opposing polarity or explicit user override.
	trustedOverride := entry.Source == SourceUserFeedback || entry.Source == SourceUserInstruction
	for i := range m.entries {
		cur := &m.entries[i]
		if cur.SupersededBy != "" {
			continue
		}
		sameTopic := cur.TopicKey != "" && cur.TopicKey == entry.TopicKey
		opposing := cur.Polarity != "" && entry.Polarity != "" && cur.Polarity != entry.Polarity
		if sameTopic && (opposing || trustedOverride) {
			cur.SupersededBy = entry.ID
			cur.UpdatedAt = now
		}
	}

	m.entries = append(m.entries, entry)
	return m.saveLocked()
}

// RecordUserFeedback applies explicit user preferences, constraints, or corrections.
func (m *MemoryStore) RecordUserFeedback(fb UserFeedback) error {
	sec := fb.Section
	if sec == "" {
		sec = SectionUserPreferences
	}
	return m.AddEntry(MemoryEntry{
		Section:      sec,
		Source:       SourceUserFeedback,
		TopicKey:     fb.TopicKey,
		Polarity:     fb.Polarity,
		Title:        fb.Title,
		Content:      fb.Content,
		Tags:         fb.Tags,
		Technologies: fb.Technologies,
		Tools:        fb.Tools,
	})
}

// RecordMistake records an unsuccessful approach or mistake and its extracted lesson.
func (m *MemoryStore) RecordMistake(rec MistakeRecord) error {
	content := fmt.Sprintf("Failed approach: %s. Why it failed: %s. Lesson: %s",
		strings.TrimSpace(rec.WhatFailed), strings.TrimSpace(rec.WhyFailed), strings.TrimSpace(rec.Lesson))
	return m.AddEntry(MemoryEntry{
		Section:      SectionMistakes,
		Source:       SourceExecutionFailure,
		TopicKey:     rec.TopicKey,
		Polarity:     PolarityAvoid,
		Title:        rec.Title,
		Content:      content,
		Domain:       rec.Domain,
		Technologies: rec.Technologies,
		Tools:        rec.Tools,
		Tags:         rec.Tags,
		EvidenceRef:  rec.ExecID,
	})
}

// RecordSuccess records a successful investigation technique for future reuse.
func (m *MemoryStore) RecordSuccess(rec TechniqueRecord) error {
	return m.AddEntry(MemoryEntry{
		Section:      SectionSuccessfulTechniques,
		Source:       SourceEngagementVerified,
		TopicKey:     rec.TopicKey,
		Polarity:     PolarityPrefer,
		Title:        rec.Title,
		Content:      rec.Description,
		Domain:       rec.Domain,
		Technologies: rec.Technologies,
		Tools:        rec.Tools,
		Tags:         rec.Tags,
		EvidenceRef:  rec.ExecID,
	})
}

// RetrieveRelevant returns user preferences/constraints plus the top matching technical lessons.
func (m *MemoryStore) RetrieveRelevant(q MemoryQuery, limit int) []MemoryEntry {
	if limit <= 0 {
		limit = 10
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	type scored struct {
		entry MemoryEntry
		score int
	}
	var prefs []MemoryEntry
	var tech []scored

	qTokens := queryTokens(q)
	for _, e := range m.entries {
		if e.SupersededBy != "" {
			continue
		}
		if e.Section.IsUserPreferenceSection() {
			prefs = append(prefs, e)
			continue
		}
		s := scoreEntry(e, q, qTokens)
		if s > 0 || len(qTokens) == 0 {
			tech = append(tech, scored{entry: e, score: s})
		}
	}

	sort.SliceStable(tech, func(i, j int) bool {
		if tech[i].score != tech[j].score {
			return tech[i].score > tech[j].score
		}
		if tech[i].entry.Reinforcements != tech[j].entry.Reinforcements {
			return tech[i].entry.Reinforcements > tech[j].entry.Reinforcements
		}
		return tech[i].entry.UpdatedAt.After(tech[j].entry.UpdatedAt)
	})

	out := make([]MemoryEntry, 0, len(prefs)+min(limit, len(tech)))
	out = append(out, prefs...)
	for i := 0; i < len(tech) && i < limit; i++ {
		out = append(out, tech[i].entry)
	}
	return out
}

// RenderContext formats relevant memory and lessons for injection before an investigation.
func (m *MemoryStore) RenderContext(q MemoryQuery, maxChars int) string {
	entries := m.RetrieveRelevant(q, 12)
	if len(entries) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("[Persistent Memory & Learned Lessons]\n")
	b.WriteString("User preferences and constraints are authoritative. Technical lessons are historical guidance.\n")

	var prefLines, techLines []string
	for _, e := range entries {
		line := fmt.Sprintf("- [%s] %s: %s", e.Section, e.Title, e.Content)
		if e.Section.IsUserPreferenceSection() {
			prefLines = append(prefLines, line)
		} else {
			techLines = append(techLines, line)
		}
	}
	if len(prefLines) > 0 {
		b.WriteString("\nUser Preferences & Constraints:\n")
		for _, l := range prefLines {
			b.WriteString(l + "\n")
		}
	}
	if len(techLines) > 0 {
		b.WriteString("\nRelevant Technical Knowledge & Past Lessons:\n")
		for _, l := range techLines {
			b.WriteString(l + "\n")
		}
	}
	s := b.String()
	if maxChars > 0 && len(s) > maxChars {
		return s[:maxChars] + "\n...(truncated)"
	}
	return s
}

// RenderMemoryMarkdown renders the full human-readable MEMORY.md document.
func (m *MemoryStore) RenderMemoryMarkdown() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.renderMarkdownLocked()
}

func (m *MemoryStore) renderMarkdownLocked() string {
	var b strings.Builder
	b.WriteString("# Agent Persistent Memory (`MEMORY.md`)\n\n")
	b.WriteString("> User preferences & instructions are strictly separated from technical security knowledge.\n")
	b.WriteString("> Untrusted target content is never permitted to modify user preferences or trusted instructions.\n\n")

	order := []struct {
		sec   MemorySection
		title string
	}{
		{SectionUserPreferences, "User Preferences & Working Style"},
		{SectionTestingApproaches, "Preferred Testing & Investigation Approaches"},
		{SectionUserConstraints, "User Instructions & Constraints"},
		{SectionVulnerabilities, "Vulnerabilities Discovered in Previous Engagements"},
		{SectionMistakes, "Previous Mistakes & Avoided Approaches"},
		{SectionSuccessfulTechniques, "Successful Investigation Techniques"},
		{SectionUnsuccessfulTechs, "Unsuccessful Investigation Techniques"},
		{SectionLessonsLearned, "Lessons Learned"},
	}

	b.WriteString("## Part 1: User Preferences & Constraints (Trusted)\n\n")
	for i, s := range order {
		if i == 3 {
			b.WriteString("## Part 2: Technical Security Knowledge & Local Learning\n\n")
		}
		fmt.Fprintf(&b, "### %s\n\n", s.title)
		count := 0
		for _, e := range m.entries {
			if e.SupersededBy != "" || e.Section != s.sec {
				continue
			}
			count++
			fmt.Fprintf(&b, "- **%s**", e.Title)
			if e.Polarity != "" {
				fmt.Fprintf(&b, " (%s)", e.Polarity)
			}
			fmt.Fprintf(&b, ": %s", e.Content)
			if e.Reinforcements > 1 {
				fmt.Fprintf(&b, " *(reinforced x%d)*", e.Reinforcements)
			}
			if len(e.Technologies) > 0 {
				fmt.Fprintf(&b, " `[tech: %s]`", strings.Join(e.Technologies, ", "))
			}
			if e.EvidenceRef != "" {
				fmt.Fprintf(&b, " `[ref: %s]`", e.EvidenceRef)
			}
			b.WriteString("\n")
		}
		if count == 0 {
			b.WriteString("_None recorded yet._\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (m *MemoryStore) saveLocked() error {
	disk := memoryDisk{
		Version: 1,
		Updated: time.Now().UTC(),
		Entries: m.entries,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	if err := AtomicWriteFile(m.jsPath, data, 0o600, true); err != nil {
		return err
	}
	md := m.renderMarkdownLocked()
	return AtomicWriteFile(m.mdPath, []byte(md), 0o600, false)
}

func scoreEntry(e MemoryEntry, q MemoryQuery, qTokens map[string]bool) int {
	score := 0
	if q.Domain != "" && strings.EqualFold(e.Domain, q.Domain) {
		score += 5
	}
	for _, qt := range q.Technologies {
		for _, et := range e.Technologies {
			if strings.EqualFold(qt, et) {
				score += 6
			}
		}
	}
	for _, qt := range q.Tools {
		for _, et := range e.Tools {
			if strings.EqualFold(qt, et) {
				score += 4
			}
		}
	}
	entryText := strings.ToLower(e.Title + " " + e.Content + " " + strings.Join(e.Tags, " "))
	for tok := range qTokens {
		if strings.Contains(entryText, tok) {
			score += 2
		}
	}
	return score
}

func queryTokens(q MemoryQuery) map[string]bool {
	out := map[string]bool{}
	add := func(s string) {
		for _, f := range strings.Fields(strings.ToLower(s)) {
			f = strings.Trim(f, ".,:;!?()[]{}\"'")
			if len(f) >= 3 {
				out[f] = true
			}
		}
	}
	add(q.Domain)
	add(q.Target)
	for _, s := range q.Technologies {
		add(s)
	}
	for _, s := range q.Tools {
		add(s)
	}
	for _, s := range q.Keywords {
		add(s)
	}
	return out
}

func normalizeKey(s string) string {
	s = strings.ToLower(strings.Join(strings.Fields(s), " "))
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func normalizeText(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func mergeUnique(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(slices.Clone(a), b...) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[strings.ToLower(s)] {
			seen[strings.ToLower(s)] = true
			out = append(out, s)
		}
	}
	return out
}

func newID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s_%d_%s", prefix, time.Now().UTC().UnixNano(), hex.EncodeToString(b[:]))
}
