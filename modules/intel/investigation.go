package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// InvestigationMeta is the canonical investigation.json record stored under
// investigations/<investigation-id>/investigation.json (§11.1).
type InvestigationMeta struct {
	ID        string    `json:"id"`
	Scope     string    `json:"scope,omitempty"`
	Mode      string    `json:"mode,omitempty"`
	Status    string    `json:"status,omitempty"`
	LegacyDir bool      `json:"legacy_dir,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// InvestigationLayout resolves the canonical local-first investigation directory
// layout:
//
//	investigations/<id>/
//	  investigation.json
//	  plan.json
//	  events.jsonl
//	  report.md
//	  evidence/
//	  executions/
//	  artifacts/
type InvestigationLayout struct {
	Root          string
	MetaPath      string
	PlanPath      string
	EventsPath    string
	ReportPath    string
	EvidenceDir   string
	ExecutionsDir string
	ArtifactsDir  string
}

// NewInvestigationLayout returns the canonical layout paths for id under baseDir.
func NewInvestigationLayout(baseDir, id string) (InvestigationLayout, error) {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return InvestigationLayout{}, fmt.Errorf("%w: invalid investigation id %q", ErrInvalidPath, id)
	}
	root := filepath.Join(baseDir, "investigations", id)
	return layoutAt(root), nil
}

func layoutAt(root string) InvestigationLayout {
	return InvestigationLayout{
		Root:          root,
		MetaPath:      filepath.Join(root, "investigation.json"),
		PlanPath:      filepath.Join(root, "plan.json"),
		EventsPath:    filepath.Join(root, "events.jsonl"),
		ReportPath:    filepath.Join(root, "report.md"),
		EvidenceDir:   filepath.Join(root, "evidence"),
		ExecutionsDir: filepath.Join(root, "executions"),
		ArtifactsDir:  filepath.Join(root, "artifacts"),
	}
}

// Init creates all canonical directories for the investigation layout.
func (l InvestigationLayout) Init() error {
	for _, dir := range []string{l.Root, l.EvidenceDir, l.ExecutionsDir, l.ArtifactsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// SaveMetadata writes investigation.json atomically.
func (l InvestigationLayout) SaveMetadata(meta InvestigationMeta) error {
	if err := l.Init(); err != nil {
		return err
	}
	now := time.Now().UTC()
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	tmp := l.MetaPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.MetaPath)
}

// LoadMetadata reads investigation.json from the layout.
func (l InvestigationLayout) LoadMetadata() (InvestigationMeta, error) {
	b, err := os.ReadFile(l.MetaPath)
	if err != nil {
		return InvestigationMeta{}, err
	}
	var meta InvestigationMeta
	if err := json.Unmarshal(b, &meta); err != nil {
		return InvestigationMeta{}, err
	}
	return meta, nil
}

// OpenLegacyOrCanonical safely opens either a canonical investigation directory
// (with investigation.json) or an existing legacy session directory without
// modifying it on disk.
func OpenLegacyOrCanonical(dir string) (InvestigationLayout, InvestigationMeta, error) {
	if strings.TrimSpace(dir) == "" {
		return InvestigationLayout{}, InvestigationMeta{}, ErrInvalidPath
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return InvestigationLayout{}, InvestigationMeta{}, fmt.Errorf("%w: %q is not a directory", ErrInvalidPath, dir)
	}
	l := layoutAt(dir)
	meta, err := l.LoadMetadata()
	if err == nil {
		return l, meta, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return l, InvestigationMeta{}, err
	}
	return l, InvestigationMeta{
		ID:        filepath.Base(dir),
		LegacyDir: true,
		Status:    "legacy",
	}, nil
}

// RecordLesson persists a FailureMemory lesson into MemoryStore with full
// provenance. Returned lessons are contextual suggestions only.
func (m *MemoryStore) RecordLesson(topicKey, title string, prov LessonProvenance) error {
	if m == nil {
		return errors.New("intel: nil memory store")
	}
	content := strings.TrimSpace(prov.Description)
	if prov.CorrectiveTechnique != "" {
		content += " | Corrective: " + strings.TrimSpace(prov.CorrectiveTechnique)
	}
	return m.AddEntry(MemoryEntry{
		Section:  SectionLessonsLearned,
		Source:   SourceExecutionFailure,
		TopicKey: topicKey,
		Title:    title,
		Content:  content,
		Lesson:   &prov,
	})
}
