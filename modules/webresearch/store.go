package webresearch

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Store persists web research artifacts under a run directory.
// It is not an investigation state owner; it stores research records for one investigation run.
type Store struct {
	Dir string // <run>/research
}

func NewStore(runDir string) *Store {
	return &Store{Dir: filepath.Join(runDir, "research")}
}

func (s *Store) Ensure() error {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return errors.New("research store dir is empty")
	}
	if err := os.MkdirAll(filepath.Join(s.Dir, "docs"), 0o700); err != nil {
		return err
	}
	return nil
}

func (s *Store) SaveDocument(doc Document, raw []byte) (Document, error) {
	if err := s.Ensure(); err != nil {
		return doc, err
	}
	if doc.ID == "" {
		doc.ID = newID("doc")
	}
	if len(raw) > 0 {
		ext := ".txt"
		ct := normalizeContentType(doc.ContentType)
		switch {
		case strings.Contains(ct, "json"):
			ext = ".json"
		case strings.Contains(ct, "html"):
			ext = ".html"
		case strings.Contains(ct, "xml"):
			ext = ".xml"
		}
		name := sanitizeName(doc.ID) + ext
		path := filepath.Join(s.Dir, "docs", name)
		if err := atomicWriteFile(path, raw, 0o600); err != nil {
			return doc, err
		}
		doc.ArtifactPath = path
	}
	metaPath := filepath.Join(s.Dir, "docs", sanitizeName(doc.ID)+".meta.json")
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return doc, err
	}
	b = append(b, '\n')
	if err := atomicWriteFile(metaPath, b, 0o600); err != nil {
		return doc, err
	}
	if err := appendJSONL(filepath.Join(s.Dir, "documents.jsonl"), doc); err != nil {
		return doc, err
	}
	return doc, nil
}

func (s *Store) SaveQuery(q Query) error             { return s.append("queries.jsonl", q) }
func (s *Store) SaveHit(hit Hit) error               { return s.append("hits.jsonl", hit) }
func (s *Store) SaveFinding(f Finding) error         { return s.append("findings.jsonl", f) }
func (s *Store) SaveCorrelation(c Correlation) error { return s.append("correlations.jsonl", c) }

func (s *Store) append(name string, v any) error {
	if err := s.Ensure(); err != nil {
		return err
	}
	return appendJSONL(filepath.Join(s.Dir, name), v)
}

func (s *Store) LoadDocuments() ([]Document, error) {
	var out []Document
	err := readJSONL(filepath.Join(s.Dir, "documents.jsonl"), func(b []byte) error {
		var v Document
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		out = append(out, v)
		return nil
	})
	return out, err
}

func (s *Store) LoadCorrelations() ([]Correlation, error) {
	var out []Correlation
	err := readJSONL(filepath.Join(s.Dir, "correlations.jsonl"), func(b []byte) error {
		var v Correlation
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		out = append(out, v)
		return nil
	})
	return out, err
}

func appendJSONL(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func readJSONL(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if err := fn([]byte(line)); err != nil {
			// best-effort: skip corrupt line
			continue
		}
	}
	return sc.Err()
}

func atomicWriteFile(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir)
	if err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func sanitizeName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "item"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "item"
	}
	if len(out) > 160 {
		out = out[:160]
	}
	return out
}

func (s *Store) ReadArtifact(path string) ([]byte, error) {
	if s == nil || strings.TrimSpace(s.Dir) == "" {
		return nil, errors.New("research store dir is empty")
	}
	// Only allow reads under store dir.
	clean := filepath.Clean(path)
	base := filepath.Clean(s.Dir) + string(os.PathSeparator)
	if clean != filepath.Clean(s.Dir) && !strings.HasPrefix(clean, base) {
		return nil, fmt.Errorf("artifact path outside store: %s", path)
	}
	return os.ReadFile(clean)
}
