package webresearch

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore_SaveAndLoadDocument(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	doc := Document{ID: "doc-1", URL: "https://example.com/a", FinalURL: "https://example.com/a", StatusCode: 200, ContentType: "text/html", RetrievalStatus: RetrievalFull, ExtractedText: "hello", RetrievedAt: time.Now().UTC()}
	saved, err := s.SaveDocument(doc, []byte("<html>hello</html>"))
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if saved.ArtifactPath == "" {
		t.Fatalf("expected artifact path")
	}
	b, err := os.ReadFile(saved.ArtifactPath)
	if err != nil {
		t.Fatalf("read artifact: %v", err)
	}
	if string(b) != "<html>hello</html>" {
		t.Fatalf("artifact content: %q", string(b))
	}
	meta := filepath.Join(dir, "research", "docs", "doc-1.meta.json")
	if _, err := os.Stat(meta); err != nil {
		t.Fatalf("meta missing: %v", err)
	}
	docs, err := s.LoadDocuments()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(docs) != 1 || docs[0].URL != doc.URL || docs[0].RetrievalStatus != RetrievalFull {
		t.Fatalf("docs: %+v", docs)
	}
}

func TestStore_AppendAndLoadCorrelations(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	c := Correlation{ID: "c1", FindingID: "f1", InvestigationID: "inv1", Status: CorrelationRelevantNeedsValidation, Rationale: "version unknown", NextStep: "confirm version", CreatedAt: time.Now().UTC()}
	if err := s.SaveCorrelation(c); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.LoadCorrelations()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got) != 1 || got[0].Status != CorrelationRelevantNeedsValidation {
		t.Fatalf("got: %+v", got)
	}
}

func TestStore_ReadArtifactOutsideStoreBlocked(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.Ensure(); err != nil {
		t.Fatal(err)
	}
	_, err := s.ReadArtifact(filepath.Join(dir, "other.txt"))
	if err == nil {
		t.Fatalf("expected error")
	}
}
