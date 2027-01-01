package intel_test

import (
	"os"
	"path/filepath"
	"testing"

	"caesar-osm/modules/intel"
)

func TestInvestigationLayoutAndLegacyCompat(t *testing.T) {
	base := t.TempDir()
	layout, err := intel.NewInvestigationLayout(base, "inv-001")
	if err != nil {
		t.Fatalf("NewInvestigationLayout: %v", err)
	}
	if err := layout.SaveMetadata(intel.InvestigationMeta{
		ID:     "inv-001",
		Scope:  "127.0.0.1",
		Mode:   "autonomous",
		Status: "active",
	}); err != nil {
		t.Fatalf("SaveMetadata: %v", err)
	}
	for _, dir := range []string{layout.EvidenceDir, layout.ExecutionsDir, layout.ArtifactsDir} {
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("expected dir %s to exist", dir)
		}
	}
	opened, meta, err := intel.OpenLegacyOrCanonical(layout.Root)
	if err != nil || meta.ID != "inv-001" || meta.LegacyDir || opened.PlanPath == "" {
		t.Fatalf("unexpected canonical open: meta=%+v err=%v", meta, err)
	}

	legacyDir := filepath.Join(base, "old-session")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("mkdir legacy: %v", err)
	}
	_, legacyMeta, err := intel.OpenLegacyOrCanonical(legacyDir)
	if err != nil || !legacyMeta.LegacyDir || legacyMeta.ID != "old-session" {
		t.Fatalf("unexpected legacy open: meta=%+v err=%v", legacyMeta, err)
	}

	// Single dots in IDs should be permitted; traversal/separators must be rejected.
	if _, err := intel.NewInvestigationLayout(base, "inv.2027.01"); err != nil {
		t.Fatalf("expected dotted investigation id to be allowed, got: %v", err)
	}
	for _, bad := range []string{"", "../escape", "a/b", `a\b`, "a..b"} {
		if _, err := intel.NewInvestigationLayout(base, bad); err == nil {
			t.Fatalf("expected invalid investigation id %q to be rejected", bad)
		}
	}
}

func TestRecordLessonProvenance(t *testing.T) {
	ms, _, err := intel.OpenMemoryStore(t.TempDir())
	if err != nil {
		t.Fatalf("OpenMemoryStore: %v", err)
	}
	err = ms.RecordLesson("tool:ffuf:timeout", "ffuf rate limit timeout", intel.LessonProvenance{
		Description:         "ffuf timed out with default thread count against lab target",
		Context:             "local web lab",
		TaskType:            "http-enumeration",
		RootCause:           "rate limit triggered",
		AttemptedApproaches: []string{"ffuf -t 40"},
		CorrectiveTechnique: "reduce threads to 5 and add delay",
		VerificationStatus:  "verified",
		Source:              "execution_failure",
		Confidence:          0.85,
	})
	if err != nil {
		t.Fatalf("RecordLesson: %v", err)
	}
	entries := ms.Entries()
	if len(entries) != 1 || entries[0].Lesson == nil {
		t.Fatalf("expected persisted lesson provenance, got %+v", entries)
	}
	if entries[0].Lesson.RootCause != "rate limit triggered" {
		t.Fatalf("unexpected root cause: %+v", entries[0].Lesson)
	}
}
