package webresearch

import (
	"crypto/sha256"
	"encoding/hex"
	"time"

	"caesar-osm/modules/evidence"
)

// ResearchReference is the standardized external knowledge record returned by
// the Research Engine (§5.5, §10.2). It feeds hypotheses and suggests tests,
// and can NEVER satisfy target verification claims directly.
type ResearchReference struct {
	URL              string     `json:"url"`
	Title            string     `json:"title,omitempty"`
	SourceType       SourceKind `json:"source_type,omitempty"`
	RetrievedAt      time.Time  `json:"retrieved_at"`
	ExtractedContent string     `json:"extracted_content,omitempty"`
	Relevance        float64    `json:"relevance,omitempty"`
	ReliabilityNotes string     `json:"reliability_notes,omitempty"`
}

// FromDocument converts a retrieved public Document into a ResearchReference.
func FromDocument(doc Document, sourceType SourceKind, relevance float64, notes string) ResearchReference {
	if sourceType == "" {
		sourceType = SourceOther
	}
	return ResearchReference{
		URL:              doc.URL,
		Title:            doc.Title,
		SourceType:       sourceType,
		RetrievedAt:      doc.RetrievedAt,
		ExtractedContent: doc.ExtractedText,
		Relevance:        relevance,
		ReliabilityNotes: notes,
	}
}

// ToEvidenceRecord converts r into a provenance-tracked evidence.Record whose
// Category and Trust strictly prohibit proving target claims.
func (r ResearchReference) ToEvidenceRecord(id, invID, taskID string) evidence.Record {
	sum := sha256.Sum256([]byte(r.URL + "\n" + r.ExtractedContent))
	ts := r.RetrievedAt
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	return evidence.Record{
		ID:              id,
		InvestigationID: invID,
		TaskID:          taskID,
		Category:        evidence.CategoryResearchReference,
		Source:          r.URL,
		ContentHash:     hex.EncodeToString(sum[:]),
		Trust:           evidence.TrustExternalRef,
		Timestamp:       ts,
	}
}
