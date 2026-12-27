package webresearch

import (
	"encoding/json"
	"testing"
	"time"
)

func TestTypesJSONRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	q := Query{ID: "q1", InvestigationID: "inv1", Text: "site:nextjs.org/docs server actions security", Intent: IntentDocs, EvidenceBasis: "Next.js 14.x Server Actions", Dork: true, CreatedAt: now}
	b, err := json.Marshal(q)
	if err != nil {
		t.Fatalf("marshal query: %v", err)
	}
	var got Query
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal query: %v", err)
	}
	if got.Text != q.Text || got.Intent != IntentDocs || !got.Dork {
		t.Fatalf("query round trip mismatch: %+v", got)
	}

	hit := Hit{ID: "h1", QueryID: "q1", Provider: "google", Title: "Docs", URL: "https://nextjs.org/docs", Snippet: "server actions", Rank: 1, DiscoveredAt: now}
	b, err = json.Marshal(hit)
	if err != nil {
		t.Fatalf("marshal hit: %v", err)
	}
	var gotHit Hit
	if err := json.Unmarshal(b, &gotHit); err != nil {
		t.Fatalf("unmarshal hit: %v", err)
	}
	if gotHit.URL != hit.URL || gotHit.Provider != "google" {
		t.Fatalf("hit round trip mismatch: %+v", gotHit)
	}

	doc := Document{ID: "d1", QueryID: "q1", HitID: "h1", URL: hit.URL, FinalURL: hit.URL, StatusCode: 200, ContentType: "text/html", RetrievalStatus: RetrievalFull, ExtractedText: "Server Actions security", BodyHash: "abc", RetrievedAt: now}
	b, err = json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal doc: %v", err)
	}
	var gotDoc Document
	if err := json.Unmarshal(b, &gotDoc); err != nil {
		t.Fatalf("unmarshal doc: %v", err)
	}
	if gotDoc.RetrievalStatus != RetrievalFull || gotDoc.BodyHash != "abc" {
		t.Fatalf("doc round trip mismatch: %+v", gotDoc)
	}

	finding := Finding{ID: "f1", DocumentID: "d1", URL: doc.URL, SourceKind: SourceOfficialDocs, ClaimKind: ClaimFact, Technology: "Next.js", AffectedVersions: []string{"14.x"}, CVEs: []string{"CVE-2024-0001"}, Confidence: 0.8, ExtractedAt: now}
	b, err = json.Marshal(finding)
	if err != nil {
		t.Fatalf("marshal finding: %v", err)
	}
	var gotFinding Finding
	if err := json.Unmarshal(b, &gotFinding); err != nil {
		t.Fatalf("unmarshal finding: %v", err)
	}
	if gotFinding.SourceKind != SourceOfficialDocs || gotFinding.ClaimKind != ClaimFact {
		t.Fatalf("finding round trip mismatch: %+v", gotFinding)
	}

	corr := Correlation{ID: "c1", FindingID: "f1", InvestigationID: "inv1", Status: CorrelationRelevantNeedsValidation, Confidence: 0.6, VersionMatch: "unknown", MissingEvidence: []string{"exact patch version"}, NextStep: "confirm version and feature presence", CreatedAt: now}
	b, err = json.Marshal(corr)
	if err != nil {
		t.Fatalf("marshal correlation: %v", err)
	}
	var gotCorr Correlation
	if err := json.Unmarshal(b, &gotCorr); err != nil {
		t.Fatalf("unmarshal correlation: %v", err)
	}
	if gotCorr.Status != CorrelationRelevantNeedsValidation || gotCorr.VersionMatch != "unknown" {
		t.Fatalf("correlation round trip mismatch: %+v", gotCorr)
	}
}

func TestContextKindConstants(t *testing.T) {
	if ContextTargetScope == ContextPublicResearch {
		t.Fatalf("context kinds must be distinct")
	}
	if RetrievalFull == RetrievalFailed || RetrievalFailed == RetrievalBlocked {
		t.Fatalf("retrieval statuses must be distinct")
	}
	if CorrelationRelevantSupported == CorrelationNotApplicable {
		t.Fatalf("correlation statuses must be distinct")
	}
}
