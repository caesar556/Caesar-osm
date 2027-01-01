package webresearch_test

import (
	"context"
	"testing"
	"time"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/events"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/runtime"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/webresearch"
)

type fakeResearchRT struct {
	items   []runtime.ResearchItem
	emitted []events.Event
	execCnt int
	evCount int
}

func (f *fakeResearchRT) ResolveTool(_ context.Context, capName string) (runtime.ToolHandle, error) {
	return runtime.ToolHandle{Capability: capName, Available: false}, nil
}
func (f *fakeResearchRT) Exec(_ context.Context, _ runtime.ExecRequest) (runtime.ExecResult, error) {
	f.execCnt++
	return runtime.ExecResult{Ran: true}, nil
}
func (f *fakeResearchRT) CheckScope(_ string) scope.Decision { return scope.Decision{Allowed: true} }
func (f *fakeResearchRT) RecordEvidence(_ evidence.Obs) (string, error) {
	f.evCount++
	return "ev-ref-1", nil
}
func (f *fakeResearchRT) EmitEvent(ev events.Event)            { f.emitted = append(f.emitted, ev) }
func (f *fakeResearchRT) Context() runtime.InvestigationContext {
	return runtime.InvestigationContext{InvestigationID: "inv-res"}
}
func (f *fakeResearchRT) Research(_ context.Context, _ string) ([]runtime.ResearchItem, error) {
	return f.items, nil
}

func TestResearchReferenceTrustBoundary(t *testing.T) {
	doc := webresearch.Document{
		URL:           "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
		Title:         "CVE-2024-0001",
		RetrievedAt:   time.Now().UTC(),
		ExtractedText: "Copied flag CTF{not_proof_from_writeup}",
	}
	ref := webresearch.FromDocument(doc, webresearch.SourceNVD, 0.9, "authoritative NVD record")
	rec := ref.ToEvidenceRecord("ref-1", "inv-1", "task-1")
	if rec.Category != evidence.CategoryResearchReference {
		t.Fatalf("expected CategoryResearchReference, got %s", rec.Category)
	}
	if rec.Trust != evidence.TrustExternalRef {
		t.Fatalf("expected TrustExternalRef, got %s", rec.Trust)
	}
	if rec.CanProveTargetClaim() {
		t.Fatal("research reference must NEVER satisfy target verification claims")
	}
}

func TestResearchRuntimeEngineNeverExecsUntrustedContent(t *testing.T) {
	eng := webresearch.NewRuntimeEngine()
	if eng.Name() != "research" {
		t.Fatalf("expected name research, got %q", eng.Name())
	}
	rt := &fakeResearchRT{
		items: []runtime.ResearchItem{
			{
				URL:         "https://example.org/advisory",
				Title:       "Advisory",
				SourceType:  string(webresearch.SourceVendorAdvisory),
				Snippet:     "$(rm -rf /); echo CTF{fake}",
				Reliability: "vendor",
				RetrievedAt: time.Now().UTC(),
			},
		},
	}

	res, err := eng.Execute(context.Background(), blackboard.Task{
		ID:           "t-res",
		Engine:       "research",
		Capabilities: []string{"cve-research"},
		Text:         "CVE-2024-0001 advisory",
	}, rt)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Status != blackboard.TaskCompleted {
		t.Fatalf("expected TaskCompleted, got %s", res.Status)
	}
	if rt.execCnt != 0 {
		t.Fatalf("research engine must NEVER pass untrusted content to Exec; execCnt=%d", rt.execCnt)
	}
	if canProve, _ := res.Outputs["can_prove_target_claim"].(bool); canProve {
		t.Fatal("research engine output must not claim target proof")
	}
	if len(rt.emitted) == 0 || rt.emitted[0].Type != events.EvidenceRecorded {
		t.Fatalf("expected evidence.recorded event, got %+v", rt.emitted)
	}
	if v, ok := rt.emitted[0].Payload["can_prove_target_claim"].(bool); !ok || v {
		t.Fatalf("expected payload can_prove_target_claim=false, got %+v", rt.emitted[0].Payload)
	}
}
