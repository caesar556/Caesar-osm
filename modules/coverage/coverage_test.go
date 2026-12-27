package coverage

import "testing"

func TestMatrixLifecycleAndFingerprintSeeding(t *testing.T) {
	m := NewMatrix()
	added := m.SeedFromFingerprint("https://api.test", "/graphql", "query", []string{"GraphQL", "Node.js"})
	if len(added) < 2 {
		t.Fatalf("expected >= 2 seeded cells, got %d", len(added))
	}

	m.Upsert(CoverageCell{
		Asset:     "https://api.test",
		Endpoint:  "/users/2",
		Parameter: "id",
		VulnClass: "idor",
		Priority:  0.95,
		Status:    StatusUntested,
	})

	top, ok := m.NextCell("https://api.test")
	if !ok {
		t.Fatalf("expected next cell")
	}
	if top.Endpoint != "/users/2" || top.VulnClass != "idor" {
		t.Fatalf("expected highest priority /users/2 idor, got %+v", top)
	}

	// Mark tested_negative -> NextCell advances to next candidate.
	top.Assessment = "request executed and access was denied"
	top.Outcome = "NEGATIVE"
	top.Evidence = []EvidenceRef{{ExecID: "e-test"}}
	m.Record(top, StatusTestedNegative)
	next, ok := m.NextCell("https://api.test")
	if !ok || next.ID == top.ID {
		t.Fatalf("expected NextCell to advance after recording tested_negative, got %+v", next)
	}

	st := m.Stats()
	if st.Total < 3 || st.TestedNegative != 1 || st.CompletionPct <= 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}

	if div, _ := DetectDivergence(next, "shell", "curl https://other.test/robots.txt"); !div {
		t.Fatalf("expected divergence when targeting unrelated endpoint")
	}
	if div, _ := DetectDivergence(next, "http", "POST "+next.Endpoint); div {
		t.Fatalf("expected alignment when targeting %s", next.Endpoint)
	}
}
