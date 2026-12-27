package webresearch

import (
	"strings"
	"testing"
)

func TestQueryBuilder_EvidenceDrivenNextJS(t *testing.T) {
	b := QueryBuilder{MaxQueries: 8}
	plan := b.Build(Evidence{
		InvestigationID: "inv1",
		TargetScope:     []string{"example.com"},
		Technologies:    []TechObservation{{Product: "Next.js", Version: "14.1.0", Feature: "Server Actions"}},
		KnowledgeGap:    "Can Server Actions be abused for auth bypass?",
	})
	if len(plan.Queries) == 0 {
		t.Fatalf("expected queries")
	}
	var hasDocs, hasAdvisory, hasWriteup, hasTarget bool
	for _, q := range plan.Queries {
		text := strings.ToLower(q.Text)
		if strings.Contains(text, "nextjs.org/docs") {
			hasDocs = true
		}
		if strings.Contains(text, "nvd.nist.gov") || strings.Contains(text, "github.com/advisories") {
			hasAdvisory = true
		}
		if strings.Contains(text, "writeup") || strings.Contains(text, "proof of concept") || strings.Contains(text, "exploit") {
			hasWriteup = true
		}
		if strings.Contains(text, "site:example.com") {
			hasTarget = true
		}
		if strings.Contains(text, "how to hack") {
			t.Fatalf("generic hack query emitted: %s", q.Text)
		}
		// every query should have evidence token
		if !strings.Contains(text, "next") && !strings.Contains(text, "server actions") && !strings.Contains(text, "example.com") {
			t.Fatalf("query missing evidence token: %s", q.Text)
		}
	}
	if !hasDocs || !hasAdvisory || !hasWriteup {
		t.Fatalf("missing intent coverage docs=%v advisory=%v writeup=%v", hasDocs, hasAdvisory, hasWriteup)
	}
	if !hasTarget {
		t.Fatalf("expected in-scope target exposure dork")
	}
}

func TestQueryBuilder_NoEvidenceNoGenericQueries(t *testing.T) {
	b := QueryBuilder{}
	plan := b.Build(Evidence{})
	if len(plan.Queries) != 0 {
		t.Fatalf("expected no queries, got %+v", plan.Queries)
	}
}

func TestQueryBuilder_TargetExposureOnlyInScope(t *testing.T) {
	b := QueryBuilder{MaxQueries: 10}
	plan := b.Build(Evidence{
		TargetScope:  []string{"https://app.example.com"},
		Technologies: []TechObservation{{Product: "nginx", Version: "1.18.0"}},
	})
	for _, q := range plan.Queries {
		if q.Intent == IntentTargetExposure && !strings.Contains(strings.ToLower(q.Text), "site:app.example.com") {
			t.Fatalf("target exposure query escaped scope: %s", q.Text)
		}
	}
}

func TestDorkString(t *testing.T) {
	d := Dork{Site: []string{"nextjs.org/docs"}, Exact: []string{"Server Actions"}, InURL: []string{"api"}}
	s := d.String()
	if !strings.Contains(s, "site:nextjs.org/docs") || !strings.Contains(s, "inurl:api") || !strings.Contains(s, "\"Server Actions\"") {
		t.Fatalf("dork=%q", s)
	}
}
