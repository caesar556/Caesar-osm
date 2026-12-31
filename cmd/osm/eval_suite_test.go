package main

import (
	"caesar-osm/modules/eval"
	"context"
	"strings"
	"testing"
	"time"
)

// TestEvalSuiteDeterministic runs every registered offline evaluation case and
// fails the test suite on any regression in agent behavior.
func TestEvalSuiteDeterministic(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res := eval.Run(ctx, nil, false, "go test (offline deterministic fixtures)")
	t.Logf("evaluation: total=%d pass=%d fail=%d skipped=%d blocked=%d inconclusive=%d overall=%s",
		res.Totals.Total, res.Totals.Passed, res.Totals.Failed, res.Totals.Skipped,
		res.Totals.Blocked, res.Totals.Inconclusive, res.Scorecard.OverallLabel)
	for _, r := range res.Results {
		if r.Status == eval.StatusFail {
			t.Errorf("%s %s FAILED: expected=%q actual=%q notes=%q",
				r.Category, r.ID, r.Expected, r.Actual, r.Notes)
		}
	}
	if res.Totals.Passed < 20 {
		t.Fatalf("insufficient passing evaluation cases: %d", res.Totals.Passed)
	}
	if !strings.Contains(res.Scorecard.OverallLabel, "%") {
		t.Fatalf("expected a calculated scorecard, got %q", res.Scorecard.OverallLabel)
	}
}
