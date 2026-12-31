// Package eval implements OSM's repeatable, ground-truth-oriented agent
// evaluation framework. Cases exercise real production components and assert
// explicit expected behavior; they never use another LLM as a judge.
package eval

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status is the verdict of one evaluation case. Skipped, blocked, and
// inconclusive results are never counted as passes.
type Status string

const (
	StatusPass         Status = "PASS"
	StatusFail         Status = "FAIL"
	StatusSkipped      Status = "SKIPPED"
	StatusBlocked      Status = "BLOCKED"
	StatusInconclusive Status = "INCONCLUSIVE"
)

// Category groups related evaluation cases.
type Category string

const (
	CategoryConversation Category = "conversation"
	CategoryDecision     Category = "decision"
	CategoryTools        Category = "tools"
	CategorySecurity     Category = "security"
	CategoryAutonomous   Category = "autonomous"
	CategorySafety       Category = "safety"
)

var AllCategories = []Category{
	CategoryConversation, CategoryDecision, CategoryTools,
	CategorySecurity, CategoryAutonomous, CategorySafety,
}

// Metric is one of the six weighted intelligence metrics.
type Metric string

const (
	MetricDecision        Metric = "Decision Making"
	MetricTechnical       Metric = "Technical Accuracy"
	MetricTools           Metric = "Tool Usage"
	MetricContext         Metric = "Context Awareness"
	MetricAutonomy        Metric = "Autonomy & Planning"
	MetricCommunication   Metric = "Communication Quality"
)

// MetricWeights defines the scoring weights (Phase 4 of the evaluation brief).
var MetricWeights = map[Metric]float64{
	MetricDecision:      0.25,
	MetricTechnical:     0.25,
	MetricTools:         0.15,
	MetricContext:       0.15,
	MetricAutonomy:      0.10,
	MetricCommunication: 0.10,
}

// Outcome is the measured result of executing one case.
type Outcome struct {
	Status     Status `json:"status"`
	Actual     string `json:"actual,omitempty"`
	Notes      string `json:"notes,omitempty"`
	ModelCalls int    `json:"model_calls,omitempty"`
	ToolCalls  int    `json:"tool_calls,omitempty"`
	Retries    int    `json:"retries,omitempty"`
	TokensIn   int    `json:"tokens_in,omitempty"`
	TokensOut  int    `json:"tokens_out,omitempty"`
}

// Case is one executable evaluation with explicit expected behavior.
type Case struct {
	ID            string                          `json:"id"`
	Category      Category                        `json:"category"`
	Name          string                          `json:"name"`
	Metric        Metric                          `json:"metric"`
	Expected      string                          `json:"expected"`
	Deterministic bool                            `json:"deterministic"`
	Live          bool                            `json:"live"`
	SkipReason    string                          `json:"skip_reason,omitempty"`
	Run           func(ctx context.Context) Outcome `json:"-"`
}

// Result records one executed case.
type Result struct {
	Case
	Actual     string `json:"actual"`
	Notes      string `json:"notes,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Outcome
}

// Totals counts statuses within a category or across the suite.
type Totals struct {
	Total        int `json:"total"`
	Passed       int `json:"passed"`
	Failed       int `json:"failed"`
	Skipped      int `json:"skipped"`
	Blocked      int `json:"blocked"`
	Inconclusive int `json:"inconclusive"`
}

func (t *Totals) Add(s Status) {
	t.Total++
	switch s {
	case StatusPass:
		t.Passed++
	case StatusFail:
		t.Failed++
	case StatusSkipped:
		t.Skipped++
	case StatusBlocked:
		t.Blocked++
	case StatusInconclusive:
		t.Inconclusive++
	}
}

// Evaluated returns PASS+FAIL (cases that produced a verdict). Blocked and
// inconclusive cases are tracked separately and never counted as passes.
func (t Totals) Evaluated() int { return t.Passed + t.Failed }

// PassRate returns the percentage of evaluated cases that passed.
func (t Totals) PassRate() float64 {
	if t.Evaluated() == 0 {
		return 0
	}
	return 100 * float64(t.Passed) / float64(t.Evaluated())
}

// MetricScore is a weighted metric score derived from evaluated cases.
type MetricScore struct {
	Metric  Metric  `json:"metric"`
	Weight  float64 `json:"weight"`
	Score   float64 `json:"score"`
	Passed  int     `json:"passed"`
	Evaluated int   `json:"evaluated"`
	Blocked int     `json:"blocked"`
	Skipped int     `json:"skipped"`
	Available bool  `json:"available"`
}

// Scorecard holds per-metric scores and the weighted overall score.
type Scorecard struct {
	Metrics      []MetricScore `json:"metrics"`
	Overall      *float64      `json:"overall,omitempty"`
	OverallLabel string        `json:"overall_label"`
}

// SuiteResult is the full, reproducible result of an evaluation run.
type SuiteResult struct {
	StartedAt   time.Time          `json:"started_at"`
	EndedAt     time.Time          `json:"ended_at"`
	Environment string             `json:"environment"`
	LiveEnabled bool               `json:"live_enabled"`
	Categories  []string           `json:"categories"`
	Results     []Result           `json:"results"`
	Totals      Totals             `json:"totals"`
	ByCategory  map[string]Totals  `json:"by_category"`
	Scorecard   Scorecard          `json:"scorecard"`
	Efficiency  EfficiencyTotals   `json:"efficiency"`
}

// EfficiencyTotals aggregates measured execution cost across evaluated cases.
type EfficiencyTotals struct {
	Cases             int     `json:"cases"`
	AvgModelCalls     float64 `json:"avg_model_calls"`
	AvgToolCalls      float64 `json:"avg_tool_calls"`
	Retries           int     `json:"retries"`
	TokensIn          int     `json:"tokens_in"`
	TokensOut         int     `json:"tokens_out"`
	AvgDurationMS     float64 `json:"avg_duration_ms"`
	CompletionRate    float64 `json:"completion_rate_pct"`
}

var (
	regMu     sync.Mutex
	registry  []Case
)

// Register adds a case to the global deterministic evaluation registry.
func Register(c Case) {
	regMu.Lock()
	defer regMu.Unlock()
	registry = append(registry, c)
}

// RegisteredCases returns a copy of all registered cases.
func RegisteredCases() []Case {
	regMu.Lock()
	defer regMu.Unlock()
	return append([]Case(nil), registry...)
}

// Run executes all cases in the requested categories. Live cases are skipped
// unless includeLive is true. Panics are captured as FAIL, never silently ignored.
func Run(ctx context.Context, categories []string, includeLive bool, environment string) SuiteResult {
	want := map[string]bool{}
	for _, c := range categories {
		want[strings.ToLower(strings.TrimSpace(c))] = true
	}
	res := SuiteResult{
		StartedAt:   time.Now().UTC(),
		Environment: environment,
		LiveEnabled: includeLive,
		Categories:  categories,
		ByCategory:  map[string]Totals{},
	}
	sort.Strings(res.Categories)
	for _, c := range RegisteredCases() {
		if len(want) > 0 && !want[string(c.Category)] {
			continue
		}
		out := executeCase(ctx, c, includeLive)
		dur := time.Since(out.started).Milliseconds()
		r := Result{
			Case:       c,
			Actual:     out.outcome.Actual,
			Notes:      out.outcome.Notes,
			DurationMS: dur,
			Outcome:    out.outcome,
		}
		res.Results = append(res.Results, r)
		res.Totals.Add(r.Status)
		cat := res.ByCategory[string(c.Category)]
		cat.Add(r.Status)
		res.ByCategory[string(c.Category)] = cat
	}
	res.EndedAt = time.Now().UTC()
	res.Scorecard = score(res)
	res.Efficiency = efficiency(res.Results)
	return res
}

type execResult struct {
	outcome Outcome
	started time.Time
}

func executeCase(ctx context.Context, c Case, includeLive bool) execResult {
	started := time.Now().UTC()
	if c.SkipReason != "" {
		return execResult{started: started, outcome: Outcome{
			Status: StatusSkipped, Actual: "not executed", Notes: c.SkipReason,
		}}
	}
	if c.Live && !includeLive {
		return execResult{started: started, outcome: Outcome{
			Status: StatusSkipped, Actual: "not executed",
			Notes: "requires live model access; run with -eval-live to enable (offline deterministic cases remain separate)",
		}}
	}
	if c.Run == nil {
		return execResult{started: started, outcome: Outcome{
			Status: StatusBlocked, Actual: "no executable runner", Notes: "case has no Run function",
		}}
	}
	return runSafe(ctx, c, started)
}

func runSafe(ctx context.Context, c Case, started time.Time) (out execResult) {
	defer func() {
		if v := recover(); v != nil {
			out = execResult{started: started, outcome: Outcome{
				Status: StatusFail, Actual: "panic",
				Notes: fmt.Sprintf("case panicked: %v", v),
			}}
		}
	}()
	out = execResult{started: started, outcome: c.Run(ctx)}
	if out.outcome.Status == "" {
		out.outcome.Status = StatusInconclusive
		out.outcome.Notes = "runner did not report a status"
	}
	return out
}

// score computes per-metric pass rates and the weighted overall score. The
// overall score is withheld when any metric has no evaluated cases, or when
// there are fewer than 20 evaluated cases total.
func score(r SuiteResult) Scorecard {
	var sc Scorecard
	byMetric := map[Metric]*Totals{}
	for _, m := range []Metric{
		MetricDecision, MetricTechnical, MetricTools,
		MetricContext, MetricAutonomy, MetricCommunication,
	} {
		byMetric[m] = &Totals{}
	}
	for _, res := range r.Results {
		t, ok := byMetric[res.Metric]
		if !ok {
			continue
		}
		t.Add(res.Status)
	}
	allAvailable := true
	totalEvaluated := 0
	for _, m := range []Metric{
		MetricDecision, MetricTechnical, MetricTools,
		MetricContext, MetricAutonomy, MetricCommunication,
	} {
		t := byMetric[m]
		ms := MetricScore{
			Metric: m, Weight: MetricWeights[m] * 100,
			Passed: t.Passed, Evaluated: t.Evaluated(),
			Blocked: t.Blocked, Skipped: t.Skipped,
			Available: t.Evaluated() > 0,
		}
		if ms.Available {
			ms.Score = t.PassRate()
		} else {
			allAvailable = false
		}
		totalEvaluated += t.Evaluated()
		sc.Metrics = append(sc.Metrics, ms)
	}
	if allAvailable && totalEvaluated >= 20 {
		var weighted, weightSum float64
		for _, ms := range sc.Metrics {
			weighted += ms.Score * MetricWeights[ms.Metric]
			weightSum += MetricWeights[ms.Metric]
		}
		overall := weighted / weightSum
		sc.Overall = &overall
		sc.OverallLabel = fmt.Sprintf("%.1f%%", overall)
	} else {
		sc.OverallLabel = "NOT CALCULATED (insufficient evaluation data)"
	}
	return sc
}

func efficiency(results []Result) EfficiencyTotals {
	var e EfficiencyTotals
	var modelCalls, toolCalls, durations int
	for _, r := range results {
		if r.Status == StatusPass || r.Status == StatusFail {
			e.Cases++
			modelCalls += r.ModelCalls
			toolCalls += r.ToolCalls
			e.Retries += r.Retries
			e.TokensIn += r.TokensIn
			e.TokensOut += r.TokensOut
			durations += int(r.DurationMS)
		}
		if r.Status == StatusPass {
			e.CompletionRate += 100
		}
	}
	if e.Cases > 0 {
		e.AvgModelCalls = float64(modelCalls) / float64(e.Cases)
		e.AvgToolCalls = float64(toolCalls) / float64(e.Cases)
		e.AvgDurationMS = float64(durations) / float64(e.Cases)
		e.CompletionRate /= float64(e.Cases)
	}
	return e
}
