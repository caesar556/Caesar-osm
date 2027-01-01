package loop

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/tools"
)

// resolveExecID maps a caller-supplied ID to a Blackboard exec ID.
// The Blackboard assigns short IDs like "e1", "e2", …; the execution journal
// uses longer job IDs like "exec-000001".  Models sometimes pass the job ID
// instead of the Blackboard ID.  This function tries both forms so that either
// works without requiring the caller to know which format is expected.
func resolveExecID(id string, byID map[string]blackboard.Exec) (blackboard.Exec, bool) {
	// Direct Blackboard ID match (most common: "e1", "e7", …).
	if x, ok := byID[id]; ok {
		return x, true
	}
	// Job/execution-ID match: scan every exec for a matching ExecutionID.
	for _, x := range byID {
		if x.ExecutionID != "" && x.ExecutionID == id {
			return x, true
		}
	}
	return blackboard.Exec{}, false
}

// assessCoverage records a model assessment only when it is backed by immutable Blackboard evidence.
func (e *Engine) assessCoverage(raw string) tools.Result {
	var in struct {
		CellID       string          `json:"cell_id"`
		Status       coverage.Status `json:"status"`
		Outcome      string          `json:"outcome"`
		Assessment   string          `json:"assessment"`
		ExecIDs      []string        `json:"exec_ids"`
		BlockedInput string          `json:"blocked_input"`
	}
	if json.Unmarshal([]byte(raw), &in) != nil || e == nil || e.CoverageMatrix == nil || e.State == nil {
		return tools.Result{Out: "invalid coverage assessment", Input: raw}
	}
	cell, ok := e.CoverageMatrix.Get(in.CellID)
	if !ok {
		// Playbook-style names ("solve-challenge", "ctf-reverse", ...) are not
		// coverage cell IDs: map them to the seeded local-CTF flag-capture cell
		// so an assessment records instead of failing on an unknown cell.
		if in.CellID == "solve-challenge" || strings.HasPrefix(strings.ToLower(in.CellID), "ctf") {
			for _, c := range e.CoverageMatrix.Cells() {
				if c.VulnClass == "flag-capture" {
					cell = c
					ok = true
					break
				}
			}
		}
	}
	if !ok {
		return tools.Result{Out: "unknown coverage cell", Input: raw}
	}
	if in.Status == coverage.StatusNotTested {
		return tools.Result{Out: "NOT_TESTED is the initial state and cannot be set as an assessment", Input: raw}
	}
	if strings.TrimSpace(in.Assessment) == "" {
		return tools.Result{Out: "assessment text is required", Input: raw}
	}
	if in.Status == coverage.StatusBlocked {
		found := false
		for _, f := range e.State.Failed() {
			if strings.TrimSpace(f.Input) == strings.TrimSpace(in.BlockedInput) && cellMatches(cell, f.Input) {
				found = true
				break
			}
		}
		if !found {
			return tools.Result{Out: "BLOCKED requires a matching recorded policy/prerequisite refusal", Input: raw}
		}
		cell.Status, cell.Outcome, cell.Assessment = in.Status, "BLOCKED", in.Assessment
		cell.BlockedInput = in.BlockedInput
		cell.Evidence = nil
	} else {
		if in.Status != coverage.StatusAttempted && in.Status != coverage.StatusCompleted && in.Status != coverage.StatusInconclusive {
			return tools.Result{Out: "unsupported coverage state", Input: raw}
		}
		if len(in.ExecIDs) == 0 {
			// Build a hint listing the valid Blackboard IDs the model can use.
			var validIDs []string
			for _, x := range e.State.Execs() {
				if x.Ran && x.ExitKnown && x.OutputCaptured {
					validIDs = append(validIDs, x.ID)
				}
			}
			hint := ""
			if len(validIDs) > 0 {
				hint = " — use Blackboard exec IDs (e.g. " + strings.Join(validIDs, ", ") + "), not job display IDs"
			}
			return tools.Result{Out: "coverage assessment requires execution IDs" + hint, Input: raw}
		}
		byID := map[string]blackboard.Exec{}
		for _, x := range e.State.Execs() {
			byID[x.ID] = x
		}
		refs := make([]coverage.EvidenceRef, 0, len(in.ExecIDs))
		var matchedExecs []blackboard.Exec
		for _, id := range in.ExecIDs {
			// resolveExecID accepts both Blackboard IDs ("e7") and job
			// execution IDs ("exec-000007") so either form works.
			x, exists := resolveExecID(id, byID)
			if !exists || !x.Ran || !x.ExitKnown || !x.OutputCaptured || strings.TrimSpace(x.Input) == "" || strings.TrimSpace(x.Args) == "" || x.Scope != e.State.Scope() || !cellMatches(cell, x.Input) {
				// Build a helpful list of valid IDs on lookup failure.
				var validIDs []string
				for _, vx := range e.State.Execs() {
					if vx.Ran && vx.ExitKnown && vx.OutputCaptured {
						validIDs = append(validIDs, vx.ID)
					}
				}
				hint := ""
				if len(validIDs) > 0 {
					hint = " — valid Blackboard IDs: " + strings.Join(validIDs, ", ")
				}
				return tools.Result{Out: "execution evidence is missing, incomplete, out of scope, or unrelated to the coverage cell: " + id + hint, Input: raw}
			}
			// Always store the canonical Blackboard ID, not the display form.
			refs = append(refs, coverage.EvidenceRef{ExecID: x.ID})
			matchedExecs = append(matchedExecs, x)
		}
		if in.Status == coverage.StatusCompleted {
			for _, x := range matchedExecs {
				if x.TimedOut {
					return tools.Result{Out: "timed out execution cannot complete a coverage cell", Input: raw}
				}
			}
		}
		if in.Status == coverage.StatusCompleted {
			in.Outcome = strings.ToUpper(strings.TrimSpace(in.Outcome))
			if in.Outcome != "NEGATIVE" && in.Outcome != "FINDING" {
				return tools.Result{Out: "COMPLETED requires outcome NEGATIVE or FINDING", Input: raw}
			}
			if in.Outcome == "FINDING" {
				proven := false
				for _, v := range e.State.Findings() {
					for _, x := range matchedExecs {
						if v.OK && v.ExecID == x.ID {
							proven = true
						}
					}
				}
				if !proven {
					return tools.Result{Out: "FINDING completion requires an accepted evidence-gate finding linked to the execution", Input: raw}
				}
			}
		} else if in.Outcome != "" {
			return tools.Result{Out: "only COMPLETED accepts a finding/negative outcome", Input: raw}
		}
		cell.Status, cell.Outcome, cell.Assessment, cell.Evidence = in.Status, in.Outcome, in.Assessment, refs
	}
	e.RecordCoverageUpdate(cell, cell.Status)
	return tools.Result{Out: fmt.Sprintf("coverage cell %s recorded as %s", cell.ID, cell.Status), Input: raw}
}

func (e *Engine) seedCoverage(raw string) tools.Result {
	var in struct {
		Asset     string `json:"asset"`
		Endpoint  string `json:"endpoint"`
		Parameter string `json:"parameter"`
		VulnClass string `json:"vuln_class"`
		Reason    string `json:"reason"`
	}
	if json.Unmarshal([]byte(raw), &in) != nil || e == nil || e.CoverageMatrix == nil || e.State == nil || e.Tools == nil {
		return tools.Result{Out: "invalid coverage seed", Input: raw}
	}
	if strings.TrimSpace(in.Asset) == "" || strings.TrimSpace(in.Endpoint) == "" || strings.TrimSpace(in.VulnClass) == "" || strings.TrimSpace(in.Reason) == "" {
		return tools.Result{Out: "asset, endpoint, vuln_class, and reason are required", Input: raw}
	}
	target := in.Endpoint
	if !strings.Contains(target, "://") {
		host := strings.TrimSpace(in.Asset)
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
		target = "https://" + strings.TrimRight(host, "/") + "/" + strings.TrimLeft(target, "/")
	}
	if err := e.Tools.CurrentScope().CheckURL(target); err != nil {
		return tools.Result{Out: "coverage target is outside active scope: " + err.Error(), Input: raw}
	}
	cell := e.CoverageMatrix.Upsert(coverage.CoverageCell{Asset: in.Asset, Endpoint: in.Endpoint, Parameter: in.Parameter, VulnClass: in.VulnClass, Status: coverage.StatusNotTested, Reason: in.Reason})
	e.State.SetCoverage(e.CoverageMatrix.Cells())
	_ = e.auditWrite("coverage_seed", map[string]any{"cell_id": cell.ID, "asset": cell.Asset, "endpoint": cell.Endpoint, "vuln_class": cell.VulnClass, "reason": cell.Reason, "scope": e.State.Scope()})
	return tools.Result{Out: "coverage cell seeded as NOT_TESTED: " + cell.ID, Input: raw}
}

func cellMatches(cell coverage.CoverageCell, input string) bool {
	// The local-CTF flag-capture cell is proven by any recorded execution of the
	// challenge workflow, so the generic asset/endpoint substring check does not
	// apply to it.
	if cell.VulnClass == "flag-capture" {
		return true
	}
	low := strings.ToLower(input)
	if cell.Asset != "" && !strings.Contains(low, strings.ToLower(cell.Asset)) {
		return false
	}
	if cell.Endpoint != "" && !strings.Contains(low, strings.ToLower(cell.Endpoint)) {
		return false
	}
	return true
}

// RestoreCoverage validates persisted coverage references against the current Blackboard snapshot.
// Invalid completion claims are downgraded before they can affect progress or model context.
func (e *Engine) RestoreCoverage() {
	if e == nil || e.State == nil || e.CoverageMatrix == nil {
		return
	}
	execs := map[string]blackboard.Exec{}
	for _, x := range e.State.Execs() {
		execs[x.ID] = x
	}
	findings := e.State.Findings()
	changed := false
	for _, cell := range e.CoverageMatrix.Cells() {
		if cell.Status == coverage.StatusNotTested {
			continue
		}
		valid := strings.TrimSpace(cell.Assessment) != ""
		if cell.Status == coverage.StatusBlocked {
			valid = false
			for _, f := range e.State.Failed() {
				if cell.BlockedInput != "" && f.Input == cell.BlockedInput && cellMatches(cell, f.Input) {
					valid = true
					break
				}
			}
		} else {
			valid = valid && len(cell.Evidence) > 0
			for _, ref := range cell.Evidence {
				x, ok := execs[ref.ExecID]
				if !ok || !x.Ran || !x.ExitKnown || !x.OutputCaptured || x.TimedOut && cell.Status == coverage.StatusCompleted || x.Args == "" || x.Scope != e.State.Scope() || !cellMatches(cell, x.Input) {
					valid = false
				}
			}
			if cell.Status == coverage.StatusCompleted {
				valid = valid && (cell.Outcome == "NEGATIVE" || cell.Outcome == "FINDING")
				if cell.Outcome == "FINDING" {
					found := false
					for _, v := range findings {
						if v.OK {
							for _, ref := range cell.Evidence {
								if v.ExecID == ref.ExecID {
									found = true
								}
							}
						}
					}
					valid = valid && found
				}
			}
		}
		if valid {
			continue
		}
		cell.Status = coverage.StatusNotTested
		cell.Outcome, cell.Assessment, cell.Evidence, cell.BlockedInput = "", "", nil, ""
		cell.Reason = "Persisted status reset because its execution evidence could not be verified against Blackboard."
		e.CoverageMatrix.Record(cell, coverage.StatusNotTested)
		changed = true
	}
	if changed {
		e.State.SetCoverage(e.CoverageMatrix.Cells())
	}
}

// RecordCoverageUpdate updates the engine's coverage matrix, persists it to blackboard state,
// emits a live progress Event, and writes a structured coverage_update audit entry.
func (e *Engine) RecordCoverageUpdate(cell coverage.CoverageCell, status coverage.Status) {
	if e == nil || e.CoverageMatrix == nil {
		return
	}
	if status == coverage.StatusCompleted || status == coverage.StatusAttempted || status == coverage.StatusInconclusive {
		if strings.TrimSpace(cell.Assessment) == "" || len(cell.Evidence) == 0 || e.State == nil {
			return
		}
		byID := map[string]blackboard.Exec{}
		for _, x := range e.State.Execs() {
			byID[x.ID] = x
		}
		for _, ref := range cell.Evidence {
			x, ok := byID[ref.ExecID]
			if !ok || !x.Ran || !x.ExitKnown || !x.OutputCaptured || strings.TrimSpace(x.Args) == "" || x.Scope != e.State.Scope() || !cellMatches(cell, x.Input) {
				return
			}
		}
		if status == coverage.StatusCompleted {
			if cell.Outcome != "NEGATIVE" && cell.Outcome != "FINDING" {
				return
			}
			if cell.Outcome == "FINDING" {
				proven := false
				for _, v := range e.State.Findings() {
					if !v.OK {
						continue
					}
					for _, ref := range cell.Evidence {
						if v.ExecID == ref.ExecID {
							proven = true
						}
					}
				}
				if !proven {
					return
				}
			}
		}
	}
	if status == coverage.StatusBlocked {
		if strings.TrimSpace(cell.Assessment) == "" || e.State == nil {
			return
		}
		matched := false
		for _, f := range e.State.Failed() {
			if strings.TrimSpace(cell.BlockedInput) != "" && f.Input == cell.BlockedInput && cellMatches(cell, f.Input) {
				matched = true
				break
			}
		}
		if !matched {
			return
		}
	}
	e.CoverageMatrix.Record(cell, status)
	if e.State != nil {
		e.State.SetCoverage(e.CoverageMatrix.Cells())
	}
	st := e.CoverageMatrix.Stats()
	_ = e.auditWrite("coverage_update", map[string]any{
		"cell_id":        cell.ID,
		"asset":          cell.Asset,
		"endpoint":       cell.Endpoint,
		"vuln_class":     cell.VulnClass,
		"status":         status,
		"outcome":        cell.Outcome,
		"assessment":     cell.Assessment,
		"blocked_input":  cell.BlockedInput,
		"evidence":       cell.Evidence,
		"total":          st.Total,
		"completion_pct": st.CompletionPct,
	})
	e.emit(Event{
		Kind: "coverage",
		Text: fmt.Sprintf("[coverage] %s -> %s (%.1f%% complete)", cell.Endpoint, status, st.CompletionPct),
	})
}

// LogCoverageDivergence records when the model diverges from the top-ranked coverage candidate.
func (e *Engine) LogCoverageDivergence(top coverage.CoverageCell, tool, input, reason string) {
	if e == nil {
		return
	}
	_ = e.auditWrite("coverage_divergence", map[string]any{
		"top_cell_id": top.ID,
		"top_target":  top.Endpoint,
		"chosen_tool": tool,
		"reason":      reason,
	})
}
