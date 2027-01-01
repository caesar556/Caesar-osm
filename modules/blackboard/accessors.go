package blackboard

import (
	"slices"
	"time"

	"caesar-osm/modules/attackgraph"
	"caesar-osm/modules/coverage"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/secrets"
)

func (s *State) Find(v evidence.Verdict) {
	if s == nil {
		return
	}

	if s.parent != nil {
		s.parent.Find(v)
	}

	s.mu.Lock()
	s.findings = append(s.findings, v)
	s.version++
	s.mu.Unlock()
}

// Proven reports whether the job already has an accepted claim.
func (s *State) Proven(claim string) bool {
	if s == nil {
		return false
	}

	if s.parent != nil {
		return s.parent.Proven(claim)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return slices.ContainsFunc(s.findings, func(v evidence.Verdict) bool {
		return v.OK && v.Claim == claim
	})
}

// AddTask appends a user-provided task to the current task prompt.
func (s *State) AddTask(text string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.task += "\n\nThe user added: " + text
	s.version++
}

// Step increments the model step counter.
func (s *State) Step() {
	if s == nil {
		return
	}

	s.mu.Lock()
	s.steps++
	s.version++
	s.mu.Unlock()
}

// SetTasks replaces the task list.
func (s *State) SetTasks(tasks []Task) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if slices.EqualFunc(s.tasks, tasks, tasksEqual) {
		return
	}

	s.tasks = cloneTasks(tasks)
	s.version++
}

// SetScope updates the active scope.
func (s *State) SetScope(scope string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.scope == scope {
		return
	}

	s.scope = scope
	s.version++
}

// SetAssets replaces the target assets.
func (s *State) SetAssets(assets []string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if slices.Equal(s.assets, assets) {
		return
	}

	s.assets = cloneStrings(assets)
	s.version++
}

// SetAttempt updates the attempt counter.
func (s *State) SetAttempt(attempt int) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.attempt == attempt {
		return
	}

	s.attempt = attempt
	s.version++
}

// SetStatus updates the run status.
// Status is intentionally excluded from planner input versioning.
func (s *State) SetStatus(status string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	s.status = status
	s.mu.Unlock()
}

// SetTask replaces the task prompt.
func (s *State) SetTask(task string) {
	if s == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.task == task {
		return
	}

	s.task = task
	s.version++
}

// Task returns the task prompt.
func (s *State) Task() string {
	if s == nil {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.task
}

// Scope returns the saved scope.
func (s *State) Scope() string {
	if s == nil {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scope
}

// Assets returns a copy of the target assets.
func (s *State) Assets() []string {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneStrings(s.assets)
}

// Attempt returns the current attempt number.
func (s *State) Attempt() int {
	if s == nil {
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempt
}

// Steps returns the number of recorded model steps.
func (s *State) Steps() int {
	if s == nil {
		return 0
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.steps
}

// Status returns the current run status.
func (s *State) Status() string {
	if s == nil {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Execs returns a copy of all recorded executions.
func (s *State) Execs() []Exec {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneExecs(s.execs)
}

// SetExecRuntime attaches runtime details to an already recorded execution.
func (s *State) SetExecRuntime(id string, exit int, duration time.Duration, outputCaptured bool, timedOut ...bool) bool {
	if s == nil {
		return false
	}
	if s.parent != nil {
		s.parent.SetExecRuntime(id, exit, duration, outputCaptured, timedOut...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.execs {
		if s.execs[i].ID == id {
			s.execs[i].ExitCode = exit
			s.execs[i].ExitKnown = true
			s.execs[i].DurationMS = duration.Milliseconds()
			s.execs[i].OutputCaptured = outputCaptured
			s.execs[i].TimedOut = len(timedOut) > 0 && timedOut[0]
			s.version++
			return true
		}
	}
	return false
}

// SetExecExecutionID links a Blackboard execution to its worker job ID.
func (s *State) SetExecExecutionID(id, executionID string) bool {
	if s == nil || executionID == "" {
		return false
	}
	if s.parent != nil {
		s.parent.SetExecExecutionID(id, executionID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.execs {
		if s.execs[i].ID == id {
			s.execs[i].ExecutionID = executionID
			s.version++
			return true
		}
	}
	return false
}

// SetExecArgs records the exact serialized tool arguments used for an execution.
// Args stay raw in memory for provenance checks; persisted state redacts them.
func (s *State) SetExecArgs(id, args string) bool {
	if s == nil {
		return false
	}
	if s.parent != nil {
		s.parent.SetExecArgs(id, args)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.execs {
		if s.execs[i].ID == id {
			s.execs[i].Args = args
			s.version++
			return true
		}
	}
	return false
}

// Findings returns a copy of all evidence verdicts.
func (s *State) Findings() []evidence.Verdict {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneVerdicts(s.findings)
}

// Failed returns a copy of blocked or refused calls.
func (s *State) Failed() []Failed {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneFailed(s.failed)
}

// Tasks returns a copy of the task list.
func (s *State) Tasks() []Task {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneTasks(s.tasks)
}

// Log returns the recorded calls in execution order.
func (s *State) Log() []Exec {
	return s.Execs()
}

// Version returns the current planner-relevant mutation version.
func (s *State) Version() uint64 {
	if s == nil {
		return 0
	}

	if s.parent != nil {
		return s.parent.Version()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.version
}

// SetGraph updates the persisted attack-surface graph snapshot.
func (s *State) SetGraph(snap attackgraph.Snapshot) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.graph = snap
	s.version++
	s.mu.Unlock()
}

// Graph returns a copy of the persisted attack-surface graph snapshot.
func (s *State) Graph() attackgraph.Snapshot {
	if s == nil {
		return attackgraph.Snapshot{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.graph
}

// SetCoverage updates the persisted coverage matrix cells.
func (s *State) SetCoverage(cells []coverage.CoverageCell) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.coverage = append([]coverage.CoverageCell(nil), cells...)
	s.version++
	s.mu.Unlock()
}

// Coverage returns a copy of the persisted coverage cells.
func (s *State) Coverage() []coverage.CoverageCell {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]coverage.CoverageCell(nil), s.coverage...)
}

// UpsertHypothesis inserts or updates a persisted hypothesis record.
func (s *State) UpsertHypothesis(h HypothesisRecord) {
	if s == nil || h.ID == "" {
		return
	}
	h.AssetRef = secrets.Text(h.AssetRef)
	h.ServiceIdentity = secrets.Text(h.ServiceIdentity)
	h.DiscoverySource = secrets.Text(h.DiscoverySource)
	h.Statement = secrets.Text(h.Statement)
	h.RequiredProof = secrets.Text(h.RequiredProof)
	h.Reason = secrets.Text(h.Reason)
	h.EvidenceIDs = cloneStrings(h.EvidenceIDs)
	if h.LastChangedAt.IsZero() {
		h.LastChangedAt = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.hypotheses {
		if s.hypotheses[i].ID == h.ID {
			for _, evidenceID := range s.hypotheses[i].EvidenceIDs {
				if !slices.Contains(h.EvidenceIDs, evidenceID) {
					h.EvidenceIDs = append(h.EvidenceIDs, evidenceID)
				}
			}
			s.hypotheses[i] = h
			s.version++
			return
		}
	}
	s.hypotheses = append(s.hypotheses, h)
	s.version++
}

// Hypotheses returns a copy of all persisted hypotheses.
func (s *State) Hypotheses() []HypothesisRecord {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneHypotheses(s.hypotheses)
}

// AddResearch appends a research provenance record.
func (s *State) AddResearch(r ResearchRecord) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.research = append(s.research, r)
	s.version++
	s.mu.Unlock()
}

// Research returns a copy of persisted research records.
func (s *State) Research() []ResearchRecord {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ResearchRecord(nil), s.research...)
}

// SetPendingDestructive marks an in-flight destructive action before execution.
func (s *State) SetPendingDestructive(tool, input, target string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.pendingDestructive = &PendingDestructive{
		Tool:        tool,
		Input:       input,
		Target:      target,
		RequestedAt: time.Now().UTC(),
	}
	s.mu.Unlock()
}

// ClearPendingDestructive clears any pending destructive marker after execution completes.
func (s *State) ClearPendingDestructive() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.pendingDestructive = nil
	s.mu.Unlock()
}

// PendingDestructive returns a copy of any interrupted destructive action.
func (s *State) PendingDestructive() *PendingDestructive {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return clonePending(s.pendingDestructive)
}

// ConfirmResumedDestructive enforces explicit human confirmation when resuming
// after a crash interrupted a destructive action (14-STATE-AND-RESUMABILITY.md).
func (s *State) ConfirmResumedDestructive(confirm func(PendingDestructive) bool) bool {
	p := s.PendingDestructive()
	if p == nil {
		return true
	}
	if confirm == nil || !confirm(*p) {
		return false
	}
	s.ClearPendingDestructive()
	return true
}

// Snapshot returns a detached copy of the current state.
