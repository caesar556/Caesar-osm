package blackboard

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"caesar-osm/modules/coverage"
	"caesar-osm/modules/evidence"
)

func (s *State) Snapshot() Snapshot {
	if s == nil {
		return Snapshot{}
	}

	if s.parent != nil {
		// Capture the parent version through one consistent parent snapshot.
		parentSnapshot := s.parent.Snapshot()

		s.mu.Lock()
		defer s.mu.Unlock()

		snapshot := s.snapshotLocked()
		snapshot.Version = parentSnapshot.Version
		return snapshot
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.snapshotLocked()
}

func (s *State) snapshotLocked() Snapshot {
	return Snapshot{
		Task:               s.task,
		Scope:              s.scope,
		Assets:             cloneStrings(s.assets),
		Attempt:            s.attempt,
		Steps:              s.steps,
		Status:             s.status,
		Execs:              cloneExecs(s.execs),
		Findings:           cloneVerdicts(s.findings),
		Failed:             cloneFailed(s.failed),
		Tasks:              cloneTasks(s.tasks),
		Graph:              s.graph,
		Coverage:           append([]coverage.CoverageCell(nil), s.coverage...),
		Hypotheses:         cloneHypotheses(s.hypotheses),
		Research:           append([]ResearchRecord(nil), s.research...),
		PendingDestructive: clonePending(s.pendingDestructive),
		Version:            s.version,
	}
}

// SnapshotForPlanner returns an immutable planner-facing snapshot.
func (s *State) SnapshotForPlanner() BlackboardSnapshot {
	return s.Snapshot()
}

// Obs converts recorded executions into evidence observations.
// Tool and Target are retained so the evidence gate can attribute each observation.
// Outputs from calls that did not run are never exposed as evidence.
func (s *State) Obs() []evidence.Obs {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	observations := make([]evidence.Obs, 0, len(s.execs))

	for _, e := range s.execs {
		ob := evidence.Obs{
			ID:      e.ID,
			Tool:    e.Tool,
			Target:  e.Target,
			Input:   e.Input,
			Args:    e.Args,
			SHA256:  e.SHA256,
			Ran:     e.Ran,
			Blocked: !e.Ran,
			Scope:   e.Scope,
		}

		if e.Ran {
			ob.Out = e.Out
		}

		observations = append(observations, ob)
	}

	return observations
}

// short normalizes whitespace and truncates a string by runes.
func short(value string, maxRunes int) string {
	value = strings.Join(strings.Fields(value), " ")

	if maxRunes <= 0 {
		return ""
	}

	runes := []rune(value)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "…"
	}

	return value
}

// TaskList returns the task list in checkbox format.
func (s *State) TaskList() string {
	if s == nil {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return TaskListString(s.tasks)
}

// TaskListString formats tasks as checkbox lines.
func TaskListString(tasks []Task) string {
	if len(tasks) == 0 {
		return ""
	}

	lines := make([]string, 0, len(tasks))

	for _, task := range tasks {
		marker := "☐ "
		if task.Done {
			marker = "☑ "
		}
		lines = append(lines, marker+task.Text)
	}

	return strings.Join(lines, "\n")
}

// Summary renders a bounded state summary for the model.
// Latest executions, blocked attempts and rejected verdicts are prioritized.
// max is a byte limit; output is always valid UTF-8.
func (s *State) Summary(max int) string {
	if s == nil || max <= 0 {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	const header = "[State so far, from the engine's log (outputs shortened):"

	lines := []string{header}
	remaining := max - len(header) - 1

	if remaining <= 0 {
		return truncateUTF8(header, max)
	}

	// Preserve recent blocked attempts.
	failedStart := len(s.failed) - min(len(s.failed), 3)
	for _, failed := range s.failed[failedStart:] {
		line := fmt.Sprintf(
			"blocked `%s`: %s",
			short(failed.Input, 100),
			short(failed.Reason, 100),
		)

		if remaining <= 0 {
			break
		}

		line = truncateUTF8(line, remaining)
		lines = append(lines, line)
		remaining -= len(line) + 1
	}

	// Preserve recent rejected verdicts.
	rejected := 0
	for i := len(s.findings) - 1; i >= 0 && rejected < 3 && remaining > 0; i-- {
		v := s.findings[i]
		if v.OK {
			continue
		}

		line := fmt.Sprintf(
			"rejected answer %s: %s",
			short(v.Claim, 100),
			short(v.Reason, 120),
		)

		line = truncateUTF8(line, remaining)
		lines = append(lines, line)
		remaining -= len(line) + 1
		rejected++
	}

	// Preserve the task list when space allows.
	if taskList := TaskListString(s.tasks); taskList != "" && remaining > 0 {
		line := "tasks:\n" + taskList
		line = truncateUTF8(line, remaining)
		lines = append(lines, line)
		remaining -= len(line) + 1
	}

	// Select the newest executions that fit.
	var selected []string

	for i := len(s.execs) - 1; i >= 0 && remaining > 0; i-- {
		e := s.execs[i]

		var line string
		if e.Ran {
			line = fmt.Sprintf(
				"#%s %s target=%s `%s` -> %s",
				e.ID,
				e.Tool,
				short(e.Target, 80),
				short(e.Input, 120),
				short(e.Out, 160),
			)
		} else {
			// Keep the attempted input, but do not present an unexecuted output.
			line = fmt.Sprintf(
				"#%s %s target=%s `%s` -> [not executed]",
				e.ID,
				e.Tool,
				short(e.Target, 80),
				short(e.Input, 120),
			)
		}

		if len(line)+1 > remaining {
			line = truncateUTF8(line, remaining-1)
		}

		if line == "" {
			break
		}

		selected = append(selected, line)
		remaining -= len(line) + 1
	}

	// Restore chronological order.
	for i := len(selected) - 1; i >= 0; i-- {
		lines = append(lines, selected[i])
	}

	result := strings.Join(lines, "\n") + "]"
	return truncateUTF8(result, max)
}

func truncateUTF8(value string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(value) <= maxBytes {
		return value
	}
	if maxBytes <= len("…") {
		return ""
	}

	limit := maxBytes - len("…")
	end := 0

	for _, r := range value {
		size := utf8.RuneLen(r)
		if end+size > limit {
			break
		}
		end += size
	}

	return value[:end] + "…"
}

func cloneStrings(in []string) []string {
	if in == nil {
		return nil
	}

	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneExecs(in []Exec) []Exec {
	if in == nil {
		return nil
	}

	out := make([]Exec, len(in))
	copy(out, in)
	return out
}

func cloneVerdicts(in []evidence.Verdict) []evidence.Verdict {
	if in == nil {
		return nil
	}

	out := make([]evidence.Verdict, len(in))
	copy(out, in)
	return out
}

func cloneFailed(in []Failed) []Failed {
	if in == nil {
		return nil
	}

	out := make([]Failed, len(in))
	copy(out, in)
	return out
}

func cloneTasks(in []Task) []Task {
	if in == nil {
		return nil
	}

	out := make([]Task, len(in))
	for i, t := range in {
		out[i] = cloneTask(t)
	}
	return out
}
