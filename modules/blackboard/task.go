package blackboard

import (
	"fmt"
	"slices"
	"time"
)

// TaskStatus is the explicit lifecycle state of a task (§4.2).
type TaskStatus string

const (
	TaskCreated          TaskStatus = "created"
	TaskPlanned          TaskStatus = "planned"
	TaskReady            TaskStatus = "ready"
	TaskRunning          TaskStatus = "running"
	TaskAwaitingApproval TaskStatus = "awaiting_approval"
	TaskCompleted        TaskStatus = "completed"
	TaskFailed           TaskStatus = "failed"
	TaskBlocked          TaskStatus = "blocked"
	TaskCancelled        TaskStatus = "cancelled"
	TaskRetried          TaskStatus = "retried"
)

// TaskRetry records one retry attempt after a task failure.
type TaskRetry struct {
	Attempt int       `json:"attempt"`
	At      time.Time `json:"at"`
	Reason  string    `json:"reason,omitempty"`
	Error   string    `json:"error,omitempty"`
}

// EffectiveStatus returns the normalized lifecycle status, preserving
// compatibility with legacy tasks that only set Done.
func (t Task) EffectiveStatus() TaskStatus {
	if t.Status != "" {
		return t.Status
	}
	if t.Done {
		return TaskCompleted
	}
	return TaskCreated
}

var validTaskTransitions = map[TaskStatus][]TaskStatus{
	TaskCreated:          {TaskPlanned, TaskReady, TaskRunning, TaskBlocked, TaskCancelled},
	TaskPlanned:          {TaskReady, TaskRunning, TaskBlocked, TaskCancelled},
	TaskReady:            {TaskRunning, TaskAwaitingApproval, TaskBlocked, TaskCancelled},
	TaskRunning:          {TaskAwaitingApproval, TaskCompleted, TaskFailed, TaskBlocked, TaskCancelled},
	TaskAwaitingApproval: {TaskRunning, TaskCompleted, TaskBlocked, TaskCancelled},
	TaskFailed:           {TaskRetried, TaskCancelled},
	TaskRetried:          {TaskReady, TaskRunning, TaskFailed, TaskBlocked, TaskCancelled},
	TaskBlocked:          {TaskReady, TaskRunning, TaskCancelled},
}

// CanTransitionTask reports whether moving from -> to is permitted.
func CanTransitionTask(from, to TaskStatus) bool {
	if from == "" {
		from = TaskCreated
	}
	if from == to {
		return true
	}
	return slices.Contains(validTaskTransitions[from], to)
}

// TransitionTo validates and applies a lifecycle transition on the task.
func (t *Task) TransitionTo(to TaskStatus, reason string, now time.Time) error {
	if t == nil {
		return fmt.Errorf("blackboard: nil task")
	}
	from := t.EffectiveStatus()
	if !CanTransitionTask(from, to) {
		return fmt.Errorf("blackboard: invalid task transition %q -> %q", from, to)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	t.Status = to
	switch to {
	case TaskRunning:
		if t.StartedAt.IsZero() {
			t.StartedAt = now
		}
	case TaskCompleted:
		t.Done = true
		t.EndedAt = now
		t.FailureReason = ""
	case TaskFailed:
		t.Done = false
		t.EndedAt = now
		t.FailureReason = reason
	case TaskBlocked, TaskCancelled:
		t.Done = false
		t.EndedAt = now
		if reason != "" {
			t.FailureReason = reason
		}
	case TaskRetried:
		t.Done = false
		t.RetryHistory = append(t.RetryHistory, TaskRetry{
			Attempt: len(t.RetryHistory) + 1,
			At:      now,
			Reason:  reason,
			Error:   t.FailureReason,
		})
	}
	return nil
}

func tasksEqual(a, b Task) bool {
	return a.Text == b.Text &&
		a.Done == b.Done &&
		a.ID == b.ID &&
		a.ParentID == b.ParentID &&
		a.InvestigationID == b.InvestigationID &&
		a.Engine == b.Engine &&
		a.ScopeRef == b.ScopeRef &&
		a.Status == b.Status &&
		a.CreatedAt.Equal(b.CreatedAt) &&
		a.StartedAt.Equal(b.StartedAt) &&
		a.EndedAt.Equal(b.EndedAt) &&
		a.FailureReason == b.FailureReason &&
		slices.Equal(a.Capabilities, b.Capabilities) &&
		slices.Equal(a.Dependencies, b.Dependencies) &&
		slices.Equal(a.Preconditions, b.Preconditions) &&
		slices.Equal(a.ExpectedOutputs, b.ExpectedOutputs) &&
		slices.Equal(a.CompletionCriteria, b.CompletionCriteria) &&
		slices.Equal(a.ResultRefs, b.ResultRefs) &&
		slices.Equal(a.EvidenceRefs, b.EvidenceRefs) &&
		slices.Equal(a.RetryHistory, b.RetryHistory)
}

func cloneTask(t Task) Task {
	t.Capabilities = cloneStrings(t.Capabilities)
	t.Dependencies = cloneStrings(t.Dependencies)
	t.Preconditions = cloneStrings(t.Preconditions)
	t.ExpectedOutputs = cloneStrings(t.ExpectedOutputs)
	t.CompletionCriteria = cloneStrings(t.CompletionCriteria)
	t.ResultRefs = cloneStrings(t.ResultRefs)
	t.EvidenceRefs = cloneStrings(t.EvidenceRefs)
	if t.RetryHistory != nil {
		cp := make([]TaskRetry, len(t.RetryHistory))
		copy(cp, t.RetryHistory)
		t.RetryHistory = cp
	}
	return t
}

// UpdateTaskStatus transitions the task with matching id under the state lock.
func (s *State) UpdateTaskStatus(id string, to TaskStatus, reason string) error {
	if s == nil {
		return fmt.Errorf("blackboard: nil state")
	}
	if id == "" {
		return fmt.Errorf("blackboard: task id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.tasks {
		if s.tasks[i].ID == id {
			if err := s.tasks[i].TransitionTo(to, reason, time.Now().UTC()); err != nil {
				return err
			}
			s.version++
			return nil
		}
	}
	return fmt.Errorf("blackboard: task %q not found", id)
}
