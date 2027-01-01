package blackboard

import (
	"encoding/json"
	"testing"
	"time"
)

func TestTaskLifecycleTransitions(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	task := Task{ID: "t-1", Text: "profile binary"}

	if task.EffectiveStatus() != TaskCreated {
		t.Fatalf("got %q, want %q", task.EffectiveStatus(), TaskCreated)
	}
	for _, next := range []TaskStatus{TaskPlanned, TaskReady, TaskRunning, TaskAwaitingApproval, TaskRunning} {
		if err := task.TransitionTo(next, "", now); err != nil {
			t.Fatalf("transition to %q failed: %v", next, err)
		}
	}
	if err := task.TransitionTo(TaskFailed, "tool missing", now.Add(time.Second)); err != nil {
		t.Fatalf("transition to failed: %v", err)
	}
	if task.FailureReason != "tool missing" {
		t.Fatalf("failure reason = %q", task.FailureReason)
	}
	if err := task.TransitionTo(TaskRetried, "installed tool", now.Add(2*time.Second)); err != nil {
		t.Fatalf("transition to retried: %v", err)
	}
	if len(task.RetryHistory) != 1 || task.RetryHistory[0].Attempt != 1 {
		t.Fatalf("unexpected retry history: %+v", task.RetryHistory)
	}
	if err := task.TransitionTo(TaskRunning, "", now.Add(3*time.Second)); err != nil {
		t.Fatalf("transition back to running: %v", err)
	}
	if err := task.TransitionTo(TaskCompleted, "", now.Add(4*time.Second)); err != nil {
		t.Fatalf("transition to completed: %v", err)
	}
	if !task.Done || task.FailureReason != "" {
		t.Fatalf("expected Done=true and cleared failure reason, got %+v", task)
	}
	if err := task.TransitionTo(TaskRunning, "", now.Add(5*time.Second)); err == nil {
		t.Fatal("expected completed -> running to be rejected")
	}
}

func TestLegacyTaskJSONCompatibility(t *testing.T) {
	var task Task
	if err := json.Unmarshal([]byte(`{"text":"legacy step","done":true}`), &task); err != nil {
		t.Fatal(err)
	}
	if task.EffectiveStatus() != TaskCompleted {
		t.Fatalf("legacy done task effective status = %q, want completed", task.EffectiveStatus())
	}
	if task.Text != "legacy step" {
		t.Fatalf("text = %q", task.Text)
	}
}

func TestStateUpdateTaskStatusAndClone(t *testing.T) {
	s := New("", "scan task", "127.0.0.1", nil)
	s.SetTasks([]Task{{
		ID:           "t-1",
		Text:         "scan",
		Capabilities: []string{"port-scanning"},
		Status:       TaskCreated,
	}})
	if err := s.UpdateTaskStatus("t-1", TaskRunning, ""); err != nil {
		t.Fatal(err)
	}
	got := s.Tasks()
	if got[0].Status != TaskRunning {
		t.Fatalf("status = %q, want running", got[0].Status)
	}
	// Mutating returned slice must not mutate state.
	got[0].Capabilities[0] = "mutated"
	if s.Tasks()[0].Capabilities[0] != "port-scanning" {
		t.Fatal("cloneTasks did not deep-copy Capabilities")
	}
}
