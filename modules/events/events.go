// Package events defines CAESAR OSM's canonical, versioned structured event
// contract shared across the orchestrator, specialized engines, execution
// runtime, TUI, logger, and reporting components.
package events

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// SchemaVersion is the current canonical event schema version.
const SchemaVersion = 1

// Type identifies a meaningful lifecycle or analysis state transition.
type Type string

const (
	InvestigationStarted   Type = "investigation.started"
	InvestigationCompleted Type = "investigation.completed"

	PhaseStarted   Type = "phase.started"
	PhaseCompleted Type = "phase.completed"

	TaskCreated   Type = "task.created"
	TaskPlanned   Type = "task.planned"
	TaskStarted   Type = "task.started"
	TaskCompleted Type = "task.completed"
	TaskFailed    Type = "task.failed"
	TaskBlocked   Type = "task.blocked"
	TaskCancelled Type = "task.cancelled"
	TaskRetried   Type = "task.retried"

	ToolStarted   Type = "tool.started"
	ToolCompleted Type = "tool.completed"

	AnalysisUpdated Type = "analysis.updated"

	HypothesisCreated Type = "hypothesis.created"
	HypothesisUpdated Type = "hypothesis.updated"

	EvidenceRecorded Type = "evidence.recorded"
	EvidenceAccepted Type = "evidence.accepted"
	EvidenceRejected Type = "evidence.rejected"

	VerificationStarted   Type = "verification.started"
	VerificationCompleted Type = "verification.completed"

	ApprovalRequired Type = "approval.required"
)

// Severity classifies the verbosity/priority level of an event.
type Severity string

const (
	SeverityDebug Severity = "debug"
	SeverityInfo  Severity = "info"
	SeverityWarn  Severity = "warn"
	SeverityError Severity = "error"
)

// Event is the canonical structured event emitted by CAESAR OSM.
type Event struct {
	ID              string         `json:"id"`
	SchemaVersion   int            `json:"schema_version"`
	InvestigationID string         `json:"investigation_id,omitempty"`
	TaskID          string         `json:"task_id,omitempty"`
	CorrelationID   string         `json:"correlation_id,omitempty"`
	Type            Type           `json:"type"`
	Source          string         `json:"source"`
	Severity        Severity       `json:"severity,omitempty"`
	Message         string         `json:"message,omitempty"`
	Payload         map[string]any `json:"payload,omitempty"`
	Timestamp       time.Time      `json:"timestamp"`
}

// Normalize fills in required defaults (ID, SchemaVersion, Severity, Timestamp).
func (e *Event) Normalize() {
	if e.ID == "" {
		e.ID = newEventID()
	}
	if e.SchemaVersion == 0 {
		e.SchemaVersion = SchemaVersion
	}
	if e.Severity == "" {
		e.Severity = SeverityInfo
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
}

// IsCritical reports whether the event must not be dropped by bounded UI buffers.
func (e Event) IsCritical() bool {
	switch e.Type {
	case InvestigationStarted, InvestigationCompleted,
		TaskCreated, TaskPlanned, TaskStarted, TaskCompleted, TaskFailed, TaskBlocked, TaskCancelled, TaskRetried,
		EvidenceRecorded, EvidenceAccepted, EvidenceRejected,
		VerificationStarted, VerificationCompleted,
		ApprovalRequired:
		return true
	default:
		return e.Severity == SeverityError || e.Severity == SeverityWarn
	}
}

var eventSeq atomic.Uint64

func newEventID() string {
	n := eventSeq.Add(1)
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("evt-%d-%s", n, hex.EncodeToString(b[:]))
}

// Sink receives normalized canonical events.
type Sink interface {
	Emit(Event)
}

// SinkFunc adapts a function to a Sink.
type SinkFunc func(Event)

// Emit calls f(ev).
func (f SinkFunc) Emit(ev Event) {
	if f != nil {
		f(ev)
	}
}

// Hub fans out canonical events to zero or more registered Sinks.
type Hub struct {
	mu    sync.RWMutex
	sinks []Sink
}

// NewHub returns an event Hub pre-wired with any provided sinks.
func NewHub(sinks ...Sink) *Hub {
	h := &Hub{}
	for _, s := range sinks {
		h.Subscribe(s)
	}
	return h
}

// Subscribe registers a sink to receive future events.
func (h *Hub) Subscribe(s Sink) {
	if h == nil || s == nil {
		return
	}
	h.mu.Lock()
	h.sinks = append(h.sinks, s)
	h.mu.Unlock()
}

// Emit normalizes ev and delivers a copy to every subscribed sink.
func (h *Hub) Emit(ev Event) {
	if h == nil {
		return
	}
	ev.Normalize()
	h.mu.RLock()
	sinks := append([]Sink(nil), h.sinks...)
	h.mu.RUnlock()
	for _, s := range sinks {
		s.Emit(ev)
	}
}

// JSONLSink appends canonical events as newline-delimited JSON to a file.
type JSONLSink struct {
	mu   sync.Mutex
	path string
	err  error
}

// NewJSONLSink creates a JSONLSink targeting path, ensuring its parent directory exists.
func NewJSONLSink(path string) (*JSONLSink, error) {
	if path == "" {
		return nil, fmt.Errorf("events: jsonl path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return &JSONLSink{path: path}, nil
}

// Emit normalizes ev and appends it as one JSON line.
func (s *JSONLSink) Emit(ev Event) {
	if s == nil {
		return
	}
	ev.Normalize()
	raw, err := json.Marshal(ev)
	if err != nil {
		s.mu.Lock()
		s.err = err
		s.mu.Unlock()
		return
	}
	raw = append(raw, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		s.err = err
		return
	}
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		s.err = err
	}
}

// LastError returns the most recent write error encountered by the sink, if any.
func (s *JSONLSink) LastError() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}
