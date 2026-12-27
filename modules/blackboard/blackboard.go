package blackboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"caesar-osm/modules/coverage"
)

func clonePending(p *PendingDestructive) *PendingDestructive {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (s *State) toJSONLocked() stateJSON {
	return stateJSON{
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
		Hypotheses:         append([]HypothesisRecord(nil), s.hypotheses...),
		Research:           append([]ResearchRecord(nil), s.research...),
		PendingDestructive: clonePending(s.pendingDestructive),
	}
}

// MarshalJSON serializes the state under its lock.
func (s *State) MarshalJSON() ([]byte, error) {
	if s == nil {
		return []byte("null"), nil
	}

	s.mu.Lock()
	dto := s.toJSONLocked()
	s.mu.Unlock()

	return json.Marshal(dto)
}

// UnmarshalJSON supports current and legacy state files.
func (s *State) UnmarshalJSON(data []byte) error {
	var dto stateJSON
	if err := json.Unmarshal(data, &dto); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.task = dto.Task
	s.scope = dto.Scope
	s.assets = cloneStrings(dto.Assets)
	s.attempt = dto.Attempt
	s.steps = dto.Steps
	s.status = dto.Status
	s.execs = cloneExecs(dto.Execs)
	s.findings = cloneVerdicts(dto.Findings)
	s.failed = cloneFailed(dto.Failed)
	s.tasks = cloneTasks(dto.Tasks)
	s.graph = dto.Graph
	s.coverage = append([]coverage.CoverageCell(nil), dto.Coverage...)
	s.hypotheses = append([]HypothesisRecord(nil), dto.Hypotheses...)
	s.research = append([]ResearchRecord(nil), dto.Research...)
	s.pendingDestructive = clonePending(dto.PendingDestructive)

	for i := range s.findings {
		s.findings[i].NormalizeLegacy()
	}

	return nil
}

// Helper creates an isolated context for a helper.
// Tool executions and findings are also recorded in the parent state.
func (s *State) Helper(task string) *State {
	if s == nil {
		return nil
	}

	s.mu.Lock()
	scope := s.scope
	assets := cloneStrings(s.assets)
	s.mu.Unlock()

	return &State{
		task:    task,
		scope:   scope,
		assets:  assets,
		attempt: 1,
		status:  "running",
		parent:  s,
	}
}

// New creates a new engagement state.
func New(path, task, scope string, assets []string) *State {
	return &State{
		task:    task,
		scope:   scope,
		assets:  cloneStrings(assets),
		attempt: 1,
		status:  "running",
		path:    path,
	}
}

// Path returns the state file path.
func (s *State) Path() string {
	if s == nil {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

// Load reads and validates a state file.
func Load(path string) (*State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	s := &State{path: path}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if err := s.ValidateExecHashes(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return s, nil
}

// Save writes state atomically using a temporary file, fsync and rename.
func (s *State) Save() error {
	if s == nil {
		return fmt.Errorf("cannot save nil blackboard state")
	}

	if s.parent != nil {
		return s.parent.Save()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if strings.TrimSpace(s.path) == "" {
		return fmt.Errorf("blackboard state path is empty")
	}

	data, err := json.MarshalIndent(s.toJSONLocked(), "", " ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp := s.path + ".tmp"

	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}

	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}

	dir, err := os.Open(filepath.Dir(s.path))
	if err != nil {
		return fmt.Errorf("state saved but directory sync could not be opened: %w", err)
	}

	syncErr := dir.Sync()
	closeErr := dir.Close()

	if syncErr != nil {
		return fmt.Errorf("state saved but directory sync failed: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("state saved but directory close failed: %w", closeErr)
	}

	return nil
}

// AddExec preserves the original API.
func (s *State) AddExec(tool, input, out string, ran bool, scope string) Exec {
	return s.AddExecForTarget(tool, "", input, out, ran, scope)
}

// AddExecForTarget records an execution with its target identity.
func (s *State) AddExecForTarget(
	tool, target, input, out string,
	ran bool,
	scope string,
) Exec {
	if s == nil {
		return Exec{}
	}

	if s.parent != nil {
		e := s.parent.AddExecForTarget(tool, target, input, out, ran, scope)

		s.mu.Lock()
		s.execs = append(s.execs, e)
		s.version++
		s.mu.Unlock()

		return e
	}

	hash := sha256.Sum256([]byte(out))

	s.mu.Lock()
	defer s.mu.Unlock()

	e := Exec{
		ID:     fmt.Sprintf("e%d", len(s.execs)+1),
		Tool:   tool,
		Target: target,
		Input:  input,
		Out:    out,
		SHA256: hex.EncodeToString(hash[:]),
		Ran:    ran,
		Scope:  scope,
		Time:   time.Now().UTC(),
	}

	s.execs = append(s.execs, e)
	s.version++

	return e
}

// ValidateExecHashes detects output changes relative to the recorded hash.
// Empty hashes are accepted for compatibility with legacy state files.
func (s *State) ValidateExecHashes() error {
	if s == nil {
		return fmt.Errorf("nil blackboard state")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range s.execs {
		if e.SHA256 == "" {
			continue
		}

		sum := sha256.Sum256([]byte(e.Out))
		actual := hex.EncodeToString(sum[:])

		if !strings.EqualFold(actual, e.SHA256) {
			return fmt.Errorf(
				"execution %s: output hash mismatch (recorded %s, calculated %s)",
				e.ID,
				e.SHA256,
				actual,
			)
		}
	}

	return nil
}

// Block records a blocked or refused attempt.
func (s *State) Block(input, reason string) {
	if s == nil {
		return
	}

	if s.parent != nil {
		s.parent.Block(input, reason)
	}

	s.mu.Lock()
	s.failed = append(s.failed, Failed{
		Input:  input,
		Reason: reason,
	})
	s.version++
	s.mu.Unlock()
}

// Find records both accepted and rejected evidence verdicts.
