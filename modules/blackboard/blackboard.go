package blackboard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"caesar-osm/modules/coverage"
	"caesar-osm/modules/secrets"
)

const CurrentSchemaVersion = 1

const currentStateSchemaVersion = CurrentSchemaVersion

var errStateIntegrity = errors.New("blackboard: state integrity check failed")

func clonePending(p *PendingDestructive) *PendingDestructive {
	if p == nil {
		return nil
	}
	cp := *p
	return &cp
}

func (s *State) toJSONLocked() stateJSON {
	return sanitizeStateDTO(stateJSON{
		SchemaVersion:      currentStateSchemaVersion,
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
	})
}

func sanitizeStateDTO(dto stateJSON) stateJSON {
	dto.Task, dto.Scope = secrets.Text(dto.Task), secrets.Text(dto.Scope)
	for i := range dto.Assets {
		dto.Assets[i] = secrets.Text(dto.Assets[i])
	}
	for i := range dto.Execs {
		dto.Execs[i].Tool = secrets.Text(dto.Execs[i].Tool)
		dto.Execs[i].Target = secrets.Text(dto.Execs[i].Target)
		dto.Execs[i].Input = secrets.Text(dto.Execs[i].Input)
		dto.Execs[i].Args = secrets.Text(dto.Execs[i].Args)
		dto.Execs[i].Out = secrets.Text(dto.Execs[i].Out)
		dto.Execs[i].Scope = secrets.Text(dto.Execs[i].Scope)
		sum := sha256.Sum256([]byte(dto.Execs[i].Out))
		dto.Execs[i].SHA256 = hex.EncodeToString(sum[:])
	}
	for i := range dto.Findings {
		dto.Findings[i].Claim = secrets.Text(dto.Findings[i].Claim)
		dto.Findings[i].Given = secrets.Text(dto.Findings[i].Given)
		dto.Findings[i].Reason = secrets.Text(dto.Findings[i].Reason)
		dto.Findings[i].Source = secrets.Text(dto.Findings[i].Source)
		dto.Findings[i].FindingID = secrets.Text(dto.Findings[i].FindingID)
	}
	for i := range dto.Hypotheses {
		dto.Hypotheses[i].AssetRef = secrets.Text(dto.Hypotheses[i].AssetRef)
		dto.Hypotheses[i].ServiceIdentity = secrets.Text(dto.Hypotheses[i].ServiceIdentity)
		dto.Hypotheses[i].DiscoverySource = secrets.Text(dto.Hypotheses[i].DiscoverySource)
		dto.Hypotheses[i].Statement = secrets.Text(dto.Hypotheses[i].Statement)
		dto.Hypotheses[i].RequiredProof = secrets.Text(dto.Hypotheses[i].RequiredProof)
		dto.Hypotheses[i].Reason = secrets.Text(dto.Hypotheses[i].Reason)
		dto.Hypotheses[i].ProposedTest = secrets.Text(dto.Hypotheses[i].ProposedTest)
		dto.Hypotheses[i].TestResult = secrets.Text(dto.Hypotheses[i].TestResult)
		dto.Hypotheses[i].EvidenceIDs = append([]string(nil), dto.Hypotheses[i].EvidenceIDs...)
		dto.Hypotheses[i].SupportingEvidenceIDs = append([]string(nil), dto.Hypotheses[i].SupportingEvidenceIDs...)
		dto.Hypotheses[i].ContradictingEvidenceIDs = append([]string(nil), dto.Hypotheses[i].ContradictingEvidenceIDs...)
		for j := range dto.Hypotheses[i].EvidenceIDs {
			dto.Hypotheses[i].EvidenceIDs[j] = secrets.Text(dto.Hypotheses[i].EvidenceIDs[j])
		}
		for j := range dto.Hypotheses[i].SupportingEvidenceIDs {
			dto.Hypotheses[i].SupportingEvidenceIDs[j] = secrets.Text(dto.Hypotheses[i].SupportingEvidenceIDs[j])
		}
		for j := range dto.Hypotheses[i].ContradictingEvidenceIDs {
			dto.Hypotheses[i].ContradictingEvidenceIDs[j] = secrets.Text(dto.Hypotheses[i].ContradictingEvidenceIDs[j])
		}
	}
	for i := range dto.Failed {
		dto.Failed[i].Input = secrets.Text(dto.Failed[i].Input)
		dto.Failed[i].Reason = secrets.Text(dto.Failed[i].Reason)
	}
	for i := range dto.Tasks {
		dto.Tasks[i].Text = secrets.Text(dto.Tasks[i].Text)
		dto.Tasks[i].FailureReason = secrets.Text(dto.Tasks[i].FailureReason)
	}
	for i := range dto.Coverage {
		c := &dto.Coverage[i]
		c.Asset, c.Endpoint = secrets.Text(c.Asset), secrets.Text(c.Endpoint)
		c.Parameter, c.VulnClass = secrets.Text(c.Parameter), secrets.Text(c.VulnClass)
		c.Playbook, c.Technology = secrets.Text(c.Playbook), secrets.Text(c.Technology)
		c.Reason, c.Outcome = secrets.Text(c.Reason), secrets.Text(c.Outcome)
		c.Assessment, c.BlockedInput = secrets.Text(c.Assessment), secrets.Text(c.BlockedInput)
		for j := range c.Evidence {
			c.Evidence[j].ExecID = secrets.Text(c.Evidence[j].ExecID)
		}
	}
	for i := range dto.Graph.Assets {
		n := &dto.Graph.Assets[i]
		n.ID, n.Kind, n.Value = secrets.Text(n.ID), secrets.Text(n.Kind), secrets.Text(n.Value)
		for key, value := range n.Fingerprint {
			n.Fingerprint[key] = secrets.Text(value)
		}
		for j := range n.Guards {
			n.Guards[j] = secrets.Text(n.Guards[j])
		}
	}
	for i := range dto.Graph.AssetEdges {
		e := &dto.Graph.AssetEdges[i]
		e.From, e.To, e.Kind = secrets.Text(e.From), secrets.Text(e.To), secrets.Text(e.Kind)
	}
	for i := range dto.Graph.Exploration {
		n := &dto.Graph.Exploration[i]
		n.ID, n.Kind, n.Ref, n.ExecID = secrets.Text(n.ID), secrets.Text(n.Kind), secrets.Text(n.Ref), secrets.Text(n.ExecID)
	}
	for i := range dto.Graph.ExplorationEdges {
		e := &dto.Graph.ExplorationEdges[i]
		e.From, e.To, e.Kind = secrets.Text(e.From), secrets.Text(e.To), secrets.Text(e.Kind)
	}
	for i := range dto.Research {
		dto.Research[i].Query = secrets.Text(dto.Research[i].Query)
		dto.Research[i].Source = secrets.Text(dto.Research[i].Source)
		dto.Research[i].URL = secrets.Text(dto.Research[i].URL)
		dto.Research[i].Claim = secrets.Text(dto.Research[i].Claim)
	}
	if dto.PendingDestructive != nil {
		dto.PendingDestructive.Tool = secrets.Text(dto.PendingDestructive.Tool)
		dto.PendingDestructive.Input = secrets.Text(dto.PendingDestructive.Input)
		dto.PendingDestructive.Target = secrets.Text(dto.PendingDestructive.Target)
	}
	return dto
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
	if dto.SchemaVersion > currentStateSchemaVersion {
		return fmt.Errorf("blackboard: state schema version %d is newer than supported version %d", dto.SchemaVersion, currentStateSchemaVersion)
	}
	if dto.IntegritySHA256 != "" {
		want := dto.IntegritySHA256
		dto.IntegritySHA256 = ""
		canonical, err := json.Marshal(dto)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(canonical)
		if !strings.EqualFold(want, hex.EncodeToString(sum[:])) {
			return errStateIntegrity
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.task = dto.Task
	s.scope = dto.Scope
	s.assets = cloneStrings(dto.Assets)
	s.attempt = dto.Attempt
	s.steps = dto.Steps
	s.status = dto.Status
	dto = sanitizeStateDTO(dto)
	s.execs = cloneExecs(dto.Execs)
	s.findings = cloneVerdicts(dto.Findings)
	s.failed = cloneFailed(dto.Failed)
	s.tasks = cloneTasks(dto.Tasks)
	s.graph = dto.Graph
	s.coverage = append([]coverage.CoverageCell(nil), dto.Coverage...)
	s.hypotheses = cloneHypotheses(dto.Hypotheses)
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
	if isMalformedState(data) {
		return nil, quarantineState(path, errors.New("state root is not a JSON object"))
	}

	s := &State{path: path}
	if err := json.Unmarshal(data, s); err != nil {
		if errors.Is(err, errStateIntegrity) || isMalformedState(data) {
			return nil, quarantineState(path, err)
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	if err := s.ValidateExecHashes(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return s, nil
}

func quarantineState(path string, cause error) error {
	quarantine := path + ".corrupt." + time.Now().UTC().Format("20060102T150405.000000000Z")
	if moveErr := os.Rename(path, quarantine); moveErr != nil {
		return fmt.Errorf("%s: invalid persisted state (%v); quarantine failed: %w", path, cause, moveErr)
	}
	return fmt.Errorf("%s: invalid persisted state quarantined at %s: %w", path, quarantine, cause)
}

func isMalformedState(data []byte) bool {
	trimmed := strings.TrimSpace(string(data))
	return !json.Valid(data) || len(trimmed) == 0 || trimmed[0] != '{'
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

	dto := s.toJSONLocked()
	dto.IntegritySHA256 = ""
	canonical, err := json.Marshal(dto)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(canonical)
	dto.IntegritySHA256 = hex.EncodeToString(sum[:])
	data, err := json.MarshalIndent(dto, "", " ")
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
//
// Input and output stay raw in memory: the evidence gate's provenance checks
// (a flag literal typed into a command) must see the exact bytes the model sent
// and the tool returned. Persisted state is redacted separately in
// sanitizeStateDTO, so nothing secret reaches disk.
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
