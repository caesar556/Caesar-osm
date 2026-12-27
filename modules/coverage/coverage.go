// Package coverage implements the 2.0 coverage matrix and dynamic lifecycle
// (03-INVESTIGATION-LIFECYCLE.md, 07-ENUMERATION-ENGINE.md).
package coverage

import (
	"cmp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Status is the state of a single coverage cell.
type Status string

const (
	StatusNotTested    Status = "NOT_TESTED"
	StatusAttempted    Status = "ATTEMPTED"
	StatusCompleted    Status = "COMPLETED"
	StatusBlocked      Status = "BLOCKED"
	StatusInconclusive Status = "INCONCLUSIVE"
	// Legacy aliases retained for callers while persisted values migrate.
	StatusUntested       = StatusNotTested
	StatusInProgress     = StatusAttempted
	StatusTestedNegative = StatusCompleted
	StatusHypothesis     = StatusInconclusive
	StatusFinding        = StatusCompleted
)

type EvidenceRef struct {
	ExecID string `json:"exec_id"`
}

// CoverageCell represents one (Asset, Endpoint, Parameter, VulnClass) test target.
type CoverageCell struct {
	ID           string        `json:"id"`
	Asset        string        `json:"asset"`
	Endpoint     string        `json:"endpoint"`
	Parameter    string        `json:"parameter,omitempty"`
	VulnClass    string        `json:"vuln_class"`
	Playbook     string        `json:"playbook,omitempty"`
	Technology   string        `json:"technology,omitempty"`
	Priority     float64       `json:"priority"`
	Status       Status        `json:"status"`
	Reason       string        `json:"reason,omitempty"`
	Outcome      string        `json:"outcome,omitempty"`
	Assessment   string        `json:"assessment,omitempty"`
	BlockedInput string        `json:"blocked_input,omitempty"`
	Evidence     []EvidenceRef `json:"evidence,omitempty"`
	LastTouch    time.Time     `json:"last_touch,omitempty"`
}

// CoverageModel is the engine-driven coverage contract from 07-ENUMERATION-ENGINE.md.
type CoverageModel interface {
	NextCell(asset string) (CoverageCell, bool)
	Record(cell CoverageCell, status Status)
}

// Stats summarizes coverage completion across all cells.
type Stats struct {
	Total          int     `json:"total"`
	Untested       int     `json:"untested"`
	InProgress     int     `json:"in_progress"`
	TestedNegative int     `json:"tested_negative"`
	Hypothesis     int     `json:"hypothesis"`
	Finding        int     `json:"finding"`
	CompletionPct  float64 `json:"completion_pct"`
	NotTested      int     `json:"not_tested"`
	Attempted      int     `json:"attempted"`
	Completed      int     `json:"completed"`
	Blocked        int     `json:"blocked"`
	Inconclusive   int     `json:"inconclusive"`
}

// PlaybookRule maps a fingerprinted technology substring to vulnerability classes and playbooks.
type PlaybookRule struct {
	TechMatch string
	VulnClass string
	Playbook  string
	Priority  float64
}

var defaultPlaybookRules = []PlaybookRule{
	{TechMatch: "graphql", VulnClass: "graphql", Playbook: "skills/graphql/SKILL.md", Priority: 0.90},
	{TechMatch: "jwt", VulnClass: "jwt", Playbook: "skills/jwt/SKILL.md", Priority: 0.85},
	{TechMatch: "oauth", VulnClass: "oauth", Playbook: "skills/oauth/SKILL.md", Priority: 0.85},
	{TechMatch: "saml", VulnClass: "saml-injection", Playbook: "skills/saml-injection/SKILL.md", Priority: 0.85},
	{TechMatch: "wordpress", VulnClass: "idor", Playbook: "skills/idor/SKILL.md", Priority: 0.75},
	{TechMatch: "spring", VulnClass: "ssti", Playbook: "skills/ssti/SKILL.md", Priority: 0.80},
	{TechMatch: "jinja", VulnClass: "ssti", Playbook: "skills/ssti/SKILL.md", Priority: 0.85},
	{TechMatch: "flask", VulnClass: "ssti", Playbook: "skills/ssti/SKILL.md", Priority: 0.80},
	{TechMatch: "node", VulnClass: "prototype-pollution", Playbook: "skills/prototype-pollution/SKILL.md", Priority: 0.75},
	{TechMatch: "express", VulnClass: "prototype-pollution", Playbook: "skills/prototype-pollution/SKILL.md", Priority: 0.75},
	{TechMatch: "php", VulnClass: "type-juggling", Playbook: "skills/type-juggling/SKILL.md", Priority: 0.70},
	{TechMatch: "api", VulnClass: "idor", Playbook: "skills/idor/SKILL.md", Priority: 0.85},
	{TechMatch: "rest", VulnClass: "idor", Playbook: "skills/idor/SKILL.md", Priority: 0.85},
}

// Matrix is a thread-safe CoverageModel with explainable scoring and extensible playbook mapping.
type Matrix struct {
	mu    sync.RWMutex
	cells map[string]CoverageCell
	order []string
	rules []PlaybookRule
}

// NewMatrix creates a Matrix seeded with defaultPlaybookRules and optional extra rules.
func NewMatrix(extraRules ...PlaybookRule) *Matrix {
	rules := append([]PlaybookRule(nil), defaultPlaybookRules...)
	rules = append(rules, extraRules...)
	return &Matrix{
		cells: make(map[string]CoverageCell),
		rules: rules,
	}
}

func cellKey(asset, endpoint, param, vulnClass string) string {
	return strings.ToLower(strings.TrimSpace(asset)) + "|" +
		strings.TrimSpace(endpoint) + "|" +
		strings.TrimSpace(param) + "|" +
		strings.ToLower(strings.TrimSpace(vulnClass))
}

// Upsert adds a new cell if absent, or updates metadata while preserving non-untested status.
func (m *Matrix) Upsert(c CoverageCell) CoverageCell {
	if m == nil {
		return c
	}
	if c.Status == "" {
		c.Status = StatusUntested
	}
	if c.Priority <= 0 {
		c.Priority = 0.50
	}
	key := cellKey(c.Asset, c.Endpoint, c.Parameter, c.VulnClass)
	if c.ID == "" {
		c.ID = key
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.cells[key]; ok {
		if existing.Status != StatusNotTested && c.Status == StatusNotTested {
			c.Status = existing.Status
			c.Outcome, c.Assessment, c.Evidence = existing.Outcome, existing.Assessment, existing.Evidence
		}
		if c.Priority < existing.Priority {
			c.Priority = existing.Priority
		}
		if c.Playbook == "" {
			c.Playbook = existing.Playbook
		}
		if c.Technology == "" {
			c.Technology = existing.Technology
		}
		c.ID = existing.ID
		m.cells[key] = c
		return c
	}
	m.order = append(m.order, key)
	m.cells[key] = c
	return c
}

// SeedFromFingerprint opens coverage cells matching fingerprinted technologies.
func (m *Matrix) SeedFromFingerprint(asset, endpoint, param string, techs []string) []CoverageCell {
	if m == nil {
		return nil
	}
	var added []CoverageCell
	for _, tech := range techs {
		tl := strings.ToLower(strings.TrimSpace(tech))
		if tl == "" {
			continue
		}
		for _, r := range m.rules {
			if strings.Contains(tl, strings.ToLower(r.TechMatch)) {
				c := m.Upsert(CoverageCell{
					Asset:      asset,
					Endpoint:   endpoint,
					Parameter:  param,
					VulnClass:  r.VulnClass,
					Playbook:   r.Playbook,
					Technology: tech,
					Priority:   r.Priority,
					Status:     StatusUntested,
				})
				added = append(added, c)
			}
		}
	}
	return added
}

// NextCell returns the highest-priority untested or hypothesis cell for asset (or any asset if empty).
func (m *Matrix) NextCell(asset string) (CoverageCell, bool) {
	ranked := m.RankedCandidates(asset, 1)
	if len(ranked) == 0 {
		return CoverageCell{}, false
	}
	return ranked[0], true
}

// RankedCandidates returns up to limit actionable cells ordered by score descending.
func (m *Matrix) RankedCandidates(asset string, limit int) []CoverageCell {
	if m == nil {
		return nil
	}
	asset = strings.TrimSpace(asset)
	m.mu.RLock()
	defer m.mu.RUnlock()

	var out []CoverageCell
	for _, k := range m.order {
		c := m.cells[k]
		if asset != "" && !strings.EqualFold(c.Asset, asset) {
			continue
		}
		if c.Status == StatusNotTested || c.Status == StatusAttempted || c.Status == StatusInconclusive {
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b CoverageCell) int {
		sa := scoreCell(a)
		sb := scoreCell(b)
		if sa != sb {
			if sb > sa {
				return 1
			}
			return -1
		}
		return cmp.Compare(a.ID, b.ID)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func scoreCell(c CoverageCell) float64 {
	s := c.Priority
	if c.Status == StatusInconclusive {
		s += 0.15 // active hypotheses outrank cold untested cells
	}
	if c.Parameter != "" {
		s += 0.05 // concrete parameter targets are higher-signal
	}
	return s
}

// Record updates a cell's status and timestamp.
func (m *Matrix) Record(cell CoverageCell, status Status) {
	if m == nil {
		return
	}
	if status == StatusCompleted && (strings.TrimSpace(cell.Assessment) == "" || len(cell.Evidence) == 0 || cell.Outcome != "NEGATIVE" && cell.Outcome != "FINDING") {
		return
	}
	if status == StatusBlocked && strings.TrimSpace(cell.Assessment) == "" {
		return
	}
	key := cellKey(cell.Asset, cell.Endpoint, cell.Parameter, cell.VulnClass)
	m.mu.Lock()
	defer m.mu.Unlock()
	if existing, ok := m.cells[key]; ok {
		existing.Status = status
		existing.Outcome = cell.Outcome
		existing.Assessment = cell.Assessment
		existing.BlockedInput = cell.BlockedInput
		existing.Evidence = append([]EvidenceRef(nil), cell.Evidence...)
		if cell.Reason != "" {
			existing.Reason = cell.Reason
		}
		if cell.ID != "" {
			existing.ID = cell.ID
		}
		existing.LastTouch = time.Now().UTC()
		m.cells[key] = existing
		return
	}
	cell.Status = status
	if cell.ID == "" {
		cell.ID = key
	}
	cell.LastTouch = time.Now().UTC()
	m.order = append(m.order, key)
	m.cells[key] = cell
}

// Cells returns a snapshot of all cells in deterministic insertion order.
func (m *Matrix) Cells() []CoverageCell {
	if m == nil {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]CoverageCell, 0, len(m.order))
	for _, k := range m.order {
		out = append(out, m.cells[k])
	}
	return out
}

// Get returns a cell by its stable ID.
func (m *Matrix) Get(id string) (CoverageCell, bool) {
	if m == nil {
		return CoverageCell{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.cells {
		if c.ID == id {
			return c, true
		}
	}
	return CoverageCell{}, false
}

// LoadCells replaces the matrix cells from persisted state.
func (m *Matrix) LoadCells(cells []CoverageCell) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cells = make(map[string]CoverageCell, len(cells))
	m.order = make([]string, 0, len(cells))
	for _, c := range cells {
		switch strings.ToLower(string(c.Status)) {
		case "untested":
			c.Status = StatusNotTested
		case "in_progress":
			c.Status = StatusAttempted
		case "tested_negative":
			c.Status, c.Outcome = StatusCompleted, "NEGATIVE"
		case "hypothesis":
			c.Status = StatusInconclusive
		case "finding":
			c.Status, c.Outcome = StatusCompleted, "FINDING"
		}
		k := cellKey(c.Asset, c.Endpoint, c.Parameter, c.VulnClass)
		if c.ID == "" {
			c.ID = k
		}
		if _, exists := m.cells[k]; !exists {
			m.order = append(m.order, k)
		}
		m.cells[k] = c
	}
}

// Stats computes coverage completion counts.
func (m *Matrix) Stats() Stats {
	if m == nil {
		return Stats{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var st Stats
	st.Total = len(m.order)
	completed := 0
	for _, k := range m.order {
		switch m.cells[k].Status {
		case StatusNotTested:
			st.Untested++
			st.NotTested++
		case StatusAttempted:
			st.InProgress++
			st.Attempted++
		case StatusCompleted:
			st.Completed++
			if m.cells[k].Outcome == "FINDING" {
				st.Finding++
			} else {
				st.TestedNegative++
			}
			completed++
		case StatusBlocked:
			st.Blocked++
		case StatusInconclusive:
			st.Hypothesis++
			st.Inconclusive++
		}
	}
	if st.Total > 0 {
		st.CompletionPct = float64(completed) * 100.0 / float64(st.Total)
	}
	return st
}

// DetectDivergence checks whether an executed action diverges from the top-ranked coverage cell.
func DetectDivergence(top CoverageCell, tool, input string) (bool, string) {
	if top.ID == "" {
		return false, ""
	}
	low := strings.ToLower(tool + " " + input)
	if top.Endpoint != "" && strings.Contains(low, strings.ToLower(top.Endpoint)) {
		return false, ""
	}
	if top.Parameter != "" && strings.Contains(low, strings.ToLower(top.Parameter)) {
		return false, ""
	}
	if top.VulnClass != "" && strings.Contains(low, strings.ToLower(top.VulnClass)) {
		return false, ""
	}
	return true, "model chose " + tool + " instead of top-ranked cell " + top.ID
}
