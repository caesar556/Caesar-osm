package intel

import (
	"fmt"
	"strings"
	"sync"
)

// Manager coordinates persistent user memory, local learning, and isolated domain workspaces.
type Manager struct {
	memoryDir  string
	reportsDir string
	mem        *MemoryStore
	domains    map[string]*DomainWorkspace
	mu         sync.Mutex
}

// NewManager initializes the persistent memory & domain reporting manager.
func NewManager(memoryDir, reportsDir string) (*Manager, []string, error) {
	mem, warnings, err := OpenMemoryStore(memoryDir)
	if err != nil {
		return nil, warnings, err
	}
	return &Manager{
		memoryDir:  memoryDir,
		reportsDir: reportsDir,
		mem:        mem,
		domains:    map[string]*DomainWorkspace{},
	}, warnings, nil
}

// Memory returns the underlying MemoryStore.
func (m *Manager) Memory() *MemoryStore { return m.mem }

// Domain returns an active or newly opened/initialized DomainWorkspace.
func (m *Manager) Domain(domain, scopeSpec string) (*DomainWorkspace, error) {
	key := strings.ToLower(strings.TrimSpace(domain))
	if key == "" {
		return nil, ErrInvalidScope
	}
	m.mu.Lock()
	ws, ok := m.domains[key]
	m.mu.Unlock()
	if ok {
		return ws, nil
	}
	ws, err := InitDomain(m.reportsDir, domain, scopeSpec)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.domains[key] = ws
	m.mu.Unlock()
	return ws, nil
}

// StartEngagement initializes/resumes a domain workspace, registers initial targets,
// and returns the combined persistent memory + resume context for the agent.
func (m *Manager) StartEngagement(domain, scopeSpec string, targets []string) (*DomainWorkspace, string, error) {
	ws, err := m.Domain(domain, scopeSpec)
	if err != nil {
		return nil, "", err
	}
	var techs []string
	for _, t := range targets {
		if ts, err := ws.EnsureTarget(t); err == nil && ts != nil {
			techs = append(techs, ts.Technologies...)
		}
	}
	st := ws.State()
	memCtx := m.mem.RenderContext(MemoryQuery{
		Domain:       st.Domain,
		Technologies: techs,
	}, 4000)

	var b strings.Builder
	if memCtx != "" {
		b.WriteString(memCtx)
		b.WriteString("\n")
	}
	if len(st.ToolOutputs) > 0 || len(st.ConfirmedFindings) > 0 || len(st.PotentialFindings) > 0 || len(st.UnresolvedLeads) > 0 {
		b.WriteString(ws.BuildResumeBrief())
	}
	return ws, b.String(), nil
}

// ResumeEngagement reopens an existing domain workspace and builds its resume + memory context.
func (m *Manager) ResumeEngagement(domain string) (*DomainWorkspace, string, []string, error) {
	ws, warnings, err := OpenDomain(m.reportsDir, domain)
	if err != nil {
		return nil, "", warnings, err
	}
	m.mu.Lock()
	m.domains[strings.ToLower(strings.TrimSpace(domain))] = ws
	m.mu.Unlock()

	st := ws.State()
	var techs []string
	for _, t := range st.Targets {
		techs = append(techs, t.Technologies...)
	}
	var b strings.Builder
	if memCtx := m.mem.RenderContext(MemoryQuery{Domain: st.Domain, Technologies: techs}, 4000); memCtx != "" {
		b.WriteString(memCtx)
		b.WriteString("\n")
	}
	b.WriteString(ws.BuildResumeBrief())
	return ws, b.String(), warnings, nil
}

// RecordFeedback records user feedback/corrections into persistent memory.
func (m *Manager) RecordFeedback(fb UserFeedback) error {
	return m.mem.RecordUserFeedback(fb)
}

// ExtractLessons extracts reusable lessons from a domain engagement's confirmed findings,
// rejected hypotheses, and tool failures into persistent memory.
func (m *Manager) ExtractLessons(domain string) error {
	ws, err := m.Domain(domain, "")
	if err != nil {
		return err
	}
	st := ws.State()

	for _, f := range st.ConfirmedFindings {
		var ref string
		if len(f.EvidenceRefs) > 0 {
			ref = f.EvidenceRefs[0].ExecID
		}
		_ = m.mem.AddEntry(MemoryEntry{
			Section:     SectionVulnerabilities,
			Source:      SourceEngagementVerified,
			TopicKey:    fmt.Sprintf("vuln:%s:%s", f.VulnerabilityType, f.AffectedTarget),
			Title:       fmt.Sprintf("%s on %s", f.VulnerabilityType, f.AffectedTarget),
			Content:     f.Description,
			Domain:      st.Domain,
			EvidenceRef: ref,
		})
	}

	for _, u := range st.UnresolvedLeads {
		if u.Reason == ReasonToolFailed || u.Reason == ReasonBlocker {
			_ = m.mem.RecordMistake(MistakeRecord{
				TopicKey:   fmt.Sprintf("tool_fail:%s:%s", u.Reason, strings.Join(u.AttemptedActions, "_")),
				Title:      fmt.Sprintf("%s on %s", u.Reason, u.AffectedTarget),
				WhatFailed: strings.Join(u.AttemptedActions, "; "),
				WhyFailed:  strings.Join(u.ToolErrors, "; "),
				Lesson:     u.RecommendedUserAction,
				Domain:     st.Domain,
			})
		}
	}
	return ws.SyncMarkdown()
}
