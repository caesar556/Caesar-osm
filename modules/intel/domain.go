package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// DomainWorkspace manages an isolated investigation directory for a single domain.
type DomainWorkspace struct {
	dir       string
	statePath string
	state     DomainState
	mu        sync.RWMutex
}

// InitDomain creates or opens an isolated domain workspace under reportsDir/<domain>/.
func InitDomain(reportsDir, domain, scopeSpec string) (*DomainWorkspace, error) {
	seg, err := SanitizePathSegment(domain)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidScope, err)
	}
	dir, err := SafeJoin(reportsDir, seg)
	if err != nil {
		return nil, err
	}
	for _, sub := range []string{
		"targets", "reconnaissance", "investigations",
		"findings", "unresolved", "evidence", "tool-outputs",
	} {
		p, err := SafeJoin(dir, sub)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(p, 0o700); err != nil {
			return nil, err
		}
	}

	ws := &DomainWorkspace{
		dir:       dir,
		statePath: filepath.Join(dir, "state.json"),
	}
	if _, err := os.Stat(ws.statePath); err == nil {
		loaded, _, lerr := OpenDomain(reportsDir, domain)
		if lerr == nil {
			if scopeSpec != "" && loaded.state.ScopeSpec == "" {
				loaded.mu.Lock()
				loaded.state.ScopeSpec = scopeSpec
				loaded.state.UpdatedAt = time.Now().UTC()
				_ = loaded.saveLocked()
				loaded.mu.Unlock()
			}
			return loaded, nil
		}
	}

	now := time.Now().UTC()
	ws.state = DomainState{
		Domain:          strings.ToLower(strings.TrimSpace(domain)),
		ScopeSpec:       scopeSpec,
		CreatedAt:       now,
		UpdatedAt:       now,
		Targets:         map[string]*TargetState{},
		CompletedChecks: map[string]time.Time{},
		History: []HistoryEvent{{
			Timestamp: now,
			Kind:      "init",
			Summary:   fmt.Sprintf("Initialized engagement workspace for %s", domain),
		}},
	}
	ws.ensureTargetLocked(ws.state.Domain)
	if err := ws.saveLocked(); err != nil {
		return nil, err
	}
	return ws, nil
}

// OpenDomain loads an existing domain workspace, recovering from state.json.bak if corrupted.
func OpenDomain(reportsDir, domain string) (*DomainWorkspace, []string, error) {
	seg, err := SanitizePathSegment(domain)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidScope, err)
	}
	dir, err := SafeJoin(reportsDir, seg)
	if err != nil {
		return nil, nil, err
	}
	ws := &DomainWorkspace{
		dir:       dir,
		statePath: filepath.Join(dir, "state.json"),
	}
	var warnings []string

	load := func(p string) (DomainState, error) {
		b, err := os.ReadFile(p)
		if err != nil {
			return DomainState{}, err
		}
		var st DomainState
		if err := json.Unmarshal(b, &st); err != nil {
			return DomainState{}, err
		}
		return st, nil
	}

	st, err := load(ws.statePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, err
		}
		warnings = append(warnings, fmt.Sprintf("state.json corrupted (%v); attempting backup recovery", err))
		bak, berr := load(ws.statePath + ".bak")
		if berr != nil {
			return nil, warnings, fmt.Errorf("failed to recover domain state: %w", err)
		}
		st = bak
		warnings = append(warnings, "recovered domain state from state.json.bak")
	}

	if st.Targets == nil {
		st.Targets = map[string]*TargetState{}
	}
	if st.CompletedChecks == nil {
		st.CompletedChecks = map[string]time.Time{}
	}
	ws.state = st
	if len(warnings) > 0 {
		ws.mu.Lock()
		_ = ws.saveLocked()
		ws.mu.Unlock()
	}
	return ws, warnings, nil
}

// Dir returns the root directory of this domain workspace.
func (w *DomainWorkspace) Dir() string { return w.dir }

// State returns a snapshot copy of the current DomainState.
func (w *DomainWorkspace) State() DomainState {
	w.mu.RLock()
	defer w.mu.RUnlock()
	b, _ := json.Marshal(w.state)
	var cp DomainState
	_ = json.Unmarshal(b, &cp)
	return cp
}

// EnsureTarget ensures a target exists in this domain workspace.
func (w *DomainWorkspace) EnsureTarget(target string) (*TargetState, error) {
	if _, err := SanitizePathSegment(target); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	ts := w.ensureTargetLocked(target)
	if err := w.saveLocked(); err != nil {
		return nil, err
	}
	cp := *ts
	return &cp, nil
}

func (w *DomainWorkspace) ensureTargetLocked(target string) *TargetState {
	key := strings.ToLower(strings.TrimSpace(target))
	if key == "" {
		key = w.state.Domain
	}
	if ts, ok := w.state.Targets[key]; ok {
		return ts
	}
	ts := &TargetState{
		Name:      key,
		UpdatedAt: time.Now().UTC(),
	}
	w.state.Targets[key] = ts
	return ts
}

// RecordRecon merges reconnaissance discoveries into the target state.
func (w *DomainWorkspace) RecordRecon(target string, upd ReconUpdate) error {
	if _, err := SanitizePathSegment(target); err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()

	ts := w.ensureTargetLocked(target)
	now := time.Now().UTC()
	ts.Subdomains = mergeUnique(ts.Subdomains, upd.Subdomains)
	ts.Services = mergeUnique(ts.Services, upd.Services)
	ts.Technologies = mergeUnique(ts.Technologies, upd.Technologies)
	ts.Endpoints = mergeUnique(ts.Endpoints, upd.Endpoints)
	ts.Parameters = mergeUnique(ts.Parameters, upd.Parameters)
	ts.Headers = mergeUnique(ts.Headers, sanitizeSlice(upd.Headers))
	ts.Notes = mergeUnique(ts.Notes, sanitizeSlice(upd.Notes))
	ts.UpdatedAt = now

	w.state.History = append(w.state.History, HistoryEvent{
		Timestamp: now,
		Target:    ts.Name,
		Kind:      "recon",
		Summary: fmt.Sprintf("Recon update on %s (+%d subdomains, +%d endpoints, +%d tech)",
			ts.Name, len(upd.Subdomains), len(upd.Endpoints), len(upd.Technologies)),
	})
	w.state.UpdatedAt = now
	return w.saveLocked()
}

// RecordToolExecution applies the storage policy and records execution metadata,
// completed checks, and unresolved leads on tool failure.
func (w *DomainWorkspace) RecordToolExecution(rec ToolOutputRecord) (ToolOutputMeta, error) {
	if rec.Target == "" {
		rec.Target = w.state.Domain
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}

	meta, err := SaveToolOutput(w.dir, rec)
	if err != nil {
		return meta, err
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	w.ensureTargetLocked(rec.Target)
	if meta.Tier == TierDiscard {
		w.state.DiscardedCount++
	} else {
		w.state.ToolOutputs = append(w.state.ToolOutputs, meta)
		if rec.Ran && rec.CheckKey != "" && rec.Error == "" && rec.Blocked == "" {
			w.state.CompletedChecks[rec.Target+"::"+rec.CheckKey] = rec.Timestamp
		}
		w.state.History = append(w.state.History, HistoryEvent{
			Timestamp: rec.Timestamp,
			Target:    rec.Target,
			Kind:      "tool",
			Summary:   fmt.Sprintf("[%s] %s (%s)", rec.Tool, meta.InputSummary, meta.Tier),
			ExecID:    meta.ExecID,
		})
	}

	if rec.Error != "" || rec.Blocked != "" {
		reason := ReasonToolFailed
		errText := rec.Error
		if rec.Blocked != "" {
			reason = ReasonBlocker
			errText = "blocked: " + rec.Blocked
		}
		w.state.UnresolvedLeads = append(w.state.UnresolvedLeads, UnresolvedLead{
			ID:                       newID("unres"),
			AffectedTarget:           rec.Target,
			Reason:                   reason,
			WhatCouldNotBeDetermined: fmt.Sprintf("Tool %s did not complete for input %q", rec.Tool, meta.InputSummary),
			AttemptedActions:         []string{fmt.Sprintf("%s %s", rec.Tool, meta.InputSummary)},
			ToolErrors:               []string{RedactSecrets(errText)},
			RecommendedUserAction:    fmt.Sprintf("Verify %s availability/permissions or review blocker: %s", rec.Tool, RedactSecrets(errText)),
			CreatedAt:                rec.Timestamp,
			UpdatedAt:                rec.Timestamp,
		})
	}

	w.state.UpdatedAt = rec.Timestamp
	return meta, w.saveLocked()
}

// IsCheckCompleted reports whether a check key was already completed for target.
func (w *DomainWorkspace) IsCheckCompleted(target, checkKey string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	_, ok := w.state.CompletedChecks[strings.ToLower(strings.TrimSpace(target))+"::"+checkKey]
	return ok
}

// AddHypothesis records or updates an investigation hypothesis.
func (w *DomainWorkspace) AddHypothesis(h Hypothesis) error {
	now := time.Now().UTC()
	if h.ID == "" {
		h.ID = newID("hyp")
	}
	if h.Status == "" {
		h.Status = "open"
	}
	if h.CreatedAt.IsZero() {
		h.CreatedAt = now
	}
	h.UpdatedAt = now
	h.Statement = RedactSecrets(SanitizeUntrustedText(h.Statement))

	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureTargetLocked(h.Target)

	replaced := false
	for i := range w.state.Hypotheses {
		if w.state.Hypotheses[i].ID == h.ID {
			w.state.Hypotheses[i] = h
			replaced = true
			break
		}
	}
	if !replaced {
		w.state.Hypotheses = append(w.state.Hypotheses, h)
	}
	w.state.History = append(w.state.History, HistoryEvent{
		Timestamp: now,
		Target:    h.Target,
		Kind:      "hypothesis",
		Summary:   fmt.Sprintf("Hypothesis [%s] (%s): %s", h.ID, h.Status, summarizeText(h.Statement, 120)),
	})
	w.state.UpdatedAt = now
	return w.saveLocked()
}

// AddConfirmedFinding records a confirmed vulnerability. Returns ErrMissingEvidence
// if no execution evidence references are provided.
func (w *DomainWorkspace) AddConfirmedFinding(f ConfirmedFinding) error {
	if len(f.EvidenceRefs) == 0 {
		return ErrMissingEvidence
	}
	for _, ref := range f.EvidenceRefs {
		if strings.TrimSpace(ref.ExecID) == "" {
			return ErrMissingEvidence
		}
	}
	now := time.Now().UTC()
	if f.ID == "" {
		f.ID = newID("conf")
	}
	if f.ValidationStatus == "" {
		f.ValidationStatus = "confirmed"
	}
	if f.Confidence == "" {
		f.Confidence = "high"
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	f.UpdatedAt = now
	f.Description = RedactSecrets(SanitizeUntrustedText(f.Description))
	f.Impact = RedactSecrets(SanitizeUntrustedText(f.Impact))

	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureTargetLocked(f.AffectedTarget)
	w.state.ConfirmedFindings = append(w.state.ConfirmedFindings, f)
	w.state.History = append(w.state.History, HistoryEvent{
		Timestamp: now,
		Target:    f.AffectedTarget,
		Kind:      "finding",
		Summary:   fmt.Sprintf("Confirmed %s on %s (evidence: %s)", f.VulnerabilityType, f.AffectedTarget, f.EvidenceRefs[0].ExecID),
		ExecID:    f.EvidenceRefs[0].ExecID,
	})
	w.state.UpdatedAt = now
	return w.saveLocked()
}

// AddPotentialFinding records an unverified vulnerability hypothesis.
func (w *DomainWorkspace) AddPotentialFinding(f PotentialFinding) error {
	now := time.Now().UTC()
	if f.ID == "" {
		f.ID = newID("pot")
	}
	if f.Confidence == "" {
		f.Confidence = "medium"
	}
	if f.CreatedAt.IsZero() {
		f.CreatedAt = now
	}
	f.UpdatedAt = now
	f.WhySuspected = RedactSecrets(SanitizeUntrustedText(f.WhySuspected))

	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureTargetLocked(f.AffectedTarget)
	w.state.PotentialFindings = append(w.state.PotentialFindings, f)
	w.state.History = append(w.state.History, HistoryEvent{
		Timestamp: now,
		Target:    f.AffectedTarget,
		Kind:      "potential",
		Summary:   fmt.Sprintf("Potential %s on %s (needs verification)", f.SuspectedType, f.AffectedTarget),
	})
	w.state.UpdatedAt = now
	return w.saveLocked()
}

// AddUnresolvedLead records an investigation blocker or inconclusive lead.
func (w *DomainWorkspace) AddUnresolvedLead(u UnresolvedLead) error {
	now := time.Now().UTC()
	if u.ID == "" {
		u.ID = newID("unres")
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	u.WhatCouldNotBeDetermined = RedactSecrets(u.WhatCouldNotBeDetermined)
	u.RecommendedUserAction = RedactSecrets(u.RecommendedUserAction)

	w.mu.Lock()
	defer w.mu.Unlock()
	w.ensureTargetLocked(u.AffectedTarget)
	w.state.UnresolvedLeads = append(w.state.UnresolvedLeads, u)
	w.state.History = append(w.state.History, HistoryEvent{
		Timestamp: now,
		Target:    u.AffectedTarget,
		Kind:      "unresolved",
		Summary:   fmt.Sprintf("Unresolved (%s) on %s: %s", u.Reason, u.AffectedTarget, summarizeText(u.WhatCouldNotBeDetermined, 120)),
	})
	w.state.UpdatedAt = now
	return w.saveLocked()
}

// BuildResumeBrief produces a structured continuity summary for resuming an engagement.
func (w *DomainWorkspace) BuildResumeBrief() string {
	w.mu.RLock()
	defer w.mu.RUnlock()

	var b strings.Builder
	fmt.Fprintf(&b, "[Investigation Resume Brief: %s]\n", w.state.Domain)
	fmt.Fprintf(&b, "Scope: %s\n", w.state.ScopeSpec)

	var targetNames []string
	for k := range w.state.Targets {
		targetNames = append(targetNames, k)
	}
	sort.Strings(targetNames)

	b.WriteString("\n1. Discovered Targets & Assets:\n")
	for _, name := range targetNames {
		t := w.state.Targets[name]
		fmt.Fprintf(&b, "- %s: %d subdomains, %d technologies (%s), %d endpoints, %d parameters\n",
			t.Name, len(t.Subdomains), len(t.Technologies), strings.Join(t.Technologies, ", "), len(t.Endpoints), len(t.Parameters))
	}

	fmt.Fprintf(&b, "\n2. Completed Checks (%d) — do not repeat unnecessarily:\n", len(w.state.CompletedChecks))
	for k := range w.state.CompletedChecks {
		fmt.Fprintf(&b, "- %s\n", k)
	}

	fmt.Fprintf(&b, "\n3. Confirmed Findings (%d):\n", len(w.state.ConfirmedFindings))
	for _, f := range w.state.ConfirmedFindings {
		fmt.Fprintf(&b, "- [%s] %s on %s (status: %s, confidence: %s)\n", f.ID, f.VulnerabilityType, f.AffectedTarget, f.ValidationStatus, f.Confidence)
	}

	var rejected []Hypothesis
	var openHyp []Hypothesis
	for _, h := range w.state.Hypotheses {
		if h.Status == "rejected" {
			rejected = append(rejected, h)
		} else if h.Status == "open" {
			openHyp = append(openHyp, h)
		}
	}
	fmt.Fprintf(&b, "\n4. Rejected Hypotheses (%d):\n", len(rejected))
	for _, h := range rejected {
		fmt.Fprintf(&b, "- [%s] %s: %s (reason: %s)\n", h.ID, h.Target, h.Statement, h.Reason)
	}

	fmt.Fprintf(&b, "\n5. Potential Findings Requiring Verification (%d):\n", len(w.state.PotentialFindings))
	for _, p := range w.state.PotentialFindings {
		fmt.Fprintf(&b, "- [%s] %s on %s — next: %s\n", p.ID, p.SuspectedType, p.AffectedTarget, strings.Join(p.RecommendedNextSteps, "; "))
	}

	fmt.Fprintf(&b, "\n6. Unresolved Leads & Failed Tools (%d):\n", len(w.state.UnresolvedLeads))
	for _, u := range w.state.UnresolvedLeads {
		if u.Resolved {
			continue
		}
		fmt.Fprintf(&b, "- [%s] (%s) %s: %s | User action: %s\n", u.ID, u.Reason, u.AffectedTarget, u.WhatCouldNotBeDetermined, u.RecommendedUserAction)
	}

	if len(openHyp) > 0 || len(w.state.PotentialFindings) > 0 {
		b.WriteString("\n7. Recommended Next Steps:\n")
		for _, p := range w.state.PotentialFindings {
			for _, step := range p.RecommendedNextSteps {
				fmt.Fprintf(&b, "- Verify %s (%s): %s\n", p.SuspectedType, p.AffectedTarget, step)
			}
		}
		for _, h := range openHyp {
			fmt.Fprintf(&b, "- Test open hypothesis on %s: %s\n", h.Target, h.Statement)
		}
	}
	return b.String()
}

// SyncMarkdown regenerates all human-readable Markdown files for this domain atomically.
func (w *DomainWorkspace) SyncMarkdown() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.syncMarkdownLocked()
}

func (w *DomainWorkspace) saveLocked() error {
	data, err := json.MarshalIndent(w.state, "", "  ")
	if err != nil {
		return err
	}
	if err := AtomicWriteFile(w.statePath, data, 0o600, true); err != nil {
		return err
	}
	return w.syncMarkdownLocked()
}

func (w *DomainWorkspace) syncMarkdownLocked() error {
	if err := AtomicWriteFile(filepath.Join(w.dir, "README.md"), []byte(w.renderReadmeLocked()), 0o600, false); err != nil {
		return err
	}
	if err := AtomicWriteFile(filepath.Join(w.dir, "scope.md"), []byte(w.renderScopeLocked()), 0o600, false); err != nil {
		return err
	}
	if err := AtomicWriteFile(filepath.Join(w.dir, "index.md"), []byte(w.renderIndexLocked()), 0o600, false); err != nil {
		return err
	}

	for _, ts := range w.state.Targets {
		if err := w.writeTargetMarkdownLocked(ts); err != nil {
			return err
		}
	}

	for _, f := range w.state.ConfirmedFindings {
		seg, err := SanitizePathSegment(f.ID)
		if err != nil {
			continue
		}
		p, err := SafeJoin(w.dir, "findings", "confirmed-"+seg+".md")
		if err != nil {
			continue
		}
		if err := AtomicWriteFile(p, []byte(renderConfirmedFinding(f)), 0o600, false); err != nil {
			return err
		}
	}

	for _, f := range w.state.PotentialFindings {
		seg, err := SanitizePathSegment(f.ID)
		if err != nil {
			continue
		}
		p, err := SafeJoin(w.dir, "findings", "potential-"+seg+".md")
		if err != nil {
			continue
		}
		if err := AtomicWriteFile(p, []byte(renderPotentialFinding(f)), 0o600, false); err != nil {
			return err
		}
	}

	for _, u := range w.state.UnresolvedLeads {
		seg, err := SanitizePathSegment(u.ID)
		if err != nil {
			continue
		}
		p, err := SafeJoin(w.dir, "unresolved", seg+".md")
		if err != nil {
			continue
		}
		if err := AtomicWriteFile(p, []byte(renderUnresolvedLead(u)), 0o600, false); err != nil {
			return err
		}
	}

	manifest, err := json.MarshalIndent(w.state.ToolOutputs, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(filepath.Join(w.dir, "evidence", "manifest.json"), manifest, 0o600, false)
}

func (w *DomainWorkspace) writeTargetMarkdownLocked(ts *TargetState) error {
	seg, err := SanitizePathSegment(ts.Name)
	if err != nil {
		return err
	}
	tdir, err := SafeJoin(w.dir, "targets", seg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(tdir, 0o700); err != nil {
		return err
	}

	profile := fmt.Sprintf("# Target Profile: %s\n\n- Domain: %s\n- Updated: %s\n- Subdomains: %d\n- Services: %d\n",
		ts.Name, w.state.Domain, ts.UpdatedAt.Format(time.RFC3339), len(ts.Subdomains), len(ts.Services))
	if len(ts.Subdomains) > 0 {
		profile += "\n## Subdomains\n" + bulletList(ts.Subdomains)
	}
	if len(ts.Services) > 0 {
		profile += "\n## Services\n" + bulletList(ts.Services)
	}
	if len(ts.Headers) > 0 {
		profile += "\n## Interesting Headers\n" + bulletList(ts.Headers)
	}

	tech := fmt.Sprintf("# Technologies: %s\n\n%s", ts.Name, orNone(bulletList(ts.Technologies)))
	ep := fmt.Sprintf("# Endpoints & Parameters: %s\n\n## Endpoints\n%s\n## Parameters\n%s",
		ts.Name, orNone(bulletList(ts.Endpoints)), orNone(bulletList(ts.Parameters)))

	var vulns strings.Builder
	fmt.Fprintf(&vulns, "# Vulnerabilities: %s\n\n## Confirmed Findings (Verified)\n", ts.Name)
	confCount := 0
	for _, f := range w.state.ConfirmedFindings {
		if strings.EqualFold(f.AffectedTarget, ts.Name) {
			confCount++
			fmt.Fprintf(&vulns, "- **%s** (`%s`, confidence: %s)\n", f.VulnerabilityType, f.ID, f.Confidence)
		}
	}
	if confCount == 0 {
		vulns.WriteString("_None confirmed._\n")
	}
	vulns.WriteString("\n## Potential Findings (Unverified Hypotheses)\n")
	potCount := 0
	for _, f := range w.state.PotentialFindings {
		if strings.EqualFold(f.AffectedTarget, ts.Name) {
			potCount++
			fmt.Fprintf(&vulns, "- **[POTENTIAL] %s** (`%s`): %s\n", f.SuspectedType, f.ID, f.WhySuspected)
		}
	}
	if potCount == 0 {
		vulns.WriteString("_None._\n")
	}

	var unres strings.Builder
	fmt.Fprintf(&unres, "# Unresolved Leads: %s\n\n", ts.Name)
	unresCount := 0
	for _, u := range w.state.UnresolvedLeads {
		if strings.EqualFold(u.AffectedTarget, ts.Name) {
			unresCount++
			fmt.Fprintf(&unres, "- **%s** (`%s`): %s — *Next*: %s\n", u.Reason, u.ID, u.WhatCouldNotBeDetermined, u.RecommendedUserAction)
		}
	}
	if unresCount == 0 {
		unres.WriteString("_None._\n")
	}

	var hist strings.Builder
	fmt.Fprintf(&hist, "# Chronological History: %s\n\n", ts.Name)
	for _, h := range w.state.History {
		if h.Target == "" || strings.EqualFold(h.Target, ts.Name) {
			fmt.Fprintf(&hist, "- `%s` [%s] %s\n", h.Timestamp.Format(time.RFC3339), h.Kind, h.Summary)
		}
	}

	files := map[string]string{
		"profile.md":         profile,
		"technologies.md":    tech,
		"endpoints.md":       ep,
		"vulnerabilities.md": vulns.String(),
		"unresolved.md":      unres.String(),
		"history.md":         hist.String(),
	}
	for name, content := range files {
		if err := AtomicWriteFile(filepath.Join(tdir, name), []byte(content), 0o600, false); err != nil {
			return err
		}
	}
	return nil
}

func (w *DomainWorkspace) renderReadmeLocked() string {
	return fmt.Sprintf("# Engagement: %s\n\n- Scope: `%s`\n- Created: %s\n- Updated: %s\n- Targets: %d\n- Confirmed Findings: %d\n- Potential Findings: %d\n- Unresolved Leads: %d\n\n%s",
		w.state.Domain, w.state.ScopeSpec, w.state.CreatedAt.Format(time.RFC3339), w.state.UpdatedAt.Format(time.RFC3339),
		len(w.state.Targets), len(w.state.ConfirmedFindings), len(w.state.PotentialFindings), len(w.state.UnresolvedLeads),
		w.buildResumeBriefLocked())
}

func (w *DomainWorkspace) buildResumeBriefLocked() string {
	// Reuse BuildResumeBrief formatting without re-locking.
	var b strings.Builder
	b.WriteString("## Current Status & Continuity\n")
	fmt.Fprintf(&b, "- Completed checks: %d\n", len(w.state.CompletedChecks))
	fmt.Fprintf(&b, "- Preserved/summarized tool outputs: %d (discarded noise: %d)\n", len(w.state.ToolOutputs), w.state.DiscardedCount)
	return b.String()
}

func (w *DomainWorkspace) renderScopeLocked() string {
	return fmt.Sprintf("# Scope: %s\n\nAuthorized scope specification:\n\n```\n%s\n```\n", w.state.Domain, w.state.ScopeSpec)
}

func (w *DomainWorkspace) renderIndexLocked() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Index: %s\n\n", w.state.Domain)
	b.WriteString("## Confirmed Findings\n")
	if len(w.state.ConfirmedFindings) == 0 {
		b.WriteString("_None._\n")
	}
	for _, f := range w.state.ConfirmedFindings {
		fmt.Fprintf(&b, "- `%s`: %s on `%s` (`findings/confirmed-%s.md`)\n", f.ID, f.VulnerabilityType, f.AffectedTarget, f.ID)
	}
	b.WriteString("\n## Potential Findings (Unverified)\n")
	if len(w.state.PotentialFindings) == 0 {
		b.WriteString("_None._\n")
	}
	for _, f := range w.state.PotentialFindings {
		fmt.Fprintf(&b, "- `%s`: %s on `%s` (`findings/potential-%s.md`)\n", f.ID, f.SuspectedType, f.AffectedTarget, f.ID)
	}
	b.WriteString("\n## Unresolved Investigations\n")
	if len(w.state.UnresolvedLeads) == 0 {
		b.WriteString("_None._\n")
	}
	for _, u := range w.state.UnresolvedLeads {
		fmt.Fprintf(&b, "- `%s`: [%s] on `%s` (`unresolved/%s.md`)\n", u.ID, u.Reason, u.AffectedTarget, u.ID)
	}
	return b.String()
}

func renderConfirmedFinding(f ConfirmedFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [CONFIRMED] %s\n\n", f.VulnerabilityType)
	fmt.Fprintf(&b, "- **ID**: `%s`\n- **Affected Target**: `%s`\n- **Confidence**: %s\n- **Validation Status**: %s\n\n",
		f.ID, f.AffectedTarget, f.Confidence, f.ValidationStatus)
	fmt.Fprintf(&b, "## Description\n%s\n\n", f.Description)
	fmt.Fprintf(&b, "## Impact\n%s\n\n", f.Impact)
	b.WriteString("## Reproduction Steps\n")
	for i, s := range f.ReproductionSteps {
		fmt.Fprintf(&b, "%d. %s\n", i+1, s)
	}
	b.WriteString("\n## Evidence References\n")
	for _, ref := range f.EvidenceRefs {
		fmt.Fprintf(&b, "- ExecID: `%s` | SHA256: `%s` | Artifact: `%s`\n", ref.ExecID, ref.SHA256, ref.ArtifactPath)
	}
	return b.String()
}

func renderPotentialFinding(f PotentialFinding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [POTENTIAL — UNVERIFIED] %s\n\n", f.Title)
	fmt.Fprintf(&b, "- **ID**: `%s`\n- **Affected Target**: `%s`\n- **Suspected Type**: %s\n- **Confidence**: %s\n\n",
		f.ID, f.AffectedTarget, f.SuspectedType, f.Confidence)
	fmt.Fprintf(&b, "## Why Suspected\n%s\n\n", f.WhySuspected)
	b.WriteString("## Supporting Observations\n" + orNone(bulletList(f.SupportingObservations)))
	b.WriteString("\n## Tests Already Performed\n" + orNone(bulletList(f.TestsPerformed)))
	b.WriteString("\n## Missing Evidence\n" + orNone(bulletList(f.MissingEvidence)))
	b.WriteString("\n## Recommended Next Steps\n" + orNone(bulletList(f.RecommendedNextSteps)))
	return b.String()
}

func renderUnresolvedLead(u UnresolvedLead) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [UNRESOLVED] %s (%s)\n\n", u.AffectedTarget, u.Reason)
	fmt.Fprintf(&b, "- **ID**: `%s`\n- **Resolved**: %v\n\n", u.ID, u.Resolved)
	fmt.Fprintf(&b, "## What Could Not Be Determined\n%s\n\n", u.WhatCouldNotBeDetermined)
	b.WriteString("## Attempted Actions\n" + orNone(bulletList(u.AttemptedActions)))
	if len(u.ToolErrors) > 0 {
		b.WriteString("\n## Tool Errors / Blockers\n" + bulletList(u.ToolErrors))
	}
	fmt.Fprintf(&b, "\n## Recommended User Action\n%s\n", u.RecommendedUserAction)
	return b.String()
}

func sanitizeSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = RedactSecrets(SanitizeUntrustedText(s))
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

func bulletList(items []string) string {
	var b strings.Builder
	for _, it := range items {
		fmt.Fprintf(&b, "- %s\n", it)
	}
	return b.String()
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "_None._\n"
	}
	return s
}
