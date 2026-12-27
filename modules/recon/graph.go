package recon

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"
)

type ReconSnapshot struct {
	Target  string
	Assets  []Asset
	Links   []Link
	Steps   []Step
	Leads   []Lead
	Version uint64
}

// SnapshotForPlanner returns an immutable deep copy for planner/input building.
func (m *Map) SnapshotForPlanner() ReconSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	snap := ReconSnapshot{Target: m.Target, Version: m.version}
	snap.Assets = make([]Asset, 0, len(m.Assets))
	for _, a := range m.Assets {
		if a == nil {
			continue
		}
		c := *a
		c.Sources = append([]string(nil), a.Sources...)
		c.Notes = append([]string(nil), a.Notes...)
		snap.Assets = append(snap.Assets, c)
	}
	sort.Slice(snap.Assets, func(i, j int) bool {
		if snap.Assets[i].Name != snap.Assets[j].Name {
			return snap.Assets[i].Name < snap.Assets[j].Name
		}
		return snap.Assets[i].Kind < snap.Assets[j].Kind
	})
	snap.Links = append([]Link(nil), m.Links...)
	sort.Slice(snap.Links, func(i, j int) bool {
		if snap.Links[i].From != snap.Links[j].From {
			return snap.Links[i].From < snap.Links[j].From
		}
		if snap.Links[i].To != snap.Links[j].To {
			return snap.Links[i].To < snap.Links[j].To
		}
		return snap.Links[i].Rel < snap.Links[j].Rel
	})
	snap.Steps = append([]Step(nil), m.Steps...)
	sort.Slice(snap.Steps, func(i, j int) bool { return snap.Steps[i].ID < snap.Steps[j].ID })
	snap.Leads = make([]Lead, 0, len(m.Leads))
	for _, l := range m.Leads {
		if l == nil {
			continue
		}
		snap.Leads = append(snap.Leads, *l)
	}
	sort.Slice(snap.Leads, func(i, j int) bool {
		if snap.Leads[i].About != snap.Leads[j].About {
			return snap.Leads[i].About < snap.Leads[j].About
		}
		return snap.Leads[i].ID < snap.Leads[j].ID
	})
	return snap
}

// Shots is the folder with the screenshots of its hosts.
func (m *Map) Shots() string { return strings.TrimSuffix(m.path, ".json") + "-shots" }

// Get returns a copy of an asset.
func (m *Map) Get(name string) (Asset, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.idx[name]; a != nil {
		return *a, true
	}
	return Asset{}, false
}

// Known: the domain is in the map and nobody showed that it is somebody else's.
func (m *Map) Known(name string) bool {
	a, ok := m.Get(name)
	return ok && a.Own != No
}

// Linked: what the links from (or to, with back) name with relation rel hold.
func (m *Map) Linked(name, rel string, back bool) (out []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.linked(name, rel, back)
}

func (m *Map) linked(name, rel string, back bool) (out []string) {
	for _, l := range m.Links {
		if l.Rel != rel {
			continue
		}
		if !back && l.From == name {
			out = append(out, l.To)
		} else if back && l.To == name {
			out = append(out, l.From)
		}
	}
	return out
}

// Tenanted: confirmed domains with their tenant.
func (m *Map) Tenanted() (out [][2]string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range m.Links {
		if l.Rel == "tenant" && m.ours(l.From) {
			out = append(out, [2]string{l.From, l.To})
		}
	}
	return out
}

// Ours: name is the target's: confirmed itself, or under a confirmed domain.
func (m *Map) Ours(name string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ours(name)
}

func (m *Map) ours(name string) bool {
	if a := m.idx[name]; a != nil && a.Kind != "host" {
		if a.Scope == ScopeOut {
			return false // explicitly out of scope: never authorized
		}
		if a.Scope == ScopeIn {
			return true // explicitly in scope: authorized regardless of Own
		}
		return a.Own == Seed || a.Own == Yes // unknown scope: fall back to ownership
	} else if a != nil && a.Own == No {
		return false
	}
	if strings.Contains(name, ".") && Apex(name) != name {
		return m.ours(Apex(name))
	}
	return false
}

// add takes one fact in and says whether its asset is new. mu is held (or nobody else has m yet).
func (m *Map) add(f Fact, source, own string) (*Asset, bool) {
	a := m.idx[f.To]
	fresh := a == nil
	if fresh {
		if f.Kind == "host" {
			n := 0
			for _, x := range m.Assets {
				if x.Kind == "host" && strings.HasSuffix(x.Name, "."+Apex(f.To)) {
					n++
				}
			}
			if n >= maxHosts {
				return nil, false
			}
		}
		scope := ScopeUnknown
		if own == Seed {
			scope = ScopeIn
		}
		a = &Asset{Kind: f.Kind, Name: f.To, Own: own, Scope: scope, Seen: time.Now().UTC()}
		m.Assets, m.idx[f.To] = append(m.Assets, a), a
		if own == Seed {
			a.Why = "you named it"
			m.follow(a)
		}
	}
	if !slices.Contains(a.Sources, source) {
		a.Sources = append(a.Sources, source)
	}
	if f.Note != "" && !slices.Contains(a.Notes, f.Note) && len(a.Notes) < 12 {
		a.Notes = append(a.Notes, f.Note)
	}
	return a, fresh
}

// Record takes in what a call gave: its step, its facts, and what follows from them. fresh: the assets nobody knew.
func (m *Map) Record(tool, input, source, status, out string, facts []Fact) (step int, fresh []Asset) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := []rune(out); len(r) > maxOut {
		out = string(r[:maxOut])
	}
	step = len(m.Steps) + 1
	m.Steps = append(m.Steps, Step{step, time.Now().UTC(), tool, input, status, out})
	var touched, news []*Asset
	for _, f := range facts {
		if f.To == "" || f.Kind == "" {
			continue
		}
		a, isNew := m.add(f, source, Maybe)
		if a == nil {
			continue
		}
		if isNew {
			news = append(news, a)
		}
		if f.From != "" && f.From != f.To && !slices.ContainsFunc(m.Links, func(l Link) bool { return l.From == f.From && l.Rel == f.Rel && l.To == f.To }) {
			m.Links = append(m.Links, Link{f.From, f.Rel, f.To, step})
		}
		if !slices.Contains(touched, a) {
			touched = append(touched, a)
		}
	}
	for _, a := range touched {
		m.relate(a)
	}
	m.hostLeads(news)
	for _, a := range news {
		fresh = append(fresh, *a)
	}
	m.version++
	return step, fresh
}

// Earlier: the last answer to the same question, if it is from today.
func (m *Map) Earlier(tool, input string) (Step, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.Steps) - 1; i >= 0; i-- {
		if s := m.Steps[i]; s.Tool == tool && s.Input == input && s.Status != "failed" {
			return s, time.Since(s.Time) < 24*time.Hour
		}
	}
	return Step{}, false
}

// Mark and Since: the leads opened between two moments, for the model.
func (m *Map) Mark() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.Leads)
}

func (m *Map) Since(mark int) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return opens(slices.DeleteFunc(slices.Clone(m.Leads[mark:]), func(l *Lead) bool { return l.State != "open" }))
}

// Holds: an address is in a range of the target's.
func (m *Map) Holds(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.Assets, func(r *Asset) bool {
		p, err := netip.ParsePrefix(r.Name)
		return r.Kind == "range" && m.ours(r.Name) && err == nil && p.Contains(a)
	})
}

// Close ends the open leads that say to do this about that.
func (m *Map) Close(do, about, status, result string, step int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state := map[string]string{"ok": "done", "empty": "empty", "failed": "failed"}[status]
	for _, l := range m.Leads {
		if l.Do != do || l.State != "open" && l.State != "failed" {
			continue
		}
		left := slices.DeleteFunc(strings.Fields(l.About), func(w string) bool { return slices.Contains(strings.Fields(about), w) })
		if l.About != about && len(left) > 0 {
			if state != "failed" && len(left) < len(strings.Fields(l.About)) { // a list of hosts, some of them done
				l.About = strings.Join(left, " ")
			}
			continue
		}
		l.State, l.Result, l.Step = state, result, step
		m.version++
	}
}

// lead opens a lead once: the same thing to do about the same asset is never asked twice.
func (m *Map) lead(l Lead) *Lead {
	for _, x := range m.Leads {
		if x.Do == l.Do && x.About == l.About && (l.Do != "judge" || x.Why == l.Why) {
			return x
		}
	}
	l.ID, l.State, l.Score = len(m.Leads)+1, "open", max(0, min(100, l.Score))
	if l.By == "" {
		l.By = "rule"
	}
	for _, s := range m.Steps { // asked before it was known whose it is
		if s.Tool == "recon_lookup" && s.Input == l.Do+" "+l.About && s.Status != "failed" {
			l.State, l.Step = map[string]string{"ok": "done", "empty": "empty"}[s.Status], s.ID
		}
	}
	m.Leads = append(m.Leads, &l)
	m.version++
	return &l
}

// Suppose notes a hypothesis of the agent's.
func (m *Map) Suppose(claim, about string) (*Lead, error) {
	claim = strings.Join(strings.Fields(claim), " ")
	if len(claim) < 8 {
		return nil, errors.New("say what you suppose, in a sentence")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lead(Lead{Do: "judge", About: about, Why: claim, Score: 60, Guess: true, By: "agent"}), nil
}

// Judge ends lead id. verdict yes needs proof: a quote that stands in a recorded output and that the agent didn't type.
func (m *Map) Judge(id int, verdict, proof, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id < 1 || id > len(m.Leads) {
		return fmt.Errorf("no lead #%d", id)
	}
	l := m.Leads[id-1]
	switch verdict {
	case "yes":
		if !l.Guess {
			return fmt.Errorf("#%d is something to do, not a claim: do it, or end it with verdict drop and a reason", id)
		}
		step, err := m.proof(proof)
		if err != nil {
			return err
		}
		if a := m.idx[l.About]; a != nil && l.Do == "judge" && strings.HasPrefix(l.Why, whose) {
			if err := m.ties(a, proof, step); err != nil {
				return err
			}
		}
		l.State, l.Proof, l.Step = "yes", proof, step
	case "no", "drop", "done":
		if strings.TrimSpace(reason) == "" {
			return errors.New("give a reason: what it showed, or why it isn't worth it")
		}
		l.State = map[string]string{"no": "no", "drop": "dropped", "done": "done"}[verdict]
	default:
		return errors.New("verdict is yes, no, done or drop")
	}
	l.Result = reason
	if a := m.idx[l.About]; a != nil && l.Do == "judge" && strings.HasPrefix(l.Why, whose) {
		switch verdict {
		case "yes":
			m.own(a, Yes, fmt.Sprintf("step %d: %s", l.Step, l.Proof))
			a.Scope = ScopeIn // proven in-scope: authorized for testing
		case "no":
			a.Own, a.Why = No, reason
			a.Scope = ScopeOut // proven out-of-scope: never authorized
		}
	}
	m.version++
	return nil
}

// ties: the quote connects a to something of theirs. That it is real isn't enough: the model likes to quote the very
// sign that raised the question, or a line that only names the stranger.
func (m *Map) ties(a *Asset, quote string, step int) error {
	if about, ok := strings.CutPrefix(m.Steps[step-1].Input, "certs "); ok && strings.Contains(about, ".") {
		return errors.New("a shared certificate is why this is asked, not the answer: hosters and agencies share them with customers. Look at tenant, dns (whose network, mail and name servers), or where its site redirects")
	}
	rest := strings.ToLower(strings.ReplaceAll(quote, a.Name, " "))
	if Alike(rest, m.Target) {
		return nil
	}
	for _, x := range m.Assets {
		if x != a && x.Kind != "ip" && m.ours(x.Name) && Apex(x.Name) != a.Name && strings.Contains(rest, strings.ToLower(x.Name)) {
			return nil
		}
	}
	return fmt.Errorf("that quote names %s, but nothing that is known to be theirs: quote what connects the two. Without such a sign it stays unclear", a.Name)
}

func (m *Map) proof(quote string) (int, error) {
	quote = strings.Join(strings.Fields(quote), " ")
	if len(quote) < 6 {
		return 0, errors.New("yes needs proof: quote the part of an answer that shows it")
	}
	for _, s := range m.Steps {
		if strings.Contains(strings.Join(strings.Fields(s.Input), " "), quote) { // typed, so an echo of it proves nothing
			return 0, errors.New("that is your own input, not an answer")
		}
		if s.Status == "ok" && strings.Contains(strings.Join(strings.Fields(s.Out), " "), quote) {
			return s.ID, nil
		}
	}
	return 0, errors.New("no recorded answer holds that text: quote it exactly, or look it up first")
}
