// Package recon holds the map of a company's public face: its networks, domains, hosts, certs, tenants and repos,
// what was looked up about each, and the questions still open. It reads and writes no network; tools/ fills it.
package recon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	Seed  = "seed"  // the user named it
	Yes   = "yes"   // a strong relation, or a verdict with proof
	Maybe = "maybe" // only a weak one: a name that matches, a shared certificate
	No    = "no"    // somebody else's
)

// Scope classification for a discovered asset. Discovery never implies
// authorization: an asset must be explicitly classified before it can be
// targeted by enumeration or exploitation.
const (
	ScopeIn        = "in"        // confirmed in-scope target
	ScopeCandidate = "candidate" // discovered, attribution/authorization pending
	ScopeOut       = "out"       // explicitly out of scope
	ScopeUnknown   = "unknown"   // ownership not yet determined
)

type Asset struct {
	Kind    string    `json:"kind"` // org, domain, host, ip, asn, range, tenant, repo
	Name    string    `json:"name"`
	Own     string    `json:"own"`
	Scope   string    `json:"scope,omitempty"` // scope classification: in, candidate, out, unknown
	Why     string    `json:"why,omitempty"`   // of Own
	Sources []string  `json:"sources"`
	Notes   []string  `json:"notes,omitempty"`
	Seen    time.Time `json:"seen"` // first
}

type Link struct {
	From string `json:"from"`
	Rel  string `json:"rel"`
	To   string `json:"to"`
	Step int    `json:"step"`
}

// Step is one lookup or request. Status: ok, empty (it answered: nothing) or failed (it didn't answer: says nothing).
type Step struct {
	ID     int       `json:"id"`
	Time   time.Time `json:"time"`
	Tool   string    `json:"tool"`
	Input  string    `json:"input"`
	Status string    `json:"status"`
	Out    string    `json:"out"`
}

// Lead is something worth doing. With Guess it is a hypothesis, which ends in yes (with Proof) or no.
// State: open, done, empty, failed, dropped, yes, no.
type Lead struct {
	ID     int    `json:"id"`
	Do     string `json:"do"` // the lookup source, "probe", or "judge"
	About  string `json:"about"`
	Why    string `json:"why"`
	Score  int    `json:"score"` // 0 to 100
	Guess  bool   `json:"guess,omitempty"`
	By     string `json:"by"` // rule or agent
	State  string `json:"state"`
	Result string `json:"result,omitempty"`
	Proof  string `json:"proof,omitempty"`
	Step   int    `json:"step,omitempty"` // that closed it
}

// Fact is one thing a source said: From -Rel-> To. Note is about To. A fact without From only describes To.
type Fact struct{ From, Rel, To, Kind, Note string }

type Map struct {
	Target string    `json:"target"`
	Opened time.Time `json:"opened"` // this session
	Assets []*Asset  `json:"assets"`
	Links  []Link    `json:"links"`
	Steps  []Step    `json:"steps"`
	Leads  []*Lead   `json:"leads"`

	InScope func(target string) bool `json:"-"` // the user's scope as it is now; nil = nothing is

	path    string
	version uint64
	mu      sync.Mutex // helpers share the map
	idx     map[string]*Asset
}

const (
	maxHosts = 3000 // per domain; shortcut: more are counted by the source's own output only, raise it with a real store
	maxOut   = 3000 // of a step's output
	stale    = 7 * 24 * time.Hour
)

var slugRE = regexp.MustCompile(`[^a-z0-9.-]+`)

// Path: the map file of a target in dir.
func Path(dir, target string) string {
	return filepath.Join(dir, slug(target)+".json")
}

func slug(target string) string {
	return strings.Trim(slugRE.ReplaceAllString(strings.ToLower(strings.Join(strings.Fields(target), " ")), "-"), ".-")
}

// ErrMissing means the investigation file does not exist.
var ErrMissing = errors.New("investigation not found")

// ErrCorrupt means the investigation file exists but cannot be loaded.
var ErrCorrupt = errors.New("investigation state is corrupted")

// Info describes a persisted investigation without fully opening it.
type Info struct {
	Target string    `json:"target"`
	Path   string    `json:"path"`
	Opened time.Time `json:"opened,omitempty"`
	Assets int       `json:"assets,omitempty"`
	Steps  int       `json:"steps,omitempty"`
	Leads  int       `json:"leads,omitempty"`
}

// List returns investigations saved in dir, newest first by file mtime.
func List(dir string) ([]Info, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	type row struct {
		i Info
		t time.Time
	}
	var rows []row
	for _, e := range es {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".tmp") {
			continue
		}
		p := filepath.Join(dir, name)
		b, err := os.ReadFile(p)
		if err != nil {
			rows = append(rows, row{i: Info{Target: strings.TrimSuffix(name, ".json"), Path: p}, t: fileMTime(e)})
			continue
		}
		var m Map
		if err := json.Unmarshal(b, &m); err != nil {
			rows = append(rows, row{i: Info{Target: strings.TrimSuffix(name, ".json"), Path: p}, t: fileMTime(e)})
			continue
		}
		t := m.Opened
		if t.IsZero() {
			t = fileMTime(e)
		}
		rows = append(rows, row{i: Info{Target: m.Target, Path: p, Opened: m.Opened, Assets: len(m.Assets), Steps: len(m.Steps), Leads: len(m.Leads)}, t: t})
	}
	slices.SortFunc(rows, func(a, b row) int { return b.t.Compare(a.t) })
	out := make([]Info, len(rows))
	for i, r := range rows {
		out[i] = r.i
	}
	return out, nil
}

func fileMTime(e os.DirEntry) time.Time {
	fi, err := e.Info()
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// Resolve finds an existing investigation by target, slug, or path.
func Resolve(dir, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("%w: empty investigation reference", ErrMissing)
	}
	if filepath.IsAbs(ref) || strings.Contains(ref, string(filepath.Separator)) {
		p := ref
		if !strings.HasSuffix(p, ".json") {
			p += ".json"
		}
		if _, err := os.Stat(p); err == nil {
			return p, nil
		} else if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w: %s", ErrMissing, p)
		} else {
			return "", err
		}
	}
	p := Path(dir, ref)
	if _, err := os.Stat(p); err == nil {
		return p, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	// try exact slug/id match against existing files
	s := slug(ref)
	if s == "" || s == "." {
		return "", fmt.Errorf("%w: %q", ErrMissing, ref)
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("%w: %s (no investigations saved in %s)", ErrMissing, ref, dir)
		}
		return "", err
	}
	for _, e := range es {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		if strings.TrimSuffix(name, ".json") == s {
			return filepath.Join(dir, name), nil
		}
	}
	return "", fmt.Errorf("%w: %q (looked for %s)", ErrMissing, ref, p)
}

// Resume opens an existing investigation. It never creates a new one.
func Resume(dir, ref string) (*Map, error) {
	p, err := Resolve(dir, ref)
	if err != nil {
		return nil, err
	}
	return openPath(p, false)
}

// Open continues the investigation of target, or starts it. target: a domain, AS123, or a company's name.
func Open(dir, target string) (*Map, error) {
	m, _, err := OpenOrCreate(dir, target)
	return m, err
}

// OpenOrCreate opens an existing investigation for target or creates a new one.
// It returns created=true only when a new map was written.
func OpenOrCreate(dir, target string) (*Map, bool, error) {
	target = strings.Join(strings.Fields(target), " ")
	p := Path(dir, target)
	if filepath.Base(p) == ".json" || len(target) > 100 {
		return nil, false, fmt.Errorf("%q is no target: give a domain, an AS number or a company's name", target)
	}
	if _, err := os.Stat(p); err == nil {
		m, err := openPath(p, false)
		return m, false, err
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	m := &Map{Target: target, path: p, idx: map[string]*Asset{}, Opened: time.Now().UTC()}
	name, kind := Normal(target)
	if kind == "" {
		name, kind = target, "org"
	}
	m.Target = name
	m.add(Fact{To: name, Kind: kind}, "you", Seed)
	if kind == "host" { // app.acme.com: the investigation is about acme.com
		m.add(Fact{To: Apex(name), Kind: "domain"}, "you", Seed)
	}
	if err := m.Save(); err != nil {
		return nil, false, err
	}
	return m, true, nil
}

func openPath(path string, _ bool) (*Map, error) {
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%w: %s", ErrMissing, path)
	case err != nil:
		return nil, fmt.Errorf("reading investigation %s: %w", path, err)
	}
	m := &Map{path: path, idx: map[string]*Asset{}, Opened: time.Now().UTC()}
	if err := json.Unmarshal(b, m); err != nil {
		return nil, fmt.Errorf("%w: %s: %v (the file was not replaced; move it aside to recover manually)", ErrCorrupt, path, err)
	}
	if strings.TrimSpace(m.Target) == "" {
		return nil, fmt.Errorf("%w: %s: missing target", ErrCorrupt, path)
	}
	for _, a := range m.Assets {
		if a == nil || strings.TrimSpace(a.Name) == "" {
			continue
		}
		if m.idx == nil {
			m.idx = map[string]*Asset{}
		}
		m.idx[a.Name] = a
	}
	m.Opened = time.Now().UTC()
	m.reopen()
	return m, nil
}

// reopen: sources that change every day are asked again after a week.
func (m *Map) reopen() {
	changed := false
	for _, l := range m.Leads {
		if (l.Do == "certs" || l.Do == "subdomains") && l.Step > 0 && l.Step <= len(m.Steps) && time.Since(m.Steps[l.Step-1].Time) > stale {
			l.Why, l.State, l.Step = "last asked "+m.Steps[l.Step-1].Time.Format("2006-01-02")+": a new asset is one nobody has tested yet", "open", 0
			changed = true
		}
	}
	if changed {
		m.version++
	}
}

// Save writes the map and its markdown, each at once or not at all.
func (m *Map) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	for p, b := range map[string][]byte{m.path: b, strings.TrimSuffix(m.path, ".json") + ".md": []byte(m.markdown())} {
		if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(p+".tmp", p); err != nil {
			return err
		}
	}
	return nil
}

// File is where the map is saved.
func (m *Map) File() string { return m.path }

// Version returns the current in-memory mutation version.
func (m *Map) Version() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version
}

// ReconSnapshot is an immutable planner-facing copy of recon state.
