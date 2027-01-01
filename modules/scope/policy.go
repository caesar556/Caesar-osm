package scope

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Source describes where an active scope value came from.
type Source string

const (
	SourceUnknown       Source = "unknown"
	SourceConfig        Source = "config"
	SourceUser          Source = "user_command"
	SourceRun           Source = "run_metadata"
	SourceInit          Source = "init"
	SourceInvestigation Source = "investigation"
)

// Decision is a scope authorization decision for a target.
type Decision struct {
	Allowed bool
	Reason  string
	Target  string
}

// Snapshot is an immutable view of the active scope policy.
type Snapshot struct {
	Scope     Scope
	List      string
	Source    Source
	Version   uint64
	UpdatedAt time.Time
}

// Policy is the sole runtime authorization authority for one active
// investigation/session. Tools never store a scope.Scope across calls: every
// outbound execution goes through Start (checked and registered under the read
// lock, then started), and Update cancels everything still registered.
type Policy struct {
	mu         sync.RWMutex
	scope      Scope
	source     Source
	version    uint64
	updatedAt  time.Time
	localPaths []string

	opsMu  sync.Mutex // guards ops/nextID; taken only briefly, never while holding mu for a whole operation
	ops    map[uint64]context.CancelFunc
	nextID uint64
}

// AllowLocalPaths explicitly allowlists absolute local filesystem paths or
// directory prefixes (for example, local binaries under verification). Empty
// or relative paths are ignored so the policy stays fail-closed.
func (p *Policy) AllowLocalPaths(paths ...string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, raw := range paths {
		s := strings.TrimSpace(raw)
		if s == "" || !filepath.IsAbs(s) {
			continue
		}
		clean := filepath.Clean(s)
		p.localPaths = append(p.localPaths, clean)
	}
}

func (p *Policy) allowsLocalPath(target string) bool {
	if !filepath.IsAbs(target) {
		return false
	}
	clean := filepath.Clean(target)
	p.mu.RLock()
	allowed := append([]string(nil), p.localPaths...)
	p.mu.RUnlock()
	for _, root := range allowed {
		if clean == root {
			return true
		}
		sep := string(filepath.Separator)
		prefix := root
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		if strings.HasPrefix(clean, prefix) {
			return true
		}
	}
	return false
}

// NewPolicy creates a policy from an already-parsed scope.
func NewPolicy(sc Scope, source Source) *Policy {
	if source == "" {
		source = SourceUnknown
	}
	return &Policy{scope: sc, source: source, version: 1, updatedAt: time.Now().UTC(),
		ops: map[uint64]context.CancelFunc{}}
}

// ParsePolicy parses a scope list and returns a Policy.
func ParsePolicy(list string, source Source) (*Policy, error) {
	sc, err := Parse(list)
	if err != nil {
		return nil, err
	}
	return NewPolicy(sc, source), nil
}

// Snapshot returns the current immutable scope snapshot.
func (p *Policy) Snapshot() Snapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return Snapshot{Scope: p.scope, List: p.scope.String(), Source: p.source, Version: p.version, UpdatedAt: p.updatedAt}
}

// Scope returns the current parsed scope value.
func (p *Policy) Scope() Scope {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.scope
}

// Version returns the current scope version.
func (p *Policy) Version() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.version
}

// Update replaces the active scope and cancels every operation registered
// through Start/Begin: an in-flight operation must not keep running on a scope
// that has changed (deciding whether a change narrowed is not attempted).
// A no-op update (same list and source) neither bumps the version nor cancels
// anything: nothing changed, so running operations stay authorized.
// Cancellation cannot recall a packet already sent.
func (p *Policy) Update(sc Scope, source Source) Snapshot {
	if source == "" {
		source = SourceUnknown
	}
	p.mu.Lock()
	if p.version > 0 && p.scope.String() == sc.String() && p.source == source {
		snap := Snapshot{Scope: p.scope, List: p.scope.String(), Source: p.source, Version: p.version, UpdatedAt: p.updatedAt}
		p.mu.Unlock()
		return snap
	}
	p.scope = sc
	p.source = source
	p.version++
	p.updatedAt = time.Now().UTC()
	snap := Snapshot{Scope: p.scope, List: p.scope.String(), Source: p.source, Version: p.version, UpdatedAt: p.updatedAt}
	// Cancel under the write lock: when Update returns, every operation started
	// under an older scope has been cancelled, and every operation that starts
	// afterwards is checked against the new scope by Start.
	p.opsMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(p.ops))
	for _, c := range p.ops {
		cancels = append(cancels, c)
	}
	p.opsMu.Unlock()
	for _, c := range cancels {
		c()
	}
	p.mu.Unlock()
	return snap
}

func (p *Policy) finish(id uint64, cancel context.CancelFunc) {
	p.opsMu.Lock()
	delete(p.ops, id)
	p.opsMu.Unlock()
	cancel()
}

// Start is the execution gate. It holds the read lock while check runs against
// the current scope, registers a context that the next Update cancels (derived
// from ctx, so caller cancellation still applies), and then calls spawn with
// that context, still under the lock, releasing it right after. The lock is
// never held while the operation itself runs: spawn must only start the work
// (send, cmd.Start, or launch the goroutine that runs it) and return promptly.
// spawn must not call Start or Update (recursive locking deadlocks).
//
// The returned done function unregisters the operation; call it when the
// operation ends. If spawn fails, nothing stays registered and done is nil.
func (p *Policy) Start(ctx context.Context, check func(Scope) error, spawn func(context.Context) error) (done func(), err error) {
	if p == nil {
		return nil, errors.New("scope: nil policy")
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if check != nil {
		if err := check(p.scope); err != nil {
			return nil, err
		}
	}
	opCtx, cancel := context.WithCancel(ctx)
	p.opsMu.Lock()
	if p.ops == nil {
		p.ops = map[uint64]context.CancelFunc{}
	}
	p.nextID++
	id := p.nextID
	p.ops[id] = cancel
	p.opsMu.Unlock()
	if spawn != nil {
		if err := spawn(opCtx); err != nil {
			p.finish(id, cancel)
			return nil, err
		}
	}
	var once sync.Once
	return func() { once.Do(func() { p.finish(id, cancel) }) }, nil
}

// Begin is Start for callers that send inline: it checks under the read lock,
// registers a cancellable operation context, and returns it; the caller must
// stop using opCtx when done is called, and send with opCtx so a scope change
// aborts the send. done unregisters the operation.
func (p *Policy) Begin(ctx context.Context, check func(Scope) error) (opCtx context.Context, done func(), err error) {
	var got context.Context
	done, err = p.Start(ctx, check, func(c context.Context) error { got = c; return nil })
	if err != nil {
		return nil, nil, err
	}
	return got, done, nil
}

// Allows reports whether a target/host is in scope. It uses the existing
// scope matching semantics by checking the target as a host/URL candidate.
func (p *Policy) Allows(target string) Decision {
	if p == nil {
		return Decision{Allowed: false, Target: target, Reason: "no scope policy"}
	}
	if p.allowsLocalPath(target) {
		return Decision{Allowed: true, Target: target, Reason: "explicitly allowlisted local path"}
	}
	p.mu.RLock()
	sc := p.scope
	p.mu.RUnlock()
	if sc.Classify(target) == ScopeIn {
		return Decision{Allowed: true, Target: target}
	}
	var err error
	if strings.Contains(target, "://") {
		err = sc.CheckURL(target)
	} else {
		err = sc.checkTarget(target)
		if err != nil {
			err = sc.checkHost(target, true)
		}
	}
	if err == nil {
		err = errors.New(target + " is not an allowed target")
	}
	return Decision{Allowed: false, Target: target, Reason: err.Error()}
}

// Classify classifies a target against the current scope, advisory only (see
// Scope.Classify). It never replaces the gate in Start.
func (p *Policy) Classify(target string) ScopeDecision {
	if p == nil {
		return ScopeUnknown
	}
	return p.Scope().Classify(target)
}

// ActionableTarget: the target classifies in-scope and the record is not rejected.
func (p *Policy) ActionableTarget(target string, rejected bool) bool {
	return p.Classify(target).Actionable(rejected)
}
