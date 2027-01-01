package runtime

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"caesar-osm/modules/blackboard"
)

// EngineRegistry manages registered specialized security engines and selects
// engines suitable for a given task.
type EngineRegistry struct {
	mu      sync.RWMutex
	order   []string
	engines map[string]Engine
}

// NewEngineRegistry creates an empty EngineRegistry.
func NewEngineRegistry() *EngineRegistry {
	return &EngineRegistry{engines: make(map[string]Engine)}
}

// Register adds an engine to the registry. Duplicate names return an error.
func (r *EngineRegistry) Register(e Engine) error {
	if r == nil {
		return errors.New("runtime: nil engine registry")
	}
	if e == nil {
		return errors.New("runtime: nil engine")
	}
	name := strings.ToLower(strings.TrimSpace(e.Name()))
	if name == "" {
		return errors.New("runtime: engine name is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.engines == nil {
		r.engines = make(map[string]Engine)
	}
	if _, exists := r.engines[name]; exists {
		return fmt.Errorf("runtime: engine %q already registered", name)
	}
	r.order = append(r.order, name)
	r.engines[name] = e
	return nil
}

// Get returns a registered engine by name (case-insensitive).
func (r *EngineRegistry) Get(name string) (Engine, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.engines[strings.ToLower(strings.TrimSpace(name))]
	return e, ok
}

// Names returns all registered engine names in deterministic sorted order.
func (r *EngineRegistry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := append([]string(nil), r.order...)
	sort.Strings(out)
	return out
}

// Select returns the best engine for task: explicit task.Engine match first
// (when it supports the task), otherwise the first registered engine whose
// Supports method returns true.
func (r *EngineRegistry) Select(ctx context.Context, task blackboard.Task) (Engine, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	var explicit Engine
	if task.Engine != "" {
		explicit = r.engines[strings.ToLower(strings.TrimSpace(task.Engine))]
	}
	candidates := make([]Engine, 0, len(r.order))
	for _, name := range r.order {
		candidates = append(candidates, r.engines[name])
	}
	r.mu.RUnlock()

	if explicit != nil && explicit.Supports(ctx, task) {
		return explicit, true
	}
	for _, e := range candidates {
		if e.Supports(ctx, task) {
			return e, true
		}
	}
	return nil, false
}

// SelectAll returns every registered engine that reports Supports(ctx, task).
func (r *EngineRegistry) SelectAll(ctx context.Context, task blackboard.Task) []Engine {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	candidates := make([]Engine, 0, len(r.order))
	for _, name := range r.order {
		candidates = append(candidates, r.engines[name])
	}
	r.mu.RUnlock()

	var out []Engine
	for _, e := range candidates {
		if e.Supports(ctx, task) {
			out = append(out, e)
		}
	}
	return out
}
