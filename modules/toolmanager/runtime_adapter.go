package toolmanager

import (
	"context"
	"fmt"

	"caesar-osm/modules/runtime"
)

// RuntimeResolver adapts Manager.Resolve to runtime.DefaultRuntime.ResolveFn.
func RuntimeResolver(m *Manager) func(ctx context.Context, capability string) (runtime.ToolHandle, error) {
	return func(ctx context.Context, capability string) (runtime.ToolHandle, error) {
		if m == nil {
			return runtime.ToolHandle{Capability: capability, Available: false, Reason: "nil tool manager"},
				fmt.Errorf("toolmanager: nil manager")
		}
		st := m.Resolve(ctx, capability)
		h := runtime.ToolHandle{
			Name:        st.Tool,
			Capability:  capability,
			Version:     st.Version,
			Executable:  st.Tool,
			Available:   st.State == StateAvailable || st.State == StateInstalled,
			Reason:      st.Reason,
			InstallHint: st.InstallHint,
		}
		if !h.Available {
			return h, fmt.Errorf("toolmanager: capability %q unavailable (%s): %s", capability, st.State, st.Reason)
		}
		return h, nil
	}
}
