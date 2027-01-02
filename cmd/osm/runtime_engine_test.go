package main

import (
	"context"
	"testing"

	"caesar-osm/modules/loop"
)

// A non-CTF web investigation starts with a baseline coverage grid, a wired
// attack-path planner, and a follow-up attempt budget.
func TestWebEngineSeedsCoverageAndWiresPlanner(t *testing.T) {
	app, _ := evalNewApp(evalConfig("http://127.0.0.1:1", true))
	if err := evalSeedSession(app, "Investigate https://masa-platform-final.web.app", "masa-platform-final.web.app"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		app.mu.Lock()
		al := app.audit
		app.mu.Unlock()
		if al != nil {
			_ = al.Close()
		}
	}()

	bus := NewEventBus()
	defer bus.Close()
	eng, err := app.buildEngine(bus)
	if err != nil {
		t.Fatalf("buildEngine: %v", err)
	}
	if eng.CoverageMatrix == nil {
		t.Fatal("coverage matrix is nil")
	}
	classes := map[string]bool{}
	for _, c := range eng.CoverageMatrix.Cells() {
		classes[c.VulnClass] = true
	}
	for _, want := range []string{"js-secrets", "api-endpoints", "auth-authz", "client-side-storage"} {
		if !classes[want] {
			t.Errorf("missing seeded web coverage class %q (got %v)", want, classes)
		}
	}
	if eng.Planner == nil {
		t.Fatal("RuntimePlanner is not wired into the web engine")
	}
	snap, err := eng.Planner.PlannerSnapshot(context.Background(), loop.AttackPathConfig{Enabled: true})
	if err != nil || len(snap.Snapshot.Results) == 0 {
		t.Fatalf("planner returned no attack-path guidance: snap=%+v err=%v", snap, err)
	}
	if eng.Cfg.Attempts < 2 {
		t.Fatalf("web attempts = %d, want at least 2 for premature-stop follow-up", eng.Cfg.Attempts)
	}
}
