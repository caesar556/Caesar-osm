package scope

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// T07: the zero decision is unknown, and only in-scope + not rejected is actionable.
func TestScopeDecisionZeroUnknownAndActionable(t *testing.T) {
	var zero ScopeDecision
	if zero != ScopeUnknown {
		t.Fatalf("zero ScopeDecision = %v, want unknown", zero)
	}
	if zero.Actionable(false) {
		t.Error("unknown must never be actionable")
	}
	if !ScopeIn.Actionable(false) || ScopeIn.Actionable(true) {
		t.Error("actionable must be exactly in-scope && !rejected")
	}
	if ScopeOut.Actionable(false) || Actionable(ScopeOut, false) {
		t.Error("out of scope must never be actionable")
	}

	s := ctf(t)
	cases := map[string]ScopeDecision{
		"http://127.0.0.1:8000/x": ScopeIn,
		"https://LOCALHOST./a":    ScopeIn,
		"127.0.0.1":               ScopeIn,
		"http://8.8.8.8/":         ScopeOut,
		"8.8.8.8":                 ScopeOut,
		"evil.example.com":        ScopeOut,
		"":                        ScopeUnknown,
		"$HOST":                   ScopeUnknown,
		"/just/a/path":            ScopeUnknown,
		"not a host!!":            ScopeUnknown,
		"80":                      ScopeUnknown, // a port, not a host
	}
	for target, want := range cases {
		if got := s.Classify(target); got != want {
			t.Errorf("Classify(%q) = %v, want %v", target, got, want)
		}
	}
}

// The zero (empty) scope denies every target, variable hosts included (V-04).
func TestEmptyScopeDeniesAll(t *testing.T) {
	var zero Scope
	if !zero.Empty() {
		t.Fatal("zero Scope must be Empty")
	}
	for _, u := range []string{"http://127.0.0.1/", "http://$H/", "127.0.0.1"} {
		if err := zero.CheckURL(u); err == nil {
			t.Errorf("empty scope allowed %q", u)
		}
	}
	for _, c := range []string{"curl $H", "curl /tmp/x", "curl http://127.0.0.1/"} {
		if err := zero.CheckCommand(c); err == nil {
			t.Errorf("empty scope allowed command %q", c)
		}
	}
	if got := zero.Classify("127.0.0.1"); got != ScopeOut {
		t.Errorf("empty scope classifies a parseable host as %v, want out", got)
	}
	if got := zero.Classify("$H"); got != ScopeUnknown {
		t.Errorf("empty scope classifies a variable as %v, want unknown", got)
	}
	p := NewPolicy(zero, SourceUnknown)
	if p.Allows("127.0.0.1").Allowed {
		t.Error("empty-scope policy allowed a target")
	}
	if _, _, err := p.Begin(context.Background(), func(sc Scope) error { return sc.CheckURL("http://127.0.0.1/") }); err == nil {
		t.Error("empty-scope gate started an operation")
	}
}

func loopback(t *testing.T) *Policy {
	t.Helper()
	p, err := ParsePolicy("127.0.0.0/8", SourceConfig)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// T08: Update bumps the version and cancels registered operations; a no-op
// update (same list and source) does neither.
func TestPolicyUpdateCancelsRegistered(t *testing.T) {
	p := loopback(t)
	started := make(chan context.Context, 1)
	done, err := p.Start(context.Background(), func(sc Scope) error {
		return sc.CheckURL("http://127.0.0.1/")
	}, func(opCtx context.Context) error {
		started <- opCtx
		go func() { <-opCtx.Done() }()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	opCtx := <-started

	other, _ := Parse("10.0.0.0/8")
	same := p.Update(p.Scope(), SourceConfig) // same list and source: no-op
	if same.Version != p.Version() {
		t.Errorf("no-op update moved version %d -> %d", same.Version, p.Version())
	}
	if opCtx.Err() != nil {
		t.Error("no-op update cancelled a running operation")
	}

	before := p.Version()
	snap := p.Update(other, SourceUser)
	if snap.Version != before+1 {
		t.Errorf("update version %d, want %d", snap.Version, before+1)
	}
	select {
	case <-opCtx.Done():
		if !errors.Is(opCtx.Err(), context.Canceled) {
			t.Errorf("op context error = %v, want context.Canceled", opCtx.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("registered operation was not cancelled by Update")
	}

	// A start after Update returns is checked against the new scope.
	if _, _, err := p.Begin(context.Background(), func(sc Scope) error {
		return sc.CheckURL("http://127.0.0.1/")
	}); err == nil {
		t.Error("old target started under the new scope")
	}
	opCtx2, done2, err := p.Begin(context.Background(), func(sc Scope) error {
		return sc.CheckURL("http://10.1.2.3/")
	})
	if err != nil {
		t.Fatalf("new target denied under the new scope: %v", err)
	}
	done2()
	_ = opCtx2
}

// T11: concurrent Start and Update. No operation may run on after an Update has
// returned if it was checked against the scope that update replaced: it is
// either cancelled by then, or it never passed the new check.
func TestPolicyConcurrentStartAndUpdate(t *testing.T) {
	p := loopback(t)
	checkOld := func(sc Scope) error { return sc.CheckURL("http://127.0.0.1/") }
	narrow, _ := Parse("10.0.0.0/8")
	wide, _ := Parse("127.0.0.0/8")

	var stop atomic.Bool        // workers exit
	var updated atomic.Bool     // the final Update has returned
	var violations atomic.Int64 // started on the old scope and not cancelled after the final update
	var starts atomic.Int64     // operations that passed the gate
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				opCtx, done, err := p.Begin(context.Background(), checkOld)
				if err == nil {
					starts.Add(1)
					if updated.Load() && opCtx.Err() == nil {
						violations.Add(1)
					}
					done()
				}
			}
		}()
	}
	deadline := time.After(5 * time.Second)
	for starts.Load() == 0 { // workers get on the old scope first, so the test exercises real starts
		select {
		case <-deadline:
			t.Fatal("no operation ever passed the gate")
		default:
			runtime.Gosched()
		}
	}
	for i := 0; i < 20; i++ {
		if i%2 == 0 {
			p.Update(narrow, SourceUser)
		} else {
			p.Update(wide, SourceUser)
		}
		runtime.Gosched()
	}
	p.Update(narrow, SourceUser) // the narrowing: after this returns, old-scope starts must be cancelled or denied
	updated.Store(true)
	runtime.Gosched()
	stop.Store(true)
	wg.Wait()
	if violations.Load() > 0 {
		t.Errorf("%d operations ran on the replaced scope after Update returned", violations.Load())
	}
	if starts.Load() == 0 {
		t.Error("no operation ever passed the gate: the test exercised nothing")
	}
	if p.Classify("http://127.0.0.1/") != ScopeOut {
		t.Error("final scope does not classify the old target out")
	}
}

func TestPolicyAllowLocalPaths(t *testing.T) {
	p := loopback(t)
	if dec := p.Allows("/tmp/lab/crackme"); dec.Allowed {
		t.Fatalf("expected unallowlisted local path to fail closed: %+v", dec)
	}
	p.AllowLocalPaths("/tmp/lab", "relative/ignored")
	if dec := p.Allows("/tmp/lab"); !dec.Allowed {
		t.Fatalf("expected exact allowlisted path to pass: %+v", dec)
	}
	if dec := p.Allows("/tmp/lab/sub/crackme"); !dec.Allowed {
		t.Fatalf("expected subpath under allowlisted dir to pass: %+v", dec)
	}
	if dec := p.Allows("/tmp/lab2/crackme"); dec.Allowed {
		t.Fatalf("expected sibling prefix to be denied: %+v", dec)
	}
	if dec := p.Allows("relative/ignored"); dec.Allowed {
		t.Fatalf("expected relative path to be ignored: %+v", dec)
	}
}
