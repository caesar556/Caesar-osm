package recon

import (
	"fmt"
	"path/filepath"
	"testing"
)

// benchMap builds an investigation for one apex with n discovered host facts,
// the shape a large subdomain enumeration leaves behind (22k names in the
// reported stall).
func benchMap(b *testing.B, n int) (*Map, []Fact) {
	b.Helper()
	m, err := Open(filepath.Join(b.TempDir(), "maps"), "big.test")
	if err != nil {
		b.Fatal(err)
	}
	facts := make([]Fact, 0, n+1)
	facts = append(facts, Fact{To: "big.test", Kind: "domain"})
	for i := range n {
		facts = append(facts, Fact{From: "big.test", Rel: "subdomain", To: fmt.Sprintf("h%d.big.test", i), Kind: "host"})
	}
	return m, facts
}

// BenchmarkRecord22kHosts measures one enumeration-sized Record pass: adding
// the hosts, the subdomain links, and the leads the rules open, which used to
// scan every link per fact.
func BenchmarkRecord22kHosts(b *testing.B) {
	if testing.Short() {
		b.Skip("long benchmark")
	}
	b.ReportAllocs()
	for b.Loop() {
		m, facts := benchMap(b, 22000)
		_, _ = m.Record("recon_lookup", "subdomains big.test", "subdomains", "ok", "22665 subdomains", facts)
	}
}

// BenchmarkSave22kHosts measures persisting the map after that enumeration:
// JSON snapshot plus the user's markdown, which used to rescan all links per
// asset.
func BenchmarkSave22kHosts(b *testing.B) {
	if testing.Short() {
		b.Skip("long benchmark")
	}
	m, facts := benchMap(b, 22000)
	_, _ = m.Record("recon_lookup", "subdomains big.test", "subdomains", "ok", "22665 subdomains", facts)
	b.ResetTimer()
	for b.Loop() {
		if err := m.Save(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkIncrementalLookups22k measures the repeated per-step questions over a
// large map: linked lookups (Lists, networks), open leads and the map view.
func BenchmarkIncrementalLookups22k(b *testing.B) {
	if testing.Short() {
		b.Skip("long benchmark")
	}
	m, facts := benchMap(b, 22000)
	_, _ = m.Record("recon_lookup", "subdomains big.test", "subdomains", "ok", "22665 subdomains", facts)
	b.ResetTimer()
	for b.Loop() {
		_ = m.Lists()
		_, _ = m.Worth(60, 5)
		_ = m.View(2500)
		_ = m.Linked("h21999.big.test", "subdomain", false)
	}
}
