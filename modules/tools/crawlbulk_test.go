package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caesar-osm/modules/recon"
)

func TestBulkTargetsFileResolution(t *testing.T) {
	home := "/home/jail"
	for _, c := range []struct{ in, want string }{
		{"~/recon-targets.txt", filepath.Join(home, "recon-targets.txt")},
		{"/tmp/other.txt", "/tmp/other.txt"},
		{"recon-targets.txt", filepath.Join(home, "recon-targets.txt")},
	} {
		if got := bulkTargetsFile(c.in, home); got != c.want {
			t.Errorf("bulkTargetsFile(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if got := bulkTargetsFile("a.example b.example", home); got != "" {
		t.Errorf("a host list is not a file: %q", got)
	}
}

// Only scope-checked, unique, not-stopped hosts reach katana; everything else is
// counted and reported instead of silently dropped or crawled.
func TestBulkTargetsScopeFiltersAndDedupes(t *testing.T) {
	if !JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	tl := newTools(t, true)
	tl.stopHost(hostKey("https://127.0.0.3/"), "the target answered 429") // stopped: 127.0.0.3 must not be crawled
	urls, skipped, stoppedCount, err := tl.bulkTargets("127.0.0.1:8443 https://127.0.0.2/ https://example.org 127.0.0.1:8443 https://127.0.0.3/")
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(urls, "\n")
	for _, want := range []string{"https://127.0.0.1:8443/", "https://127.0.0.2/"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing in-scope target %q in %v", want, urls)
		}
	}
	if strings.Contains(joined, "example.org") || strings.Contains(joined, "127.0.0.3") {
		t.Errorf("out-of-scope or stopped host reached katana: %v", urls)
	}
	if skipped != 1 || stoppedCount != 1 {
		t.Errorf("skipped=%d stopped=%d, want 1 and 1", skipped, stoppedCount)
	}
	if len(urls) != 2 {
		t.Errorf("dedupe or scope filtering changed the count: %v", urls)
	}
}

func TestBulkTargetsReadsListFile(t *testing.T) {
	if !JailWorks() {
		t.Skip("bubblewrap not usable here")
	}
	tl := newTools(t, true)
	home := tl.Box.Home
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	list := "127.0.0.4\nhttps://127.0.0.5/\n# a comment\nexample.org\n"
	if err := os.WriteFile(filepath.Join(home, "recon-targets.txt"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	urls, skipped, _, err := tl.bulkTargets("~/recon-targets.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 2 || skipped != 1 {
		t.Fatalf("file targets %v skipped %d, want 2 in-scope and 1 skipped", urls, skipped)
	}
	if urls[0] != "https://127.0.0.4/" || urls[1] != "https://127.0.0.5/" {
		t.Fatalf("hosts were not normalized to URLs: %v", urls)
	}
}

// The bulk report stays bounded: host counts capped, endpoints ranked and
// capped, and the artifact path named for the whole list.
func TestBulkReportIsBoundedAndRanked(t *testing.T) {
	tl := &Tools{}
	hosts := map[string][]string{}
	urls := []string{}
	for h := range 30 {
		host := fmt.Sprintf("h%d.example", h)
		urls = append(urls, "https://"+host+"/")
		for e := range 3 {
			hosts[host] = append(hosts[host], fmt.Sprintf("https://%s/item/%d", host, e))
		}
	}
	hosts["h0.example"] = append(hosts["h0.example"], "https://h0.example/login?next=/admin")
	report := tl.bulkReport(urls, hosts, 3, 1, 0, false, "/run/recon-data/crawl/katana-endpoints.txt", 4096)
	if !strings.Contains(report, "and 10 more hosts") {
		t.Errorf("host cap missing:\n%s", report)
	}
	if strings.Count(report, "endpoints") > 40 {
		t.Errorf("endpoint listing grew past its cap:\n%s", report)
	}
	if !strings.Contains(report, "/login?next=/admin") {
		t.Errorf("the interesting endpoint is not surfaced first:\n%s", report)
	}
	if !strings.Contains(report, "/run/recon-data/crawl/katana-endpoints.txt") {
		t.Errorf("artifact path missing:\n%s", report)
	}
	if !strings.Contains(report, "browser crawl (url)") {
		t.Errorf("the reminder to crawl the app that matters is missing:\n%s", report)
	}
}

// bulkAnswer writes the whole endpoint list to the run artifact and records the
// crawl in the recon map, while the model-visible answer stays bounded.
func TestBulkAnswerSavesArtifactAndRecordsMap(t *testing.T) {
	run := t.TempDir()
	m, err := recon.Open(t.TempDir(), "acme.test")
	if err != nil {
		t.Fatal(err)
	}
	tl := newTools(t, true)
	tl.Extra = &Extra{RunDir: run, Recon: m}
	out := strings.Join([]string{
		"https://h1.acme.test/a?x=1",
		"https://h1.acme.test/b",
		"https://h2.acme.test/c",
		"not-a-url",
		"",
	}, "\n")
	urls := []string{"https://h1.acme.test/", "https://h2.acme.test/"}
	res := tl.bulkAnswer("bulk crawl of two hosts", urls, out, 0, 0, 0, 0, false)
	if !res.Ran {
		t.Fatalf("bulk answer not marked as run: %+v", res)
	}
	if !strings.Contains(res.Out, "2 hosts answered with endpoints") {
		t.Fatalf("summary missing host counts:\n%s", res.Out)
	}
	if strings.Contains(res.Out, "https://h1.acme.test/b\n") && !strings.Contains(res.Out, "?x=1") {
		t.Fatalf("interesting endpoints not prioritized:\n%s", res.Out)
	}
	artifact := filepath.Join(run, "recon-data", "crawl", "katana-endpoints.txt")
	b, err := os.ReadFile(artifact)
	if err != nil {
		t.Fatalf("artifact missing: %v", err)
	}
	if strings.Count(strings.TrimSpace(string(b)), "\n")+1 != 3 {
		t.Fatalf("artifact holds %q, want the three endpoints", string(b))
	}
	if got, _ := m.Get("h1.acme.test"); !strings.Contains(strings.Join(got.Notes, "; "), "2 endpoints") {
		t.Fatalf("recon map lacks the host fact: %+v", got)
	}
	_ = context.Background()
}
