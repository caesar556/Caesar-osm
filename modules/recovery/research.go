package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"caesar-osm/modules/webresearch"
)

// SourceRank encodes the required trust order for research results.
var SourceRank = map[string]int{
	"official_docs":     1,
	"official_github":   2,
	"github_issues":     3,
	"trusted_reference": 4,
	"ctf_writeup":       5,
	"other":             9,
}

// ResearchResult is a structured, untrusted proposal extracted from web
// sources. It is never evidence and never proves a challenge was solved.
type ResearchResult struct {
	Query        string            `json:"query"`
	Available    bool              `json:"available"`
	ProposedFix  string            `json:"proposed_fix,omitempty"`
	WhyItApplies string            `json:"why_it_applies,omitempty"`
	Sources      []ResearchSource  `json:"sources,omitempty"`
	Technique    string            `json:"technique,omitempty"` // for challenge-technique research
	Confidence   float64           `json:"confidence"`
	Warning      string            `json:"warning"`
	RetrievedAt  time.Time         `json:"retrieved_at"`
}

type ResearchSource struct {
	URL    string `json:"url"`
	Title  string `json:"title,omitempty"`
	Rank   int    `json:"rank"`
	Kind   string `json:"kind"`
	Snippet string `json:"snippet,omitempty"`
}

// SearchProvider matches webresearch.SearchProvider without requiring a
// concrete provider implementation in this package.
type SearchProvider interface {
	Search(ctx context.Context, q webresearch.Query, limit int) ([]webresearch.Hit, []webresearch.ProviderStatus, error)
}

// Fetcher retrieves a document body for extractProposedFix.
type Fetcher interface {
	Fetch(ctx context.Context, req webresearch.FetchRequest) (webresearch.Document, error)
}

// Researcher performs structured web research using OSM's existing providers.
type Researcher struct {
	Providers SearchProvider
	Fetcher   Fetcher
	MaxHits   int
}

const researchWarning = "untrusted web content: research proposes hypotheses only. Never treat a web result as proof of an exploit or a solved challenge."

func (r *Researcher) maxHits() int {
	if r != nil && r.MaxHits > 0 {
		return r.MaxHits
	}
	return 8
}

// ForFailure searches using the exact error and tool/version information, then
// ranks and parses hits into a structured fix proposal.
func (r *Researcher) ForFailure(ctx context.Context, f Failure) ResearchResult {
	if r == nil || r.Providers == nil {
		return ResearchResult{Available: false, Warning: "web research unavailable: no search providers configured", RetrievedAt: time.Now().UTC()}
	}
	q := f.SearchQuery()
	if strings.TrimSpace(q) == "" {
		return ResearchResult{Available: false, Warning: "no error context available to formulate a search", RetrievedAt: time.Now().UTC()}
	}
	return r.search(ctx, webresearch.Query{Text: q, Intent: webresearch.IntentDocs, CreatedAt: time.Now().UTC()}, f.Category)
}

// ForTechnique researches a challenge technique when static analysis reaches a
// dead end. It supports understanding/reproducing a solution, not copying flags.
func (r *Researcher) ForTechnique(ctx context.Context, technique, contextHint string) ResearchResult {
	if r == nil || r.Providers == nil {
		return ResearchResult{Available: false, Warning: "web research unavailable: no search providers configured", RetrievedAt: time.Now().UTC()}
	}
	text := strings.TrimSpace(technique)
	if contextHint != "" {
		text += " " + contextHint
	}
	if text == "" {
		return ResearchResult{Available: false, Warning: "technique is required", RetrievedAt: time.Now().UTC()}
	}
	res := r.search(ctx, webresearch.Query{Text: text, Intent: webresearch.IntentExploitResearch, CreatedAt: time.Now().UTC()}, CategoryAnalysisLimitation)
	res.Technique = technique
	return res
}

func (r *Researcher) search(ctx context.Context, q webresearch.Query, cat Category) ResearchResult {
	hits, _, err := r.Providers.Search(ctx, q, r.maxHits())
	res := ResearchResult{Query: q.Text, Available: err == nil, Warning: researchWarning, RetrievedAt: time.Now().UTC()}
	if err != nil || len(hits) == 0 {
		if err != nil {
			res.Warning = "web research unavailable: " + err.Error()
		} else {
			res.Warning = "web research returned no results"
		}
		return res
	}
	// Deduplicate by canonical URL and rank by trust order.
	seen := map[string]bool{}
	var sources []ResearchSource
	for _, h := range hits {
		key := webresearch.CanonicalHitURL(h.URL)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		kind := ClassifySource(h.URL, h.Title)
		sources = append(sources, ResearchSource{
			URL: h.URL, Title: h.Title, Snippet: h.Snippet,
			Rank: SourceRank[kind], Kind: kind,
		})
	}
	sort.SliceStable(sources, func(i, j int) bool { return sources[i].Rank < sources[j].Rank })
	res.Sources = sources
	fix, why := ParseProposal(sources, cat)
	res.ProposedFix, res.WhyItApplies = fix, why
	res.Confidence = proposalConfidence(sources, fix)
	return res
}

// ClassifySource assigns one of the ordered research source kinds.
func ClassifySource(rawURL, title string) string {
	u, err := url.Parse(strings.ToLower(rawURL))
	if err != nil {
		return "other"
	}
	host, path := u.Hostname(), u.Path
	lowTitle := strings.ToLower(title)
	switch {
	case strings.Contains(host, "github.com") && strings.Contains(path, "/issues/"):
		return "github_issues"
	case strings.Contains(host, "github.com") && (strings.Contains(lowTitle, "official") || strings.Contains(path, "/releases") || strings.Contains(path, "/blob/")):
		return "official_github"
	case strings.Contains(host, "docs.") || strings.Contains(path, "/docs/") || strings.Contains(host, "developer.") ||
		strings.Contains(host, "python.org") || strings.Contains(host, "pypa.io") || strings.Contains(host, "man7.org") ||
		strings.Contains(host, "gnu.org") || strings.Contains(host, "rada.re"):
		return "official_docs"
	case strings.Contains(host, "github.com"):
		return "official_github"
	case strings.Contains(host, "stackoverflow.com") || strings.Contains(host, "askubuntu.com") ||
		strings.Contains(host, "serverfault.com") || strings.Contains(host, "unix.stackexchange.com") ||
		strings.Contains(host, "cve.org") || strings.Contains(host, "nvd.nist.gov"):
		return "trusted_reference"
	case strings.Contains(lowTitle, "ctf") || strings.Contains(lowTitle, "writeup") || strings.Contains(lowTitle, "write-up") ||
		strings.Contains(host, "ctftime.org"):
		return "ctf_writeup"
	default:
		return "other"
	}
}

var (
	aptFixRE  = regexp.MustCompile(`(?i)\bapt(?:-get)?\s+install\s+([a-z0-9._+-]+)`)
	pipFixRE  = regexp.MustCompile(`(?i)\b(?:pip|pipx)\s+install\s+([a-z0-9._+-]+)`)
	goFixRE   = regexp.MustCompile(`(?i)\bgo\s+install\s+([A-Za-z0-9._/@:-]+)`)
	flagRE    = regexp.MustCompile(`(?i)\b(?:flag\{[a-z0-9_]+\}|[A-Z0-9_]+\{[a-f0-9]{16,}\})`)
)

// ParseProposal extracts a structured, vetted fix suggestion from ranked source
// snippets. It refuses to propagate flags or arbitrary shell/install commands
// from untrusted web content.
func ParseProposal(sources []ResearchSource, cat Category) (string, string) {
	var fix, why string
	for _, s := range sources {
		if s.Rank > 5 {
			continue // ignore unranked/other sources for fix extraction
		}
		text := s.Snippet
		if flagRE.MatchString(text) {
			continue // never accept external flag claims as fix evidence
		}
		if fix == "" {
			switch {
			case cat == CategoryMissingDependency:
				if m := aptFixRE.FindStringSubmatch(text); m != nil {
					fix = "install missing package " + m[1] + " via allowlisted apt method"
				} else if m := pipFixRE.FindStringSubmatch(text); m != nil {
					fix = "install missing package " + m[1] + " via isolated pipx/pip install"
				} else if m := goFixRE.FindStringSubmatch(text); m != nil {
					fix = "install missing Go tool " + m[1]
				}
			case cat == CategoryIncorrectUsage:
				if strings.Contains(strings.ToLower(text), "usage") || strings.Contains(text, "-") {
					fix = "review official usage flags and correct the command syntax"
				}
			case cat == CategoryVersionIncompatibility:
				if strings.Contains(strings.ToLower(text), "upgrade") || strings.Contains(strings.ToLower(text), "fixed in") {
					fix = "upgrade to the compatible/fixed version from the official source"
				}
			case cat == CategoryUnsupportedFormat:
				if strings.Contains(strings.ToLower(text), "unsupported") || strings.Contains(strings.ToLower(text), "extract") {
					fix = "use the official extractor or format-specific tool for this archive/format"
				}
			case cat == CategoryAnalysisLimitation:
				fix = "apply the documented analysis technique or use a specialized deobfuscator/decompiler"
			case cat == CategoryNetworkAPIFailure:
				if strings.Contains(strings.ToLower(text), "retry") || strings.Contains(strings.ToLower(text), "timeout") {
					fix = "retry with bounded backoff or check API credentials/endpoint status"
				}
			}
			if fix != "" {
				why = fmt.Sprintf("%s (%s) directly addresses the %s observed in the failed command", s.Title, s.URL, cat)
			}
		}
	}
	return fix, why
}

func proposalConfidence(sources []ResearchSource, fix string) float64 {
	if fix == "" || len(sources) == 0 {
		return 0
	}
	best := sources[0].Rank
	switch best {
	case 1, 2:
		return 0.75
	case 3, 4:
		return 0.55
	default:
		return 0.3
	}
}

// ParseResearchJSON parses a structured research response into a ResearchResult.
// It is stricter than natural-language parsing: unknown/untrusted fields such as
// raw shell commands or claims of a solved flag are discarded.
func ParseResearchJSON(raw []byte) (ResearchResult, error) {
	var in map[string]any
	if err := json.Unmarshal(raw, &in); err != nil {
		return ResearchResult{}, err
	}
	out := ResearchResult{Available: true, Warning: researchWarning, RetrievedAt: time.Now().UTC()}
	out.Query, _ = in["query"].(string)
	out.ProposedFix, _ = in["proposed_fix"].(string)
	out.WhyItApplies, _ = in["why_it_applies"].(string)
	out.Technique, _ = in["technique"].(string)
	if c, ok := in["confidence"].(float64); ok {
		out.Confidence = c
	}
	if flagRE.MatchString(out.ProposedFix) || strings.ContainsAny(out.ProposedFix, "|;&`><$\n") ||
		strings.Contains(strings.ToLower(out.ProposedFix), "curl ") ||
		strings.Contains(strings.ToLower(out.ProposedFix), "wget ") {
		out.ProposedFix = ""
	}
	if srcs, ok := in["sources"].([]any); ok {
		for _, item := range srcs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			u, _ := m["url"].(string)
			if u == "" {
				continue
			}
			title, _ := m["title"].(string)
			kind := ClassifySource(u, title)
			snip, _ := m["snippet"].(string)
			out.Sources = append(out.Sources, ResearchSource{URL: u, Title: title, Kind: kind, Rank: SourceRank[kind], Snippet: snip})
		}
		sort.SliceStable(out.Sources, func(i, j int) bool { return out.Sources[i].Rank < out.Sources[j].Rank })
	}
	return out, nil
}
