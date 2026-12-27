package webresearch

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type QueryBuilder struct {
	MaxQueries int
}

func (b QueryBuilder) Build(ev Evidence) QueryPlan {
	maxQ := b.MaxQueries
	if maxQ <= 0 {
		maxQ = 8
	}
	plan := QueryPlan{Gap: strings.TrimSpace(ev.KnowledgeGap)}
	var queries []Query
	add := func(text string, intent QueryIntent, reason string, dork bool, hints ...string) {
		text = strings.TrimSpace(text)
		if text == "" {
			return
		}
		queries = append(queries, Query{
			ID:              newID("q"),
			InvestigationID: ev.InvestigationID,
			Text:            text,
			Intent:          intent,
			EvidenceBasis:   reason,
			ProviderHint:    hints,
			Dork:            dork,
			CreatedAt:       time.Now().UTC(),
		})
	}

	techTokens := evidenceTechTokens(ev)
	if len(techTokens) == 0 && plan.Gap == "" && len(ev.TargetScope) == 0 {
		// No evidence: do not emit generic queries.
		plan.Rationale = "no concrete evidence/gap provided"
		plan.StopConditions = []string{"provide technology/version/gap evidence"}
		return plan
	}

	for _, t := range ev.Technologies {
		name := strings.TrimSpace(t.Product)
		if name == "" {
			continue
		}
		version := strings.TrimSpace(t.Version)
		feature := strings.TrimSpace(t.Feature)
		base := strings.TrimSpace(strings.Join([]string{name, version}, " "))
		featureBase := strings.TrimSpace(strings.Join([]string{name, feature}, " "))
		docsSite := officialDocsSite(name)

		if docsSite != "" {
			if feature != "" {
				add((Dork{Site: []string{docsSite}, Exact: []string{feature}}).String()+" security", IntentDocs, fmt.Sprintf("docs for %s feature %s", name, feature), true, "google", "web")
			} else {
				add((Dork{Site: []string{docsSite}, Exact: []string{name}}).String()+" security documentation", IntentDocs, fmt.Sprintf("official docs for %s", name), true, "google", "web")
			}
		} else {
			if feature != "" {
				add(fmt.Sprintf("%s security documentation", featureBase), IntentDocs, fmt.Sprintf("docs for %s", featureBase), false, "web")
			} else {
				add(fmt.Sprintf("%s official security documentation", base), IntentDocs, fmt.Sprintf("docs for %s", base), false, "web")
			}
		}

		if version != "" {
			add((Dork{Site: []string{"nvd.nist.gov"}, Exact: []string{name, version}}).String()+" CVE", IntentAdvisory, fmt.Sprintf("CVE lookup for %s %s", name, version), true, "nvd", "google")
			add((Dork{Site: []string{"github.com/advisories"}, Exact: []string{name}}).String()+" "+version, IntentAdvisory, fmt.Sprintf("advisories for %s %s", name, version), true, "github", "google")
			add(fmt.Sprintf("\"%s\" \"%s\" vulnerability security writeup", name, version), IntentTechnicalArticle, fmt.Sprintf("technical writeups for %s %s", name, version), false, "google", "web")
			add(fmt.Sprintf("\"%s\" \"%s\" proof of concept exploit", name, version), IntentExploitResearch, fmt.Sprintf("exploit research for %s %s", name, version), false, "google", "github", "exploitdb")
		} else {
			add((Dork{Site: []string{"github.com/advisories"}, Exact: []string{name}}).String(), IntentAdvisory, fmt.Sprintf("advisories for %s", name), true, "github", "google")
		}

		if feature != "" {
			add(fmt.Sprintf("\"%s\" \"%s\" security boundary authorization", name, feature), IntentTechnicalArticle, fmt.Sprintf("security boundary for %s %s", name, feature), false, "google", "web")
		}
	}

	// Target exposure dorks only for in-scope domains.
	for _, scope := range ev.TargetScope {
		domain := normalizeDomain(scope)
		if domain == "" {
			continue
		}
		add((Dork{Site: []string{domain}, InURL: []string{"api"}}).String(), IntentTargetExposure, "authorized target indexed API surface", true, "google")
		add((Dork{Site: []string{domain}, InTitle: []string{"index of"}}).String(), IntentTargetExposure, "authorized target indexed directory listing", true, "google")
		break // keep bounded; one domain is enough for first pass
	}

	// Gap-specific fallback.
	if plan.Gap != "" && len(techTokens) > 0 {
		add(fmt.Sprintf("%s %s", strings.Join(techTokens[:min(2, len(techTokens))], " "), plan.Gap), IntentTechnicalArticle, "explicit knowledge gap", false, "google", "web")
	}

	queries = dedupeQueries(queries)
	if len(queries) > maxQ {
		queries = queries[:maxQ]
	}
	plan.Queries = queries
	plan.Rationale = "evidence-driven queries generated from observed technologies/gap; no generic hack queries"
	plan.StopConditions = []string{"enough corroborated sources answer the gap", "query/page budget reached", "no new high-value hits"}
	return plan
}

func evidenceTechTokens(ev Evidence) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range ev.Technologies {
		for _, v := range []string{t.Product, t.Version, t.Feature} {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			k := strings.ToLower(v)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func dedupeQueries(in []Query) []Query {
	seen := map[string]bool{}
	out := make([]Query, 0, len(in))
	for _, q := range in {
		k := strings.ToLower(strings.Join(strings.Fields(q.Text), " "))
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, q)
	}
	return out
}

func officialDocsSite(product string) string {
	p := strings.ToLower(strings.TrimSpace(product))
	switch {
	case strings.Contains(p, "next.js") || p == "nextjs" || p == "next":
		return "nextjs.org/docs"
	case p == "react":
		return "react.dev"
	case strings.Contains(p, "node"):
		return "nodejs.org/docs"
	case p == "express":
		return "expressjs.com"
	case p == "nestjs" || strings.Contains(p, "nest"):
		return "docs.nestjs.com"
	case strings.Contains(p, "django"):
		return "docs.djangoproject.com"
	case strings.Contains(p, "laravel"):
		return "laravel.com/docs"
	case strings.Contains(p, "fastapi"):
		return "fastapi.tiangolo.com"
	case strings.Contains(p, "wordpress"):
		return "developer.wordpress.org"
	case p == "nginx":
		return "nginx.org/en/docs"
	case p == "apache" || strings.Contains(p, "httpd"):
		return "httpd.apache.org/docs"
	default:
		return ""
	}
}
