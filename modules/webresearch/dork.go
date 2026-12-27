package webresearch

import (
	"net/url"
	"sort"
	"strings"
)

type Dork struct {
	Site     []string
	InURL    []string
	InTitle  []string
	InText   []string
	FileType []string
	Ext      []string
	Exact    []string
	Or       [][]string
	Exclude  []string
}

func (d Dork) String() string {
	var parts []string
	for _, s := range uniqClean(d.Site) {
		parts = append(parts, "site:"+quoteIfNeeded(s))
	}
	for _, s := range uniqClean(d.InURL) {
		parts = append(parts, "inurl:"+quoteIfNeeded(s))
	}
	for _, s := range uniqClean(d.InTitle) {
		parts = append(parts, "intitle:"+quoteIfNeeded(s))
	}
	for _, s := range uniqClean(d.InText) {
		parts = append(parts, "intext:"+quoteIfNeeded(s))
	}
	for _, s := range uniqClean(d.FileType) {
		parts = append(parts, "filetype:"+s)
	}
	for _, s := range uniqClean(d.Ext) {
		parts = append(parts, "ext:"+s)
	}
	for _, s := range uniqClean(d.Exact) {
		parts = append(parts, `"`+strings.ReplaceAll(s, `"`, "")+`"`)
	}
	for _, group := range d.Or {
		g := uniqClean(group)
		if len(g) == 0 {
			continue
		}
		if len(g) == 1 {
			parts = append(parts, quoteIfNeeded(g[0]))
			continue
		}
		for i := range g {
			g[i] = quoteIfNeeded(g[i])
		}
		parts = append(parts, "("+strings.Join(g, " OR ")+")")
	}
	for _, s := range uniqClean(d.Exclude) {
		parts = append(parts, "-"+quoteIfNeeded(s))
	}
	return strings.Join(parts, " ")
}

func quoteIfNeeded(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	if strings.ContainsAny(s, " \t") {
		return `"` + strings.ReplaceAll(s, `"`, "") + `"`
	}
	return s
}

func uniqClean(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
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
	sort.Strings(out)
	return out
}

// IsAllowedTargetExposureDomain reports whether a dork's site target is within
// an authorized scope domain list. It is used to prevent target-exposure dorks
// from drifting outside authorized scope.
func IsAllowedTargetExposureDomain(domain string, allowed []string) bool {
	domain = normalizeDomain(domain)
	if domain == "" {
		return false
	}
	for _, a := range allowed {
		a = normalizeDomain(a)
		if a == "" {
			continue
		}
		if domain == a || strings.HasSuffix(domain, "."+a) {
			return true
		}
	}
	return false
}

func normalizeDomain(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "" {
		return ""
	}
	if strings.Contains(v, "://") {
		if u, err := url.Parse(v); err == nil {
			v = u.Hostname()
		}
	}
	v = strings.TrimPrefix(v, "*.")
	v = strings.TrimPrefix(v, ".")
	v = strings.TrimSuffix(v, ".")
	if i := strings.Index(v, "/"); i >= 0 {
		v = v[:i]
	}
	if i := strings.Index(v, ":"); i >= 0 {
		v = v[:i]
	}
	return v
}
