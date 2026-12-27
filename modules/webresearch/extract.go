package webresearch

import (
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Extraction struct {
	Title      string      `json:"title,omitempty"`
	MainText   string      `json:"main_text,omitempty"`
	CodeBlocks []CodeBlock `json:"code_blocks,omitempty"`
	Links      []string    `json:"links,omitempty"`
	Headings   []string    `json:"headings,omitempty"`
	CVEs       []string    `json:"cves,omitempty"`
	Versions   []string    `json:"versions,omitempty"`
}

var (
	reScript   = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reStyle    = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reNoscript = regexp.MustCompile(`(?is)<noscript\b[^>]*>.*?</noscript>`)
	reTitle    = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	reHeading  = regexp.MustCompile(`(?is)<h[1-6]\b[^>]*>(.*?)</h[1-6]>`)
	rePreCode  = regexp.MustCompile(`(?is)<pre\b[^>]*>\s*(?:<code\b[^>]*>)?(.*?)(?:</code>)?\s*</pre>`)
	reCode     = regexp.MustCompile(`(?is)<code\b[^>]*>(.*?)</code>`)
	reAnchor   = regexp.MustCompile(`(?is)<a\b[^>]*href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>(.*?)</a>`)
	reTag      = regexp.MustCompile(`(?is)<[^>]+>`)
	reSpace    = regexp.MustCompile(`[ \t]+`)
	reManyNL   = regexp.MustCompile(`\n{3,}`)
	reCVE      = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	reVersion  = regexp.MustCompile(`(?i)\b(?:v(?:ersion)?\s*)?\d+\.\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z._-]+)?\b`)
)

func ExtractDocument(doc *Document, maxText int) Extraction {
	if doc == nil {
		return Extraction{}
	}
	ct := normalizeContentType(doc.ContentType)
	body := doc.ExtractedText
	if maxText <= 0 {
		maxText = 20000
	}
	var ex Extraction
	switch {
	case strings.Contains(ct, "json") || looksLikeJSON(body):
		ex = extractJSON(body)
	default:
		ex = extractHTML(body, doc.FinalURLOrURL())
	}
	ex.CVEs = uniqueSorted(append(ex.CVEs, findCVEs(body)...))
	ex.Versions = uniqueSorted(append(ex.Versions, findVersions(body)...))
	ex.MainText = trimTo(ex.MainText, maxText)
	return ex
}

func (d *Document) FinalURLOrURL() string {
	if d != nil && d.FinalURL != "" {
		return d.FinalURL
	}
	if d != nil {
		return d.URL
	}
	return ""
}

func extractHTML(body, baseURL string) Extraction {
	ex := Extraction{}
	if m := reTitle.FindStringSubmatch(body); len(m) > 1 {
		ex.Title = cleanText(m[1])
	}
	for _, m := range reHeading.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			h := cleanText(m[1])
			if h != "" {
				ex.Headings = append(ex.Headings, h)
			}
		}
	}
	// Capture code/pre blocks before stripping tags.
	for _, m := range rePreCode.FindAllStringSubmatch(body, -1) {
		if len(m) > 1 {
			code := cleanCode(m[1])
			if code != "" {
				ex.CodeBlocks = append(ex.CodeBlocks, CodeBlock{Content: code})
			}
		}
	}
	if len(ex.CodeBlocks) == 0 {
		for _, m := range reCode.FindAllStringSubmatch(body, -1) {
			if len(m) > 1 {
				code := cleanCode(m[1])
				if len(code) >= 20 { // avoid tiny inline code noise
					ex.CodeBlocks = append(ex.CodeBlocks, CodeBlock{Content: code})
				}
			}
		}
	}
	ex.Links = extractLinks(body, baseURL)

	cleaned := reScript.ReplaceAllString(body, " ")
	cleaned = reStyle.ReplaceAllString(cleaned, " ")
	cleaned = reNoscript.ReplaceAllString(cleaned, " ")
	// keep line breaks for block tags
	cleaned = regexp.MustCompile(`(?is)<br\s*/?>`).ReplaceAllString(cleaned, "\n")
	cleaned = regexp.MustCompile(`(?is)</(p|div|li|h[1-6]|tr|section|article|pre|code|ul|ol|table)>`).ReplaceAllString(cleaned, "\n")
	cleaned = reTag.ReplaceAllString(cleaned, " ")
	ex.MainText = cleanText(cleaned)
	return ex
}

func extractJSON(body string) Extraction {
	ex := Extraction{}
	var v any
	if err := json.Unmarshal([]byte(body), &v); err != nil {
		ex.MainText = cleanText(body)
		return ex
	}
	// Preserve raw JSON as main text (bounded later) and also pull common fields.
	b, _ := json.MarshalIndent(v, "", "  ")
	ex.MainText = string(b)
	ex.Title = firstStringField(v, "title", "name", "summary", "cve", "id")
	// Collect URLs/refs.
	ex.Links = uniqueSorted(findURLs(string(b)))
	return ex
}

func extractLinks(body, baseURL string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range reAnchor.FindAllStringSubmatch(body, -1) {
		href := ""
		for _, i := range []int{2, 3, 4} {
			if i < len(m) && strings.TrimSpace(m[i]) != "" {
				href = strings.TrimSpace(m[i])
				break
			}
		}
		href = html.UnescapeString(href)
		if href == "" || strings.HasPrefix(href, "#") || strings.HasPrefix(strings.ToLower(href), "javascript:") || strings.HasPrefix(strings.ToLower(href), "mailto:") {
			continue
		}
		if baseURL != "" {
			if u, err := url.Parse(href); err == nil {
				if b, err2 := url.Parse(baseURL); err2 == nil {
					href = b.ResolveReference(u).String()
				}
			}
		}
		if !strings.HasPrefix(href, "http://") && !strings.HasPrefix(href, "https://") {
			continue
		}
		if !seen[href] {
			seen[href] = true
			out = append(out, href)
		}
	}
	sort.Strings(out)
	return out
}

func cleanCode(s string) string {
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = reTag.ReplaceAllString(s, "") // strip nested tags inside code
	s = strings.Trim(s, "\n")
	return s
}

func cleanText(s string) string {
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = reSpace.ReplaceAllString(line, " ")
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	s = strings.Join(out, "\n")
	s = reManyNL.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

func trimTo(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "\n...[truncated]"
}

func findCVEs(s string) []string {
	matches := reCVE.FindAllString(s, -1)
	for i := range matches {
		matches[i] = strings.ToUpper(matches[i])
	}
	return uniqueSorted(matches)
}

func findVersions(s string) []string {
	matches := reVersion.FindAllString(s, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		m = strings.TrimSpace(m)
		if m == "" || looksLikeIPv4(m) {
			continue
		}
		out = append(out, m)
	}
	return uniqueSorted(out)
}

func looksLikeIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func looksLikeJSON(s string) bool {
	s = strings.TrimSpace(s)
	return strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[")
}

func firstStringField(v any, keys ...string) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	for _, k := range keys {
		if vv, ok := m[k]; ok {
			if s, ok := vv.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	// nested common locations
	for _, k := range []string{"cveMetadata", "document"} {
		if vv, ok := m[k]; ok {
			if s := firstStringField(vv, keys...); s != "" {
				return s
			}
		}
	}
	return ""
}

func findURLs(s string) []string {
	re := regexp.MustCompile(`https?://[^\s"'\]\)<>]+`)
	return re.FindAllString(s, -1)
}

func ExtractedAtNow() time.Time { return time.Now().UTC() }

type AdvisoryExtraction struct {
	Extraction
	FixedVersions  []string
	AffectedRanges []VersionConstraint
	Conditions     AdvisoryConditions
}

func ExtractAdvisory(doc *Document, maxText int) AdvisoryExtraction {
	ex := ExtractDocument(doc, maxText)
	ae := AdvisoryExtraction{Extraction: ex}
	text := ""
	if doc != nil {
		text = doc.ExtractedText
	}
	ae.FixedVersions = findFixedVersions(text)
	ae.AffectedRanges = findAffectedRanges(text)
	ae.Conditions = extractConditions(text)
	// merge prereqs
	ae.Conditions.AttackPrereqs = uniqueSorted(append(ae.Conditions.AttackPrereqs, exHeadingsAsPrereqs(ex.Headings)...))
	return ae
}

func exHeadingsAsPrereqs(_ []string) []string { return nil }

var (
	reFixed    = regexp.MustCompile(`(?i)(?:fixed in|patched in|upgrade to|resolved in)\s+(?:version\s*)?([0-9][0-9A-Za-z._-]+)`)
	reBefore   = regexp.MustCompile(`(?i)(?:before|prior to)\s+(?:version\s*)?([0-9][0-9A-Za-z._-]+)`)
	reAffected = regexp.MustCompile(`(?i)(?:affected versions?|vulnerable versions?)\s*[:\-]?\s*([^\n\.]{1,120})`)
)

func findFixedVersions(text string) []string {
	var out []string
	for _, m := range reFixed.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			out = append(out, strings.TrimSpace(m[1]))
		}
	}
	return uniqueSorted(out)
}

func findAffectedRanges(text string) []VersionConstraint {
	var out []VersionConstraint
	seen := map[string]bool{}
	add := func(vc VersionConstraint) {
		if vc.Raw == "" {
			return
		}
		k := strings.ToLower(vc.Raw + "|" + vc.Fixed + "|" + vc.LastAffected)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, vc)
	}
	for _, m := range reFixed.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			v := strings.TrimSpace(m[1])
			add(VersionConstraint{Raw: "fixed in " + v, Fixed: v})
		}
	}
	for _, m := range reBefore.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			v := strings.TrimSpace(m[1])
			add(VersionConstraint{Raw: "before " + v, Fixed: v})
		}
	}
	for _, m := range reAffected.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 {
			raw := strings.TrimSpace(m[1])
			add(VersionConstraint{Raw: raw})
		}
	}
	return out
}

func extractConditions(text string) AdvisoryConditions {
	lt := strings.ToLower(text)
	var c AdvisoryConditions
	// SAPIs
	if strings.Contains(lt, "mod_php") {
		c.SAPIs = append(c.SAPIs, "mod_php")
	}
	if strings.Contains(lt, "php-fpm") || strings.Contains(lt, "fpm") {
		c.SAPIs = append(c.SAPIs, "php-fpm")
	}
	if strings.Contains(lt, "fastcgi") {
		c.SAPIs = append(c.SAPIs, "fastcgi")
	}
	if strings.Contains(lt, "cgi") && !strings.Contains(lt, "fastcgi") {
		c.SAPIs = append(c.SAPIs, "cgi")
	}
	c.SAPIs = uniqueSorted(c.SAPIs)
	// thread safety
	if strings.Contains(lt, "zts") || strings.Contains(lt, "thread safe") {
		c.ThreadSafety = append(c.ThreadSafety, "zts")
	}
	if strings.Contains(lt, "nts") || strings.Contains(lt, "non-thread safe") || strings.Contains(lt, "non thread safe") {
		c.ThreadSafety = append(c.ThreadSafety, "nts")
	}
	c.ThreadSafety = uniqueSorted(c.ThreadSafety)
	// OS
	if strings.Contains(lt, "windows") {
		c.OS = append(c.OS, "windows")
	}
	if strings.Contains(lt, "linux") || strings.Contains(lt, "unix") {
		c.OS = append(c.OS, "linux")
	}
	c.OS = uniqueSorted(c.OS)
	// platforms / web server
	if strings.Contains(lt, "apache") {
		c.Platforms = append(c.Platforms, "apache")
	}
	if strings.Contains(lt, "nginx") {
		c.Platforms = append(c.Platforms, "nginx")
	}
	if strings.Contains(lt, "iis") {
		c.Platforms = append(c.Platforms, "iis")
	}
	c.Platforms = uniqueSorted(c.Platforms)
	// required functions/extensions/config/locale
	for _, fn := range []string{"setlocale", "putenv", "mail", "pcntl_exec", "proc_open", "dl"} {
		if strings.Contains(lt, fn) {
			c.RequiredFunctions = append(c.RequiredFunctions, fn)
		}
	}
	c.RequiredFunctions = uniqueSorted(c.RequiredFunctions)
	for _, ext := range []string{"intl", "gettext", "mbstring", "iconv", "gd", "curl"} {
		if regexp.MustCompile(`(?i)\b`+regexp.QuoteMeta(ext)+`\b`).MatchString(text) && strings.Contains(lt, "extension") {
			c.RequiredExtensions = append(c.RequiredExtensions, ext)
		}
	}
	c.RequiredExtensions = uniqueSorted(c.RequiredExtensions)
	// config directives
	cfgRe := regexp.MustCompile(`(?i)\b([a-z_][a-z0-9_.]{2,40})\s*=\s*(on|off|0|1|true|false|[a-z0-9_./-]+)`)
	for _, m := range cfgRe.FindAllStringSubmatch(text, -1) {
		k := strings.ToLower(strings.TrimSpace(m[1]))
		v := strings.ToLower(strings.TrimSpace(m[2]))
		if strings.Contains(k, "php") || strings.Contains(k, "cgi") || strings.Contains(k, "session") || strings.Contains(k, "allow_") || strings.Contains(k, "open_basedir") {
			if c.RequiredConfig == nil {
				c.RequiredConfig = map[string]string{}
			}
			c.RequiredConfig[k] = v
		}
	}
	// locale
	locRe := regexp.MustCompile(`(?i)\b(locale|LC_[A-Z_]+|LANG)\b[^\n,.;]{0,40}`)
	for _, m := range locRe.FindAllString(text, -1) {
		m = strings.TrimSpace(m)
		if m != "" {
			c.RequiredLocale = append(c.RequiredLocale, m)
		}
	}
	c.RequiredLocale = uniqueSorted(c.RequiredLocale)
	// behavior/prereqs
	for _, pat := range []string{"requires", "only when", "when configured", "must be enabled", "depends on", "authenticated", "user interaction"} {
		if strings.Contains(lt, pat) {
			c.AttackPrereqs = append(c.AttackPrereqs, "advisory mentions: "+pat)
		}
	}
	c.AttackPrereqs = uniqueSorted(c.AttackPrereqs)
	return c
}
