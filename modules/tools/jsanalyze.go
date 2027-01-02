package tools

import (
	"fmt"
	"regexp"
	"strings"
)

// Static JS analysis of HTML pages and JS bundles. No browser and no extra
// scope expansion are needed: everything here is read from content the agent
// already fetched, and cross-origin backends are reported as scope expansion
// candidates rather than requested.
const (
	maxAnalyzeChars     = 2 << 20
	maxStaticFindings   = 10
	maxStaticSectionLen = 1800
)

var (
	// Cloud/worker/Firebase backends referenced by client code.
	backendURLRE = regexp.MustCompile(`(?i)https?://(?:[a-z0-9._-]+\.(?:workers\.dev|firebaseio\.com|appspot\.com|cloudfunctions\.net)|firestore\.googleapis\.com|identitytoolkit\.googleapis\.com|storage\.googleapis\.com|www\.googleapis\.com/storage/v1/b)(?:\([a-z0-9_-]+\)|[^\s"'<>\\\)\}])*`)

	firebaseConfigRE = regexp.MustCompile(`(?is)\bfirebaseConfig\s*=\s*\{([^{}]{0,1000})\}`)
	firebaseFieldRE  = regexp.MustCompile(`(?i)\b(apiKey|authDomain|projectId|databaseURL|storageBucket|messagingSenderId|appId|measurementId)\s*:\s*["']([^"']{1,200})["']`)

	storageRE   = regexp.MustCompile(`(?i)\b(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|setItem|removeItem)\s*\(\s*["'` + "`" + `]([^"'` + "`" + `]{1,80})["'` + "`" + `]`)
	jsSecretRE  = regexp.MustCompile(`(?i)\b(api[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|password|bearer)\s*["']?\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,160})["']`)
	guardRE     = regexp.MustCompile(`(?i)\b(isAdmin|isAuthenticated|hasAccess|checkAuth|requireAuth|verified|adminOnly|guard)\s*(?:\(|\s*===?\s*["']admin["'])`)
	spaRouteRE  = regexp.MustCompile(`(?i)\b(?:path|route|href|to|redirect(?:To)?)\s*:\s*["'](/[A-Za-z0-9_/{}:.-]{1,80})["']`)
	crossSrcRE  = regexp.MustCompile(`(?i)<script[^>]+src=["']?(https?://[^"' >]+)`)
	inlineScrRE = regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
)

// uniqueLimited appends s to out at most max times, skipping duplicates.
func uniqueLimited(out []string, s string, max int) []string {
	s = strings.TrimSpace(s)
	if s == "" || len(out) >= max {
		return out
	}
	for _, x := range out {
		if x == s {
			return out
		}
	}
	return append(out, s)
}

// maskSecret keeps enough of a candidate to compare it in responses without
// echoing a full bearer token or private key into the model's prompt.
func maskSecret(s string) string {
	if len(s) <= 10 {
		return s[:min(len(s), 3)] + "…"
	}
	return s[:4] + "…" + s[len(s)-4:]
}

// jsFindings statically extracts cloud backends, Firebase config, storage keys,
// client-side guards, secret candidates, and SPA routes from HTML/JS code.
// It returns "" when nothing notable is present. All sections are bounded.
func jsFindings(code string) string {
	if len(code) > maxAnalyzeChars {
		code = code[:maxAnalyzeChars]
	}
	var backends, config, storage, secrets, guards, routes []string
	for _, m := range backendURLRE.FindAllString(code, -1) {
		backends = uniqueLimited(backends, m, maxStaticFindings)
	}
	for _, m := range crossSrcRE.FindAllStringSubmatch(code, -1) {
		backends = uniqueLimited(backends, m[1], maxStaticFindings)
	}
	for _, m := range firebaseConfigRE.FindAllStringSubmatch(code, -1) {
		for _, f := range firebaseFieldRE.FindAllStringSubmatch(m[1], -1) {
			config = uniqueLimited(config, f[1]+"="+f[2], maxStaticFindings)
		}
	}
	if len(config) == 0 {
		// Minified bundles often inline the fields without "firebaseConfig =".
		for _, f := range firebaseFieldRE.FindAllStringSubmatch(code, -1) {
			config = uniqueLimited(config, f[1]+"="+f[2], maxStaticFindings)
		}
	}
	for _, m := range storageRE.FindAllStringSubmatch(code, -1) {
		storage = uniqueLimited(storage, m[1], maxStaticFindings)
	}
	for _, m := range jsSecretRE.FindAllStringSubmatch(code, -1) {
		secrets = uniqueLimited(secrets, m[1]+"="+maskSecret(m[2]), maxStaticFindings)
	}
	for _, m := range guardRE.FindAllStringSubmatch(code, -1) {
		guards = uniqueLimited(guards, m[1], maxStaticFindings)
	}
	for _, m := range spaRouteRE.FindAllStringSubmatch(code, -1) {
		routes = uniqueLimited(routes, m[1], maxStaticFindings)
	}
	var b strings.Builder
	add := func(title string, items []string) {
		if len(items) == 0 || b.Len() >= maxStaticSectionLen {
			return
		}
		fmt.Fprintf(&b, "\n- %s: %s", title, strings.Join(items, ", "))
	}
	add("Cloud/backend URLs referenced by client code (outside single-host scope: scope expansion candidates, do not request without /scope)", backends)
	add("firebaseConfig fields", config)
	add("localStorage/sessionStorage keys", storage)
	add("Client-side guard signals (check for bypass)", guards)
	add("Hardcoded secret candidates (masked)", secrets)
	add("SPA route paths", routes)
	if b.Len() == 0 {
		return ""
	}
	return "\n\n[osm] Static JS analysis:" + b.String()
}
