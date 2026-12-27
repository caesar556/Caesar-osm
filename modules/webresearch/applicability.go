package webresearch

import (
	"fmt"
	"strings"
)

func evaluateVersionDimension(targetVersion string, f Finding) string {
	targetVersion = strings.TrimSpace(targetVersion)
	if targetVersion == "" {
		return "unknown"
	}
	// fixed versions take precedence
	for _, fv := range f.FixedVersions {
		if normalizeVersion(fv) == normalizeVersion(targetVersion) {
			return "fixed"
		}
		if ok, matched := evalSimpleRange(normalizeVersion(targetVersion), ">= "+normalizeVersion(fv)); ok && matched {
			// target >= fixed means fixed/not affected for simple cases
			_ = ok
		}
	}
	// compare against affected ranges/fixed constraints
	for _, r := range f.AffectedRanges {
		if r.Fixed != "" {
			if cmp, ok := compareVersions(normalizeVersion(targetVersion), normalizeVersion(r.Fixed)); ok {
				if cmp >= 0 {
					return "fixed"
				}
				// target < fixed; if introduced known, check lower bound
				if r.Introduced != "" {
					if c2, ok2 := compareVersions(normalizeVersion(targetVersion), normalizeVersion(r.Introduced)); ok2 && c2 < 0 {
						return "mismatch"
					}
				}
				return "affected"
			}
		}
		if r.LastAffected != "" {
			if cmp, ok := compareVersions(normalizeVersion(targetVersion), normalizeVersion(r.LastAffected)); ok {
				if cmp > 0 {
					return "fixed"
				}
				return "affected"
			}
		}
	}
	if len(f.AffectedVersions) > 0 {
		v := evaluateVersion(targetVersion, f.AffectedVersions)
		switch v {
		case "exact", "range":
			return "affected"
		case "mismatch":
			return "mismatch"
		default:
			return "unknown"
		}
	}
	if len(f.AffectedRanges) > 0 || len(f.FixedVersions) > 0 {
		return "unknown"
	}
	return "unknown"
}

func evaluatePlatformDimension(a ApplicabilityAssessment, f Finding, t TechObservation) (string, ApplicabilityAssessment) {
	c := f.Conditions
	// No platform constraints
	if len(c.OS) == 0 && len(c.SAPIs) == 0 && len(c.ThreadSafety) == 0 && len(c.Platforms) == 0 {
		a.PlatformMatch = "unknown"
		return a.PlatformMatch, a
	}
	hasKnown := false
	mismatch := false
	missing := []string{}

	if len(c.OS) > 0 {
		if t.OS == "" {
			missing = append(missing, "target OS (linux/windows)")
		} else {
			hasKnown = true
			if !containsStr(c.OS, strings.ToLower(t.OS)) {
				mismatch = true
				a.Reasoning = append(a.Reasoning, fmt.Sprintf("Advisory OS constraint %v does not match target OS %q.", c.OS, t.OS))
			} else {
				a.Reasoning = append(a.Reasoning, fmt.Sprintf("Target OS %q matches advisory OS constraints.", t.OS))
			}
		}
	}
	if len(c.SAPIs) > 0 {
		if t.SAPI == "" {
			missing = append(missing, "PHP SAPI/runtime (mod_php/php-fpm/cgi/fastcgi)")
		} else {
			hasKnown = true
			if !containsStr(c.SAPIs, strings.ToLower(t.SAPI)) {
				mismatch = true
				a.Reasoning = append(a.Reasoning, fmt.Sprintf("Advisory SAPI constraint %v does not match target SAPI %q.", c.SAPIs, t.SAPI))
			} else {
				a.Reasoning = append(a.Reasoning, fmt.Sprintf("Target SAPI %q matches advisory constraints.", t.SAPI))
			}
		}
	}
	if len(c.ThreadSafety) > 0 {
		if t.ThreadSafety == "" {
			missing = append(missing, "PHP thread safety (ZTS/NTS)")
		} else {
			hasKnown = true
			if !containsStr(c.ThreadSafety, strings.ToLower(t.ThreadSafety)) {
				mismatch = true
				a.Reasoning = append(a.Reasoning, fmt.Sprintf("Advisory thread-safety constraint %v does not match target %q.", c.ThreadSafety, t.ThreadSafety))
			} else {
				a.Reasoning = append(a.Reasoning, fmt.Sprintf("Target thread safety %q matches advisory constraints.", t.ThreadSafety))
			}
		}
	}
	if len(c.Platforms) > 0 {
		// platform/web server is softer unless explicit
		if t.WebServer == "" && t.Product == "" {
			missing = append(missing, "target web server/platform")
		} else if t.WebServer != "" {
			hasKnown = true
			if !containsStr(c.Platforms, strings.ToLower(t.WebServer)) {
				// not always a hard mismatch (php may run behind apache/nginx); record as missing/unknown unless clearly exclusive
				a.MissingEvidence = append(a.MissingEvidence, "confirm platform constraint: advisory expects "+strings.Join(c.Platforms, ",")+" target web server "+t.WebServer)
			}
		}
	}
	a.MissingEvidence = append(a.MissingEvidence, missing...)
	if mismatch {
		a.PlatformMatch = "mismatch"
	} else if hasKnown && len(missing) == 0 {
		a.PlatformMatch = "match"
	} else {
		a.PlatformMatch = "unknown"
	}
	return a.PlatformMatch, a
}

func evaluateConfigDimension(a ApplicabilityAssessment, f Finding, t TechObservation) (string, ApplicabilityAssessment) {
	c := f.Conditions
	if len(c.RequiredConfig) == 0 && len(c.RequiredExtensions) == 0 && len(c.RequiredFunctions) == 0 && len(c.RequiredLocale) == 0 {
		a.ConfigMatch = "unknown"
		return a.ConfigMatch, a
	}
	mismatch := false
	hasKnown := false
	missing := []string{}

	for k, want := range c.RequiredConfig {
		got, ok := t.Config[strings.ToLower(k)]
		if !ok {
			missing = append(missing, "config: "+k)
			continue
		}
		hasKnown = true
		if strings.ToLower(got) != strings.ToLower(want) {
			mismatch = true
			a.Reasoning = append(a.Reasoning, fmt.Sprintf("Config %s=%s does not match required %s.", k, got, want))
		} else {
			a.Reasoning = append(a.Reasoning, fmt.Sprintf("Config %s matches required value.", k))
		}
	}
	for _, ext := range c.RequiredExtensions {
		if len(t.Extensions) == 0 {
			missing = append(missing, "extension: "+ext)
			continue
		}
		hasKnown = true
		if !containsStrFold(t.Extensions, ext) {
			mismatch = true
			a.Reasoning = append(a.Reasoning, fmt.Sprintf("Required extension %q not present in target evidence.", ext))
		}
	}
	for _, fn := range c.RequiredFunctions {
		if len(t.Functions) == 0 {
			missing = append(missing, "function: "+fn)
			continue
		}
		hasKnown = true
		if !containsStrFold(t.Functions, fn) {
			mismatch = true
			a.Reasoning = append(a.Reasoning, fmt.Sprintf("Required function %q not present in target evidence.", fn))
		}
	}
	if len(c.RequiredLocale) > 0 {
		if t.Locale == "" {
			missing = append(missing, "locale setting")
		} else {
			hasKnown = true
		}
	}

	a.MissingEvidence = append(a.MissingEvidence, missing...)
	if mismatch {
		a.ConfigMatch = "mismatch"
	} else if hasKnown && len(missing) == 0 {
		a.ConfigMatch = "match"
	} else {
		a.ConfigMatch = "unknown"
	}
	return a.ConfigMatch, a
}

func evaluateExploitPrereqDimension(f Finding, t TechObservation) string {
	_ = t
	if len(f.Conditions.AttackPrereqs) == 0 && len(f.Conditions.RequiredBehavior) == 0 && len(f.Prerequisites) == 0 && len(f.ExploitConditions) == 0 {
		return "unknown"
	}
	// without target-specific proof, remain unknown
	return "unknown"
}

func containsStrFold(ss []string, v string) bool {
	v = strings.ToLower(v)
	for _, s := range ss {
		if strings.ToLower(s) == v {
			return true
		}
	}
	return false
}

func nonEmptyStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func limitStrings(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func evaluateVersion(observed string, affected []string) string {
	observed = strings.TrimSpace(observed)
	if observed == "" {
		return "unknown"
	}
	obs := normalizeVersion(observed)
	allConcrete := true
	sawRange := false
	for _, a := range affected {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		na := normalizeVersion(a)
		la := strings.ToLower(a)
		if na == obs {
			return "exact"
		}
		if strings.Contains(la, obs) {
			return "range"
		}
		if ok, matched := evalSimpleRange(obs, la); ok {
			sawRange = true
			allConcrete = false
			if matched {
				return "range"
			}
			continue
		}
		if strings.HasPrefix(la, "<=") || strings.HasPrefix(la, ">=") || strings.HasPrefix(la, "<") || strings.HasPrefix(la, ">") || strings.Contains(la, "before") || strings.Contains(la, "through") || strings.Contains(la, "all versions") || strings.Contains(la, "to ") || strings.Contains(la, " - ") {
			sawRange = true
			allConcrete = false
			continue
		}
		if !looksLikeVersionToken(na) {
			allConcrete = false
		}
	}
	if sawRange {
		return "unknown"
	}
	if allConcrete && len(affected) > 0 {
		return "mismatch"
	}
	return "unknown"
}

func evalSimpleRange(obs, affectedLower string) (handled bool, matched bool) {
	type cmpOp struct{ op, ver string }
	var cmps []cmpOp
	s := affectedLower
	s = strings.ReplaceAll(s, "version", " ")
	for _, op := range []string{"<=", ">=", "<", ">"} {
		if strings.Contains(s, op) {
			parts := strings.SplitN(s, op, 2)
			v := extractVersionToken(parts[1])
			if v != "" {
				cmps = append(cmps, cmpOp{op: op, ver: v})
			}
		}
	}
	if strings.Contains(s, "before ") {
		v := extractVersionToken(s[strings.Index(s, "before ")+len("before "):])
		if v != "" {
			cmps = append(cmps, cmpOp{op: "<", ver: v})
		}
	}
	if strings.Contains(s, "through ") {
		v := extractVersionToken(s[strings.Index(s, "through ")+len("through "):])
		if v != "" {
			cmps = append(cmps, cmpOp{op: "<=", ver: v})
		}
	}
	if len(cmps) == 0 {
		return false, false
	}
	for _, c := range cmps {
		d, ok := compareVersions(obs, c.ver)
		if !ok {
			return true, false
		}
		switch c.op {
		case "<":
			if !(d < 0) {
				return true, false
			}
		case "<=":
			if !(d <= 0) {
				return true, false
			}
		case ">":
			if !(d > 0) {
				return true, false
			}
		case ">=":
			if !(d >= 0) {
				return true, false
			}
		}
	}
	return true, true
}

func extractVersionToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.Trim(s, "(),;:")
	fields := strings.Fields(s)
	for _, f := range fields {
		f = strings.Trim(f, "(),;:")
		f = strings.TrimPrefix(strings.ToLower(f), "v")
		if looksLikeVersionToken(f) {
			return f
		}
	}
	return ""
}

func compareVersions(a, b string) (int, bool) {
	ap := versionParts(a)
	bp := versionParts(b)
	if len(ap) == 0 || len(bp) == 0 {
		return 0, false
	}
	n := len(ap)
	if len(bp) > n {
		n = len(bp)
	}
	for len(ap) < n {
		ap = append(ap, 0)
	}
	for len(bp) < n {
		bp = append(bp, 0)
	}
	for i := 0; i < n; i++ {
		if ap[i] < bp[i] {
			return -1, true
		}
		if ap[i] > bp[i] {
			return 1, true
		}
	}
	return 0, true
}

func versionParts(v string) []int {
	v = normalizeVersion(v)
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil
		}
		n := 0
		saw := false
		for _, r := range p {
			if r < '0' || r > '9' {
				break
			}
			saw = true
			n = n*10 + int(r-'0')
		}
		if !saw {
			return nil
		}
		out = append(out, n)
	}
	return out
}

func looksLikeVersionToken(v string) bool {
	if v == "" {
		return false
	}
	dot := false
	for _, r := range v {
		if r == '.' {
			dot = true
			continue
		}
		if r >= '0' && r <= '9' {
			continue
		}
		if r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			continue
		}
		return false
	}
	return dot
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(strings.ToLower(v))
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "version")
	v = strings.TrimSpace(v)
	return v
}
