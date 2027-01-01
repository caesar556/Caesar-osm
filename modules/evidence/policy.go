package evidence

import (
	"regexp"
	"strings"
)

// VerificationPolicy controls how claim provenance is evaluated for a claim type.
type VerificationPolicy struct {
	// AllowInputEcho permits claims that legitimately appear in both the tool
	// command and its output (for example, standalone OS paths or CVE IDs).
	AllowInputEcho bool
	Name           string
}

var (
	strictPolicy     = VerificationPolicy{Name: "strict", AllowInputEcho: false}
	systemPathPolicy = VerificationPolicy{Name: "system_path", AllowInputEcho: true}
	cvePolicy        = VerificationPolicy{Name: "cve", AllowInputEcho: true}
	cveExactRe       = regexp.MustCompile(`^cve-\d{4}-\d{4,}$`)
	osPathPrefixes   = []string{"/etc/", "/root/", "/home/", "/var/", "/usr/", "/bin/", "/proc/"}
)

// PolicyForClaim selects the deterministic verification policy for claim.
// Only standalone OS path tokens and standalone CVE identifiers are permitted
// to echo from input; compound claims remain strict.
func PolicyForClaim(claim string) VerificationPolicy {
	lower := strings.ToLower(strings.TrimSpace(claim))
	if lower == "" || strings.ContainsAny(lower, " \t\r\n") {
		return strictPolicy
	}
	if cveExactRe.MatchString(lower) {
		return cvePolicy
	}
	if lower == "etc/passwd" || lower == "etc/shadow" {
		return systemPathPolicy
	}
	for _, prefix := range osPathPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return systemPathPolicy
		}
	}
	return strictPolicy
}
