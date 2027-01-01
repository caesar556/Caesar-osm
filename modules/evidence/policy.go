package evidence

import "strings"

// VerificationPolicy controls how claim provenance is evaluated for a claim type.
type VerificationPolicy struct {
	// AllowInputEcho permits claims that legitimately appear in both the tool
	// command and its output (for example, OS paths or CVE identifiers).
	AllowInputEcho bool
	Name           string
}

var (
	strictPolicy     = VerificationPolicy{Name: "strict", AllowInputEcho: false}
	systemPathPolicy = VerificationPolicy{Name: "system_path", AllowInputEcho: true}
	cvePolicy        = VerificationPolicy{Name: "cve", AllowInputEcho: true}
)

// PolicyForClaim selects the deterministic verification policy for claim.
func PolicyForClaim(claim string) VerificationPolicy {
	lower := strings.ToLower(strings.TrimSpace(claim))
	for _, path := range []string{"/etc/", "/root/", "/home/", "/var/", "/usr/", "/bin/", "/proc/", "etc/passwd", "etc/shadow"} {
		if strings.Contains(lower, path) {
			return systemPathPolicy
		}
	}
	if len(lower) > 8 && strings.HasPrefix(lower, "cve-") {
		return cvePolicy
	}
	return strictPolicy
}
