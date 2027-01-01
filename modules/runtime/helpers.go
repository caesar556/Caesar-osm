package runtime

import "strings"

// SplitTargets parses a comma-separated scope/target specification into
// trimmed non-empty target strings.
func SplitTargets(spec string) []string {
	var out []string
	for _, part := range strings.Split(spec, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}
