// Package secrets provides conservative redaction for persisted operational text.
package secrets

import "regexp"

var patterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|api_key|x-auth-token)\s*[:=]\s*[^\r\n]+`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`),
	regexp.MustCompile(`(?i)([?&](?:access_token|refresh_token|api[_-]?key|client[_-]?secret|password|passwd|secret|token)=)[^&#\s]+`),
	regexp.MustCompile(`(?i)(["'](?:password|passwd|credential|credentials|secret|api[_-]?key|client[_-]?secret|private[_-]?key|access_token|refresh_token|token)["']\s*:\s*["'])[^"']*(["'])`),
	regexp.MustCompile(`(?i)(\b(?:password|passwd|credential|credentials|secret|api[_-]?key|client[_-]?secret|private[_-]?key|access_token|refresh_token|token)\s*=\s*["']?)[^\s&;"']+`),
}

// Text masks common credential-bearing headers, query parameters and fields.
// It redacts secret assignments while leaving ordinary prose and challenge
// markers such as "secret marker" untouched.
func Text(value string) string {
	for i, pattern := range patterns {
		switch i {
		case 2, 3:
			value = pattern.ReplaceAllString(value, `${1}[REDACTED]${2}`)
		case 4:
			value = pattern.ReplaceAllString(value, `${1}[REDACTED]`)
		default:
			value = pattern.ReplaceAllString(value, `${1}: [REDACTED]`)
		}
	}
	return value
}
