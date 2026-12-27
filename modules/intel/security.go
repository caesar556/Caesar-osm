package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	unsafeSegmentRE = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	controlCharRE   = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]`)

	// Secret patterns redacted before writing reports, memory, or tool outputs.
	bearerRE    = regexp.MustCompile(`(?i)(authorization\s*:\s*bearer\s+)[a-zA-Z0-9._~+/=-]{8,}`)
	authHdrRE   = regexp.MustCompile(`(?i)((?:authorization|x-api-key|x-auth-token|cookie|set-cookie)\s*:\s*)([^\r\n]+)`)
	kvSecretRE  = regexp.MustCompile(`(?i)((?:api[_-]?key|apikey|secret|password|passwd|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key)\s*[=:]\s*["']?)([^\s"'&;,\r\n]{4,})`)
	awsKeyRE    = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)
	jwtRE       = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	pemBlockRE  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// SanitizePathSegment turns an untrusted domain, target, or ID into a safe single path segment.
func SanitizePathSegment(segment string) (string, error) {
	s := strings.TrimSpace(segment)
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.TrimPrefix(s, "*.")
	if s == "" || s == "." || s == ".." {
		return "", ErrInvalidPath
	}
	if strings.ContainsAny(s, "/\\") {
		s = strings.NewReplacer("/", "_", "\\", "_").Replace(s)
	}
	s = unsafeSegmentRE.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._-")
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") {
		return "", ErrInvalidPath
	}
	return strings.ToLower(s), nil
}

// SafeJoin joins parts under base and verifies the result stays strictly inside base.
func SafeJoin(base string, parts ...string) (string, error) {
	if strings.TrimSpace(base) == "" {
		return "", ErrInvalidPath
	}
	absBase, err := filepath.Abs(filepath.Clean(base))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	cur := absBase
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "/\\\x00") {
			return "", ErrInvalidPath
		}
		cur = filepath.Join(cur, p)
	}
	absTarget, err := filepath.Abs(filepath.Clean(cur))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	rel, err := filepath.Rel(absBase, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrInvalidPath
	}
	return absTarget, nil
}

// RedactSecrets scrubs credentials, tokens, keys, and sensitive headers from text.
func RedactSecrets(text string) string {
	if text == "" {
		return ""
	}
	out := pemBlockRE.ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	out = bearerRE.ReplaceAllString(out, "${1}[REDACTED]")
	out = authHdrRE.ReplaceAllString(out, "${1}[REDACTED]")
	out = kvSecretRE.ReplaceAllString(out, "${1}[REDACTED]")
	out = awsKeyRE.ReplaceAllString(out, "[REDACTED_AWS_KEY]")
	out = jwtRE.ReplaceAllString(out, "[REDACTED_JWT]")
	return out
}

// SanitizeUntrustedText strips control characters and neutralizes markdown heading spoofing
// from target-supplied strings before storing them as observations.
func SanitizeUntrustedText(text string) string {
	s := controlCharRE.ReplaceAllString(text, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			lines[i] = "\\" + trimmed
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

// SHA256Hex computes the lowercase hex SHA-256 digest of data.
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// AtomicWriteFile writes data to path atomically via a temp file in the same directory,
// syncing to disk and backing up any previous file to path+".bak" when keepBackup is true.
func AtomicWriteFile(path string, data []byte, perm os.FileMode, keepBackup bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if keepBackup {
		if prev, err := os.ReadFile(path); err == nil && len(prev) > 0 {
			_ = writeTempAndRename(path+".bak", prev, perm)
		}
	}
	return writeTempAndRename(path, data, perm)
}

func writeTempAndRename(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
