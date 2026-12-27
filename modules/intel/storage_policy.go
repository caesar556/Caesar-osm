package intel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ClassifyToolOutput applies the intelligent storage policy to distinguish between:
// - TierPreserve: important outputs worth preserving in tool-outputs/
// - TierSummary: small execution summaries recorded in state/history only
// - TierDiscard: temporary or irrelevant outputs
func ClassifyToolOutput(rec ToolOutputRecord) StorageTier {
	if rec.Temporary {
		return TierDiscard
	}
	trimmed := strings.TrimSpace(rec.Output)
	if !rec.Ran && rec.Blocked == "" && rec.Error == "" && trimmed == "" {
		return TierDiscard
	}
	if trimmed == "" && rec.Error == "" && rec.Blocked == "" {
		return TierDiscard
	}
	if rec.Important {
		return TierPreserve
	}
	if rec.Error != "" || rec.Blocked != "" {
		return TierPreserve
	}
	lower := strings.ToLower(trimmed)
	for _, sig := range []string{
		"proven:", "vulnerable", "cve-", "set-cookie", "x-powered-by",
		"authorization", "graphql", "swagger", "openapi", "sql syntax",
		"traceback", "exception", "500 internal server error", "403 forbidden",
		"401 unauthorized", "subdomain", "open port",
	} {
		if strings.Contains(lower, sig) {
			return TierPreserve
		}
	}
	if len(trimmed) > 256 {
		return TierPreserve
	}
	return TierSummary
}

// SaveToolOutput applies the storage policy, redacts secrets, computes SHA-256 integrity
// hashes, and writes preserved outputs atomically under domainDir/tool-outputs/.
func SaveToolOutput(domainDir string, rec ToolOutputRecord) (ToolOutputMeta, error) {
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	if rec.ExecID == "" {
		rec.ExecID = newID("exec")
	}

	rawHash := SHA256Hex([]byte(rec.Output))
	redactedOut := RedactSecrets(rec.Output)
	redactedIn := RedactSecrets(rec.Input)
	wasRedacted := redactedOut != rec.Output || redactedIn != rec.Input

	tier := ClassifyToolOutput(rec)
	meta := ToolOutputMeta{
		ExecID:       rec.ExecID,
		Tool:         rec.Tool,
		Target:       rec.Target,
		InputSummary: summarizeText(redactedIn, 160),
		Summary:      summarizeText(redactedOut, 240),
		Tier:         tier,
		RawSHA256:    rawHash,
		Ran:          rec.Ran,
		Blocked:      rec.Blocked,
		Error:        rec.Error,
		Redacted:     wasRedacted,
		Timestamp:    rec.Timestamp,
	}

	if tier != TierPreserve {
		return meta, nil
	}

	safeExec, err := SanitizePathSegment(rec.ExecID)
	if err != nil {
		return meta, err
	}
	relPath := filepath.Join("tool-outputs", safeExec+".txt")
	absPath, err := SafeJoin(domainDir, "tool-outputs", safeExec+".txt")
	if err != nil {
		return meta, err
	}

	body := formatToolOutputArtifact(rec, redactedIn, redactedOut, rawHash)
	storedHash := SHA256Hex([]byte(body))
	if err := AtomicWriteFile(absPath, []byte(body), 0o600, false); err != nil {
		return meta, err
	}
	meta.ArtifactPath = relPath
	meta.StoredSHA256 = storedHash
	return meta, nil
}

// VerifyEvidenceIntegrity checks that a preserved tool output file exists and matches its SHA-256 hash.
func VerifyEvidenceIntegrity(domainDir string, meta ToolOutputMeta) (bool, error) {
	if meta.ArtifactPath == "" || meta.StoredSHA256 == "" {
		return false, nil
	}
	cleanRel := filepath.ToSlash(filepath.Clean(meta.ArtifactPath))
	parts := strings.Split(cleanRel, "/")
	absPath, err := SafeJoin(domainDir, parts...)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(absPath)
	if err != nil {
		return false, err
	}
	return SHA256Hex(data) == meta.StoredSHA256, nil
}

func formatToolOutputArtifact(rec ToolOutputRecord, redactedIn, redactedOut, rawHash string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ExecID: %s\n", rec.ExecID)
	fmt.Fprintf(&b, "Timestamp: %s\n", rec.Timestamp.Format(time.RFC3339))
	fmt.Fprintf(&b, "Tool: %s\n", rec.Tool)
	fmt.Fprintf(&b, "Target: %s\n", rec.Target)
	fmt.Fprintf(&b, "Ran: %v\n", rec.Ran)
	fmt.Fprintf(&b, "RawSHA256: %s\n", rawHash)
	if rec.Blocked != "" {
		fmt.Fprintf(&b, "Blocked: %s\n", rec.Blocked)
	}
	if rec.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", rec.Error)
	}
	fmt.Fprintf(&b, "\n--- INPUT ---\n%s\n", redactedIn)
	fmt.Fprintf(&b, "\n--- OUTPUT (UNTRUSTED TARGET DATA, SECRET-REDACTED) ---\n%s\n", SanitizeUntrustedText(redactedOut))
	return b.String()
}

func summarizeText(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}
