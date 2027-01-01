package loop

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"caesar-osm/modules/intel"
)

// FailureCategory classifies why a tool call failed, so the agent can choose
// a different recovery strategy for each kind instead of repeating blindly.
type FailureCategory string

const (
	FailureTimeout       FailureCategory = "TIMEOUT"
	FailureRateLimit     FailureCategory = "RATE_LIMIT"
	FailureToolError     FailureCategory = "TOOL_ERROR"
	FailureNetworkError  FailureCategory = "NETWORK_ERROR"
	FailureInvalidArg    FailureCategory = "INVALID_ARGUMENT"
	FailureNoResult      FailureCategory = "NO_RESULT"
	FailureExploitFailed FailureCategory = "EXPLOIT_FAILED"
	FailurePermission    FailureCategory = "PERMISSION_DENIED"
	FailureScopeBlocked  FailureCategory = "SCOPE_BLOCKED"
	FailureUnknown       FailureCategory = "UNKNOWN"
)

// FailureRecord captures structured information about one failed operation.
type FailureRecord struct {
	Tool       string          `json:"tool"`
	ArgsDigest string          `json:"args_digest"` // normalized args key for dedup
	Category   FailureCategory `json:"category"`
	ErrorSnip  string          `json:"error_snip"` // first 200 chars of error/output
	Learned    string          `json:"learned"`    // what this failure teaches
	OccurredAt time.Time       `json:"occurred_at"`
	Count      int             `json:"count"`                // how many times seen
	Conditions string          `json:"conditions,omitempty"` // what changed since last time
}

// FailureMemory stores failure records across context compaction events.
// It is not reset with the per-attempt supervisor state.
type FailureMemory struct {
	mu      sync.Mutex
	records map[string]*FailureRecord // key = tool+"\x00"+argsDigest
	order   []string                  // insertion order for compact summary
}

// NewFailureMemory creates an empty failure memory.
func NewFailureMemory() *FailureMemory {
	return &FailureMemory{records: make(map[string]*FailureRecord)}
}

// Record adds or updates a failure entry.
func (m *FailureMemory) Record(tool, args, errorOutput string) {
	if m == nil {
		return
	}
	cat := classifyFailure(errorOutput)
	digest := failureDigest(tool, args)
	learned := failureLearning(tool, cat, errorOutput)
	key := tool + "\x00" + digest

	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.records[key]; ok {
		r.Count++
		r.OccurredAt = time.Now()
		if errorOutput != "" {
			snip := errorOutput
			if len(snip) > 200 {
				snip = snip[:200]
			}
			r.ErrorSnip = snip
		}
	} else {
		snip := errorOutput
		if len(snip) > 200 {
			snip = snip[:200]
		}
		r := &FailureRecord{
			Tool:       tool,
			ArgsDigest: digest,
			Category:   cat,
			ErrorSnip:  snip,
			Learned:    learned,
			OccurredAt: time.Now(),
			Count:      1,
		}
		m.records[key] = r
		m.order = append(m.order, key)
	}
}

// PersistToMemory exports recorded failure lessons into store with full
// LessonProvenance metadata. Returned lessons remain contextual suggestions.
func (m *FailureMemory) PersistToMemory(store *intel.MemoryStore, topicPrefix string) int {
	if m == nil || store == nil {
		return 0
	}
	prefix := strings.TrimSpace(topicPrefix)
	if prefix == "" {
		prefix = "failure"
	}
	m.mu.Lock()
	snapshot := make([]FailureRecord, 0, len(m.order))
	for _, k := range m.order {
		if r, ok := m.records[k]; ok {
			snapshot = append(snapshot, *r)
		}
	}
	m.mu.Unlock()

	saved := 0
	for _, r := range snapshot {
		topicKey := fmt.Sprintf("%s:%s:%s", prefix, r.Tool, strings.ToLower(string(r.Category)))
		title := fmt.Sprintf("%s %s (%dx)", r.Tool, r.Category, r.Count)
		err := store.RecordLesson(topicKey, title, intel.LessonProvenance{
			Description:         r.ErrorSnip,
			Context:             r.Conditions,
			TaskType:            r.Tool,
			RootCause:           string(r.Category),
			AttemptedApproaches: []string{r.ArgsDigest},
			CorrectiveTechnique: r.Learned,
			VerificationStatus:  "observed",
			Source:              "failure_memory",
			Confidence:          0.6,
		})
		if err == nil {
			saved++
		}
	}
	return saved
}

// Lookup returns the failure record for this tool+args combination, nil if none.
func (m *FailureMemory) Lookup(tool, args string) *FailureRecord {
	if m == nil {
		return nil
	}
	digest := failureDigest(tool, args)
	key := tool + "\x00" + digest
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.records[key]; ok {
		cp := *r
		return &cp
	}
	return nil
}

// ShouldRetry returns false and a reason if the failure record indicates the
// same operation should not be retried without new evidence.
func (m *FailureMemory) ShouldRetry(tool, args string) (bool, string) {
	r := m.Lookup(tool, args)
	if r == nil {
		return true, ""
	}
	switch r.Category {
	case FailureTimeout:
		if r.Count >= 2 {
			return false, fmt.Sprintf("timed out %d times (%s): use background=true and os_proc to monitor, or narrow the target/ports", r.Count, tool)
		}
	case FailureExploitFailed:
		if r.Count >= 2 {
			return false, fmt.Sprintf("exploit failed %d times (%s): try a different module, payload, or target port", r.Count, tool)
		}
	case FailurePermission:
		return false, fmt.Sprintf("permission denied for %s: requires root or capability; use a different approach", tool)
	case FailureScopeBlocked:
		return false, fmt.Sprintf("blocked by scope policy for %s: target is out of scope", tool)
	case FailureInvalidArg:
		if r.Count >= 1 {
			return false, fmt.Sprintf("invalid argument for %s (%s): fix the argument before retrying", tool, r.ErrorSnip)
		}
	}
	return true, ""
}

// CompactSummary returns a compact multi-line summary of recent failures for
// inclusion in context, capped at maxChars total characters.
func (m *FailureMemory) CompactSummary(maxChars int) string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	// Sort by count desc so the most-repeated failures appear first.
	keys := make([]string, 0, len(m.order))
	for _, k := range m.order {
		keys = append(keys, k)
	}
	type kv struct {
		k     string
		count int
	}
	sorted := make([]kv, 0, len(keys))
	for _, k := range keys {
		if r, ok := m.records[k]; ok {
			sorted = append(sorted, kv{k, r.Count})
		}
	}
	m.mu.Unlock()
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].count > sorted[j].count })

	var b strings.Builder
	b.WriteString("## Previous Failures (do not repeat)\n")
	for _, kv := range sorted {
		m.mu.Lock()
		r, ok := m.records[kv.k]
		m.mu.Unlock()
		if !ok {
			continue
		}
		line := fmt.Sprintf("- [%s] %s (×%d): %s → %s\n", r.Category, r.Tool, r.Count, r.ErrorSnip, r.Learned)
		if b.Len()+len(line) > maxChars {
			break
		}
		b.WriteString(line)
	}
	if b.Len() <= len("## Previous Failures (do not repeat)\n") {
		return "" // no entries
	}
	return strings.TrimRight(b.String(), "\n")
}

// MarshalJSON enables the failure memory to be serialized into the blackboard summary.
func (m *FailureMemory) MarshalJSON() ([]byte, error) {
	if m == nil {
		return []byte("null"), nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	records := make([]*FailureRecord, 0, len(m.order))
	for _, k := range m.order {
		if r, ok := m.records[k]; ok {
			records = append(records, r)
		}
	}
	return json.Marshal(records)
}

// classifyFailure inspects raw output/error text and returns the most specific failure category.
func classifyFailure(output string) FailureCategory {
	lower := strings.ToLower(output)
	switch {
	case strings.Contains(output, `"timed_out":true`) ||
		strings.Contains(output, "command timed out after") ||
		strings.Contains(output, "process group was killed") ||
		strings.Contains(lower, "timeout expired") ||
		strings.Contains(lower, "connection timed out"):
		return FailureTimeout

	case strings.Contains(lower, "rate limit") ||
		strings.Contains(lower, "too many requests") ||
		strings.Contains(output, "HTTP 429") ||
		strings.Contains(lower, "quota exceeded") ||
		strings.Contains(lower, "requests per minute"):
		return FailureRateLimit

	case strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "requires root") ||
		strings.Contains(lower, "eacces"):
		return FailurePermission

	case strings.Contains(lower, "scope") && strings.Contains(lower, "blocked") ||
		strings.Contains(lower, "out of scope") ||
		strings.Contains(output, "[BLOCKED]"):
		return FailureScopeBlocked

	case strings.Contains(lower, "network unreachable") ||
		strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "no route to host") ||
		strings.Contains(lower, "name or service not known") ||
		strings.Contains(lower, "network sandbox"):
		return FailureNetworkError

	case strings.Contains(lower, "invalid") && (strings.Contains(lower, "argument") || strings.Contains(lower, "option") || strings.Contains(lower, "flag")) ||
		strings.Contains(lower, "unrecognized option") ||
		strings.Contains(lower, "unknown flag") ||
		strings.Contains(lower, "usage:"):
		return FailureInvalidArg

	case strings.Contains(lower, "exploit") && (strings.Contains(lower, "failed") || strings.Contains(lower, "not vulnerable") || strings.Contains(lower, "no session")) ||
		strings.Contains(lower, "exploit failed") ||
		strings.Contains(lower, "0 sessions created"):
		return FailureExploitFailed

	case strings.Contains(lower, "0 results") ||
		strings.Contains(lower, "no results") ||
		strings.Contains(lower, "nothing found") ||
		strings.Contains(lower, "(exit code 1, no output)"):
		return FailureNoResult

	case strings.Contains(lower, "tool error") ||
		strings.Contains(lower, "command not found") ||
		strings.Contains(lower, "no such file"):
		return FailureToolError

	default:
		return FailureUnknown
	}
}

// failureDigest produces a normalized key for the tool+args combination.
// For shell tools (os_exec, run_shell, os_script) it extracts and normalizes
// the command string, so minor variations map to the same record.
// For other tools it normalizes the whole JSON args string.
func failureDigest(tool, args string) string {
	// Reuse supervisor's signature logic which already handles shell normalization.
	sig, _ := supSignature(tool, args)
	if sig == "" {
		// Fall back to trimmed args for non-shell tools.
		norm := strings.TrimSpace(args)
		if len(norm) > 128 {
			norm = norm[:128]
		}
		return norm
	}
	// sig = "tool\x00normalized_args" — take just the normalized part.
	if _, after, found := strings.Cut(sig, "\x00"); found {
		if len(after) > 128 {
			after = after[:128]
		}
		return after
	}
	if len(sig) > 128 {
		sig = sig[:128]
	}
	return sig
}

// failureLearning returns a compact, actionable lesson for a given failure category.
func failureLearning(tool string, cat FailureCategory, output string) string {
	switch cat {
	case FailureTimeout:
		return "use background=true with os_exec and monitor via os_proc; or narrow target/port range; or add --host-timeout flag"
	case FailureRateLimit:
		return "wait for the rate-limit window to reset before retrying; use a different provider or reduce request rate"
	case FailurePermission:
		return "operation requires elevated privileges; try a different approach that does not need root"
	case FailureScopeBlocked:
		return "target is outside the authorized scope; do not retry without updating the scope"
	case FailureNetworkError:
		return "network unreachable or connection refused; verify target reachability before retrying"
	case FailureInvalidArg:
		snip := output
		if len(snip) > 80 {
			snip = snip[:80]
		}
		return fmt.Sprintf("fix the invalid argument/flag before retrying: %s", snip)
	case FailureExploitFailed:
		return "try a different exploit module, payload, or target port; check service version matches module requirements"
	case FailureNoResult:
		return "no results returned; try a different tool, different target, or verify the target is reachable"
	case FailureToolError:
		return "tool not found or configuration error; check tool availability with os_env"
	default:
		return "investigate the error output and try a different approach"
	}
}
