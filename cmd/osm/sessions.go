package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"caesar-osm/modules/audit"
	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/execution"
	"caesar-osm/modules/scope"
)

// SessionSummary summarizes a persisted investigation session from Blackboard state.json.
type SessionSummary struct {
	ID                 string
	Dir                string
	StatePath          string
	Scope              string
	Assets             []string
	Status             string
	Attempt            int
	Steps              int
	Execs              int
	FindingsOK         int
	FindingsTotal      int
	PendingDestructive *blackboard.PendingDestructive
	Updated            time.Time
}

// DefaultRunsDir returns ~/.osm/runs.
func DefaultRunsDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".osm", "runs"), nil
}

// ListSessions scans runsDir and loads each valid Blackboard state.json.
func ListSessions(runsDir string) ([]SessionSummary, error) {
	entries, err := os.ReadDir(runsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []SessionSummary
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(runsDir, e.Name())
		sp := filepath.Join(dir, "state.json")
		st, err := blackboard.Load(sp)
		if err != nil {
			continue
		}
		snap := st.Snapshot()
		okCount := 0
		for _, f := range snap.Findings {
			if f.OK {
				okCount++
			}
		}
		info, _ := os.Stat(sp)
		var mod time.Time
		if info != nil {
			mod = info.ModTime()
		}
		out = append(out, SessionSummary{
			ID:                 e.Name(),
			Dir:                dir,
			StatePath:          sp,
			Scope:              snap.Scope,
			Assets:             snap.Assets,
			Status:             snap.Status,
			Attempt:            snap.Attempt,
			Steps:              snap.Steps,
			Execs:              len(snap.Execs),
			FindingsOK:         okCount,
			FindingsTotal:      len(snap.Findings),
			PendingDestructive: snap.PendingDestructive,
			Updated:            mod,
		})
	}
	slices.SortFunc(out, func(a, b SessionSummary) int {
		if a.Updated.After(b.Updated) {
			return -1
		}
		if b.Updated.After(a.Updated) {
			return 1
		}
		return strings.Compare(b.ID, a.ID)
	})
	return out, nil
}

// CreateSession validates scope, creates a run directory, and initializes Blackboard + AuditLog.
func CreateSession(
	runsDir, task, scopeStr string, assets []string,
) (id, dir string, st *blackboard.State, al *audit.Log, pol *scope.Policy, err error) {
	if scopeStr == "" {
		// File-only / offline mode: no network scope. All network tools are blocked; local shell runs freely.
		pol = scope.NewPolicy(scope.Scope{}, scope.SourceInvestigation)
	} else {
		pol, err = scope.ParsePolicy(scopeStr, scope.SourceInvestigation)
		if err != nil {
			return "", "", nil, nil, nil, fmt.Errorf("invalid scope %q: %w", scopeStr, err)
		}
	}
	id = time.Now().Format("20060102-150405")
	dir = filepath.Join(runsDir, id)
	for i := 1; ; i++ {
		if _, statErr := os.Stat(dir); os.IsNotExist(statErr) {
			break
		}
		id = fmt.Sprintf("%s-%d", time.Now().Format("20060102-150405"), i)
		dir = filepath.Join(runsDir, id)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", nil, nil, nil, err
	}
	sp := filepath.Join(dir, "state.json")
	st = blackboard.New(sp, task, pol.Scope().String(), assets)
	if err := st.Save(); err != nil {
		return "", "", nil, nil, nil, err
	}
	al, err = audit.Open(filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "kill"))
	if err != nil {
		return "", "", nil, nil, nil, err
	}
	return id, dir, st, al, pol, nil
}

// OpenSession loads an existing Blackboard state.json and opens its AuditLog and scope.Policy.
func OpenSession(
	runsDir, idOrPath string,
) (id, dir string, st *blackboard.State, al *audit.Log, pol *scope.Policy, err error) {
	sp := idOrPath
	if !strings.HasSuffix(sp, ".json") {
		dir = filepath.Join(runsDir, idOrPath)
		sp = filepath.Join(dir, "state.json")
	} else {
		dir = filepath.Dir(sp)
	}
	id = filepath.Base(dir)
	journalPath := filepath.Join(dir, "execution-journal.jsonl")
	unfinished, journalErr := execution.UnfinishedJobs(journalPath)
	if journalErr != nil && !os.IsNotExist(journalErr) {
		return "", "", nil, nil, nil, fmt.Errorf("session %s has an invalid execution journal: %w", id, journalErr)
	}
	st, err = blackboard.Load(sp)
	if err != nil {
		return "", "", nil, nil, nil, err
	}
	pol, err = scope.ParsePolicy(st.Scope(), scope.SourceInvestigation)
	if err != nil {
		return "", "", nil, nil, nil, fmt.Errorf("session %s has invalid scope %q: %w", id, st.Scope(), err)
	}
	al, err = audit.Open(filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "kill"))
	if err != nil {
		return "", "", nil, nil, nil, err
	}
	if len(unfinished) > 0 {
		newReconciliations := 0
		for _, job := range unfinished {
			reason := "interrupted_execution: result unknown; inspect process state before retry"
			input := "execution job " + job.JobID
			reconciled := false
			for _, previous := range st.Failed() {
				if previous.Input == input && previous.Reason == reason {
					reconciled = true
					break
				}
			}
			if reconciled {
				continue
			}
			st.Block(input, reason)
			if err := al.Write("resume_reconciliation", map[string]any{
				"job_id": job.JobID, "tool": job.Tool, "worker": job.Worker,
				"previous_state": job.State, "decision": "interrupted_result_unknown",
				"reason": reason,
			}); err != nil {
				_ = al.Close()
				return "", "", nil, nil, nil, fmt.Errorf("record interrupted job reconciliation: %w", err)
			}
			newReconciliations++
		}
		if newReconciliations > 0 {
			st.SetStatus("incomplete")
			if err := st.Save(); err != nil {
				_ = al.Close()
				return "", "", nil, nil, nil, fmt.Errorf("persist interrupted job reconciliation: %w", err)
			}
		}
	}
	return id, dir, st, al, pol, nil
}

var (
	urlTokenRE    = regexp.MustCompile(`https?://[^\s"'<>()]+`)
	cidrTokenRE   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	ipTokenRE     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	domainTokenRE = regexp.MustCompile(`\b(?:\*\.)?(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b`)
)

// ExtractTargetsFromPrompt extracts candidate hosts, IPs, CIDRs, and URLs from natural language.
func ExtractTargetsFromPrompt(prompt string) (scopeList string, assets []string) {
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.Trim(s, ".,;:!?\"'()[]{}")
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		assets = append(assets, s)
	}

	for _, u := range urlTokenRE.FindAllString(prompt, -1) {
		if parsed, err := url.Parse(u); err == nil && parsed.Hostname() != "" {
			add(parsed.Hostname())
		}
	}
	for _, c := range cidrTokenRE.FindAllString(prompt, -1) {
		if _, _, err := net.ParseCIDR(c); err == nil {
			add(c)
		}
	}
	for _, ip := range ipTokenRE.FindAllString(prompt, -1) {
		if net.ParseIP(ip) != nil {
			add(ip)
		}
	}
	for _, d := range domainTokenRE.FindAllString(prompt, -1) {
		// Ignore common file extensions mistaken for domains.
		lower := strings.ToLower(d)
		if isCommonNonTargetSuffix(lower) {
			continue
		}
		add(d)
	}
	return strings.Join(assets, ","), assets
}

// isCommonNonTargetSuffix filters tech/product names and file extensions that
// look like domains (e.g. "Next.js", "notes.md", "app.go").
func isCommonNonTargetSuffix(lower string) bool {
	for _, s := range []string{
		".json", ".md", ".go", ".sh", ".txt", ".py", ".js", ".jsx", ".ts", ".tsx",
		".css", ".html", ".htm", ".xml", ".yaml", ".yml", ".toml", ".pdf", ".zip",
		".tar", ".gz", ".exe", ".dll", ".so", ".env", ".conf", ".cfg", ".ini",
		".sql", ".jar", ".war", ".log", ".rb", ".c", ".h",
	} {
		if strings.HasSuffix(lower, s) {
			return true
		}
	}
	return false
}
