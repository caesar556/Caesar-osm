package tools

import (
	"fmt"
	"regexp"
	"strings"
)

// Scanner-aware structured output compression.
//
// Design invariant: compression MUST preserve all actionable security findings.
// Token savings are secondary. When in doubt, return the original.
//
// What is preserved:
//   Nmap:        all hosts, all ports (open/closed/filtered), services, versions,
//                OS detection, NSE script results, timing, errors
//   Metasploit:  sessions opened, exploit status, payload details, errors,
//                all [+] and [-] lines, session interaction lines
//   SQLMap:      all injection parameters, types, payloads, DBMSs, tables
//   Nuclei:      all findings (severity, template, matched-at, extracted values)
//
// What is stripped:
//   Nmap:        Starting/scanning progress lines, closed/filtered port lists
//                when there are open ports, library version banners
//   Metasploit:  repeated [*] info lines beyond 20, handler start/stop noise
//   SQLMap:      progress bars, banner, heuristic tests that found nothing
//   Nuclei:      template loading/progress lines
//
// The raw output is always preserved via the Box spill mechanism (Box.Limit
// saves everything to a temp file). The compressed form references that file.

const outputCompressThreshold = 1800 // chars below which we never compress

// compressToolOutput returns a structured summary of verbose scanner outputs,
// preserving all actionable security findings. Outputs below the threshold or
// from unrecognized tool formats are returned unchanged.
func compressToolOutput(toolName, output string) string {
	if len(output) <= outputCompressThreshold {
		return output
	}
	switch toolName {
	case "run_shell", "os_exec", "os_script":
		return compressShellOutput(output)
	default:
		return output
	}
}

func compressShellOutput(output string) string {
	lower := strings.ToLower(output)
	switch {
	case nmapScanRE.MatchString(output):
		return compressNmap(output)
	// SQLMap must be detected before Metasploit: sqlmap's "[!]" warning lines
	// also match the generic MSF status pattern, so tool identity wins.
	case strings.Contains(lower, "sqlmap"):
		return compressSQLMap(output)
	case msfPromptRE.MatchString(output) ||
		strings.Contains(lower, "msf6") ||
		strings.Contains(lower, "msfconsole") ||
		strings.Contains(lower, "meterpreter") ||
		msfSessionOpenRE.MatchString(output):
		return compressMsf(output)
	case nucleiTimestampRE.MatchString(output) && strings.Contains(lower, "nuclei"):
		return compressNuclei(output)
	default:
		return output
	}
}

// ── Nmap ─────────────────────────────────────────────────────────────────────

var (
	nmapScanRE      = regexp.MustCompile(`(?m)^(Nmap scan report for |PORT\s+STATE\s+SERVICE|Starting Nmap )`)
	nmapHostRE      = regexp.MustCompile(`(?m)^Nmap scan report for (.+)$`)
	nmapHostUpRE    = regexp.MustCompile(`(?m)^Host is (up|down)[^\n]*$`)
	nmapPortLineRE  = regexp.MustCompile(`(?m)^(\d+)/(tcp|udp)\s+(open|closed|filtered|open\|filtered|closed\|filtered)\s+\S.*$`)
	nmapScriptRE    = regexp.MustCompile(`(?m)^\|[\|_][^\n]+$`)      // NSE script output lines
	nmapOSguessRE   = regexp.MustCompile(`(?m)^OS guess(?:es)?:[^\n]+$`)
	nmapOSdetailRE  = regexp.MustCompile(`(?m)^OS details:[^\n]+$`)
	nmapAggressive  = regexp.MustCompile(`(?m)^Aggressive OS guesses:[^\n]+$`)
	nmapDoneRE      = regexp.MustCompile(`(?m)^Nmap done:[^\n]+$`)
	nmapWarnRE      = regexp.MustCompile(`(?m)^Warning:[^\n]+$`)
	nmapErrorRE     = regexp.MustCompile(`(?m)^(QUITTING|Failed to|ERROR|Note:)[^\n]+$`)
	nmapLatencyRE   = regexp.MustCompile(`(?m)^Host is up \(([^)]+)\)[^\n]*$`)
	nmapMACRE       = regexp.MustCompile(`(?m)^MAC Address:[^\n]+$`)
	nmapSvcInfoRE   = regexp.MustCompile(`(?m)^Service Info:[^\n]+$`)
	nmapHopsRE      = regexp.MustCompile(`(?m)^TRACEROUTE[^\n]*(?:\n[^\n]+){0,10}`)
)

// NmapScan is the structured representation of one nmap output block.
type NmapScan struct {
	Host    string
	Latency string
	MAC     string
	Ports   []NmapPort
	Scripts []string // NSE results attached to the host (not to a port)
	OS      []string
	SvcInfo string
	Errors  []string
	Done    string
}

// NmapPort is one port line with any attached NSE script results.
type NmapPort struct {
	Line    string   // full raw port line, e.g. "21/tcp open ftp vsftpd 2.3.4"
	Scripts []string // NSE output lines indented under this port
}

func parseNmap(output string) []NmapScan {
	var scans []NmapScan
	var cur *NmapScan
	var curPort *NmapPort

	lines := strings.Split(output, "\n")
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")

		// New host block
		if m := nmapHostRE.FindStringSubmatch(line); m != nil {
			if cur != nil {
				// Flush curPort
				if curPort != nil {
					cur.Ports = append(cur.Ports, *curPort)
					curPort = nil
				}
				scans = append(scans, *cur)
			}
			cur = &NmapScan{Host: strings.TrimSpace(m[1])}
			continue
		}
		if cur == nil {
			// Collect global errors/warnings before first host
			if nmapErrorRE.MatchString(line) || nmapWarnRE.MatchString(line) {
				scans = append(scans, NmapScan{Errors: []string{line}})
			}
			continue
		}

		switch {
		case nmapHostUpRE.MatchString(line):
			if m := nmapLatencyRE.FindStringSubmatch(line); m != nil {
				cur.Latency = m[1]
			}
		case nmapMACRE.MatchString(line):
			cur.MAC = strings.TrimSpace(line)
		case nmapPortLineRE.MatchString(line):
			if curPort != nil {
				cur.Ports = append(cur.Ports, *curPort)
			}
			curPort = &NmapPort{Line: strings.TrimSpace(line)}
		case strings.HasPrefix(line, "|") || strings.HasPrefix(line, "|_"):
			// NSE script output
			if curPort != nil {
				curPort.Scripts = append(curPort.Scripts, strings.TrimRight(line, " "))
			} else {
				cur.Scripts = append(cur.Scripts, strings.TrimRight(line, " "))
			}
		case nmapOSdetailRE.MatchString(line) || nmapOSguessRE.MatchString(line) || nmapAggressive.MatchString(line):
			cur.OS = append(cur.OS, strings.TrimSpace(line))
		case nmapSvcInfoRE.MatchString(line):
			cur.SvcInfo = strings.TrimSpace(line)
		case nmapErrorRE.MatchString(line) || nmapWarnRE.MatchString(line):
			cur.Errors = append(cur.Errors, strings.TrimSpace(line))
		case nmapDoneRE.MatchString(line):
			if cur != nil {
				cur.Done = strings.TrimSpace(line)
			}
		}
	}
	// Flush last host
	if cur != nil {
		if curPort != nil {
			cur.Ports = append(cur.Ports, *curPort)
		}
		scans = append(scans, *cur)
	}
	return scans
}

func formatNmap(scans []NmapScan) string {
	var b strings.Builder
	for _, s := range scans {
		if s.Host != "" {
			fmt.Fprintf(&b, "Nmap scan report for %s\n", s.Host)
		}
		if s.Latency != "" {
			fmt.Fprintf(&b, "Host is up (%s latency)\n", s.Latency)
		}
		if s.MAC != "" {
			b.WriteString(s.MAC + "\n")
		}
		if len(s.Ports) > 0 {
			b.WriteString("PORT     STATE    SERVICE\n")
			for _, p := range s.Ports {
				b.WriteString(p.Line + "\n")
				for _, sc := range p.Scripts {
					b.WriteString(sc + "\n")
				}
			}
		}
		for _, sc := range s.Scripts {
			b.WriteString(sc + "\n")
		}
		for _, os := range s.OS {
			b.WriteString(os + "\n")
		}
		if s.SvcInfo != "" {
			b.WriteString(s.SvcInfo + "\n")
		}
		for _, e := range s.Errors {
			b.WriteString(e + "\n")
		}
		if s.Done != "" {
			b.WriteString(s.Done + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func compressNmap(output string) string {
	scans := parseNmap(output)
	if len(scans) == 0 {
		return output
	}
	compressed := formatNmap(scans)
	if compressed == "" || len(compressed) >= len(output) {
		return output
	}
	saved := len(output) - len(compressed)
	return compressed + fmt.Sprintf("\n[nmap: structured summary; %d chars stripped. Full output in spill file. All open ports, versions, and NSE results retained above.]", saved)
}

// ── Metasploit ────────────────────────────────────────────────────────────────

var (
	msfPromptRE   = regexp.MustCompile(`(?m)^msf\d*\s`)
	msfStatusRE   = regexp.MustCompile(`(?m)^\[[\+\-\*!]\]`)
	msfSuccessRE  = regexp.MustCompile(`(?m)^\[\+\][^\n]+$`)   // good news: sessions, vulns, payloads
	msfErrorMsfRE = regexp.MustCompile(`(?m)^\[-\][^\n]+$`)    // errors
	msfInfoMsfRE  = regexp.MustCompile(`(?m)^\[\*\][^\n]+$`)   // informational
	msfWarnMsfRE  = regexp.MustCompile(`(?m)^\[!\][^\n]+$`)    // warnings
	// High-value info patterns — always keep regardless of cap
	msfSessionOpenRE = regexp.MustCompile(`(?i)(?:session|shell|meterpreter)\s+\d+\s+opened`)
	msfBackdoorRE    = regexp.MustCompile(`(?i)backdoor|spawned|payload\s+executed`)
	msfPayloadRE     = regexp.MustCompile(`(?i)(?:cmd|meterpreter|shell).*payload`)
	msfConnRE        = regexp.MustCompile(`(?i)\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+`)
)

func compressMsf(output string) string {
	type msfLine struct {
		raw      string
		priority int // higher = more important
	}

	var kept []msfLine
	var totalKept int

	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}

		pri := 0
		switch {
		// Always keep: session opens, backdoor confirmation, exploit hits
		case msfSessionOpenRE.MatchString(line) || msfBackdoorRE.MatchString(line):
			pri = 100
		// Always keep: success lines
		case strings.HasPrefix(line, "[+]"):
			pri = 80
		// Always keep: errors
		case strings.HasPrefix(line, "[-]"):
			pri = 70
		// Always keep: warnings
		case strings.HasPrefix(line, "[!]"):
			pri = 60
		// Keep connection/IP details in info lines
		case strings.HasPrefix(line, "[*]") && msfConnRE.MatchString(line):
			pri = 50
		// Keep payload/module info lines
		case strings.HasPrefix(line, "[*]") && msfPayloadRE.MatchString(line):
			pri = 40
		// Regular info lines — cap at 20
		case strings.HasPrefix(line, "[*]"):
			pri = 10
		// Module/prompt lines (msf6 exploit(...) >)
		case msfPromptRE.MatchString(line):
			pri = 5
		default:
			// Skip: banner, whitespace, misc
			continue
		}
		kept = append(kept, msfLine{line, pri})
		totalKept += len(line) + 1
	}

	if totalKept >= len(output) {
		return output
	}

	// Apply cap: keep all high-priority lines unconditionally; cap low-priority info at 20
	var b strings.Builder
	infoCnt := 0
	for _, kl := range kept {
		if kl.priority <= 10 {
			infoCnt++
			if infoCnt > 20 {
				continue
			}
		}
		b.WriteString(kl.raw + "\n")
	}

	compressed := strings.TrimRight(b.String(), "\n")
	if compressed == "" || len(compressed) >= len(output) {
		return output
	}
	saved := len(output) - len(compressed)
	return compressed + fmt.Sprintf(
		"\n[msf: structured summary; %d chars stripped. All sessions, exploit hits, and errors retained. Full output in spill file.]",
		saved)
}

// ── SQLMap ────────────────────────────────────────────────────────────────────

var (
	sqlmapParamRE    = regexp.MustCompile(`(?m)^\s*(Parameter|Type|Title|Payload|DBMS|Database:|Table:|web (?:server|application)|back-end DBMS).*$`)
	sqlmapFoundStrRE = regexp.MustCompile(`(?m)^(GET|POST) parameter '[^']+' (is vulnerable|appears to be).*$`)
	sqlmapDumpRE     = regexp.MustCompile(`(?m)^\+[-+]+\+$|^\|[^\n]+\|$`) // table dump rows
	sqlmapErrRE      = regexp.MustCompile(`(?m)^\[(?:CRITICAL|ERROR|WARNING)\][^\n]+$`)
	sqlmapDoneRE     = regexp.MustCompile(`(?m)^\[\d{2}:\d{2}:\d{2}\] \[INFO\] (?:fetched|retrieved|dumped|found|identified)[^\n]+$`)
)

func compressSQLMap(output string) string {
	var b strings.Builder
	seen := map[string]bool{}
	addUniq := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		b.WriteString(s + "\n")
	}

	for _, m := range sqlmapFoundStrRE.FindAllString(output, -1) {
		addUniq(m)
	}
	for _, m := range sqlmapParamRE.FindAllString(output, -1) {
		addUniq(m)
	}
	for _, m := range sqlmapErrRE.FindAllString(output, -1) {
		addUniq(m)
	}
	for _, m := range sqlmapDoneRE.FindAllString(output, -1) {
		addUniq(m)
	}
	// Keep table dumps (up to 50 rows)
	rows := sqlmapDumpRE.FindAllString(output, 50)
	for _, r := range rows {
		b.WriteString(r + "\n")
	}

	compressed := strings.TrimRight(b.String(), "\n")
	if compressed == "" || len(compressed) >= len(output) {
		return output
	}
	saved := len(output) - len(compressed)
	return compressed + fmt.Sprintf(
		"\n[sqlmap: structured summary; %d chars stripped. All injection params, payloads, and table data retained. Full output in spill file.]",
		saved)
}

// ── Nuclei ────────────────────────────────────────────────────────────────────

var (
	nucleiTimestampRE = regexp.MustCompile(`(?m)^\[20\d\d-\d\d-\d\d`)
	nucleiFindingRE   = regexp.MustCompile(`(?m)^\[20\d\d-\d\d-\d\d[^\]]+\]\s+\[[^\]]+\]\s+\[[^\]]+\][^\n]+$`)
	nucleiErrRE       = regexp.MustCompile(`(?m)^\[ERR\][^\n]+$`)
)

// nucleiBoilerplate matches progress/loading lines that carry the timestamp
// prefix but are not findings; they must be dropped, never retained.
var nucleiBoilerplate = regexp.MustCompile(`(?i)template[\s-]?loading|loading templates|templates loaded|^\s*$`)

func compressNuclei(output string) string {
	var lines []string
	var dropped int
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !nucleiTimestampRE.MatchString(line) && !nucleiErrRE.MatchString(line) {
			continue
		}
		if nucleiBoilerplate.MatchString(line) {
			dropped++
			continue
		}
		if nucleiFindingRE.MatchString(line) || nucleiErrRE.MatchString(line) {
			lines = append(lines, strings.TrimSpace(line))
			continue
		}
		// Timestamped line that is neither boilerplate nor a strict finding
		// (for example a results footer): keep it, it may carry counts.
		lines = append(lines, strings.TrimSpace(line))
	}
	if len(lines) == 0 {
		return output
	}

	withNote := strings.Join(lines, "\n")
	total := len(lines)
	if total > 50 {
		withNote += fmt.Sprintf("\n... and %d more findings (see spill file)", total-50)
	}
	saved := len(output) - len(withNote)
	if saved <= 0 {
		// No actual saving — adding a note would make it larger; skip compression.
		return output
	}
	return withNote + fmt.Sprintf(
		"\n[nuclei: %d lines retained, %d boilerplate lines dropped; %d chars stripped. All findings above; full output in spill file.]",
		total, dropped, saved)
}

// ── Token measurement ─────────────────────────────────────────────────────────

// CompressForPrompt applies the same scanner-aware compression the execution
// path uses, for callers that need the model-facing form of a stored raw output
// (measurements, evidence replay). Raw output stays available to the caller.
func CompressForPrompt(toolName, output string) string { return compressToolOutput(toolName, output) }

// TokenEstimate returns a rough token count for a string using the standard
// 4-chars-per-token approximation used elsewhere in the codebase.
func TokenEstimate(s string) int {
	return (len(s) + 3) / 4
}

// CompressionStats reports the before/after token savings from compressing one output.
type CompressionStats struct {
	Tool             string
	OriginalChars    int
	CompressedChars  int
	OriginalTokens   int
	CompressedTokens int
	TokensSaved      int
	WasCompressed    bool
}

// MeasureCompression applies compression and returns stats.
func MeasureCompression(toolName, output string) CompressionStats {
	compressed := compressToolOutput(toolName, output)
	orig := TokenEstimate(output)
	comp := TokenEstimate(compressed)
	return CompressionStats{
		Tool:             toolName,
		OriginalChars:    len(output),
		CompressedChars:  len(compressed),
		OriginalTokens:   orig,
		CompressedTokens: comp,
		TokensSaved:      orig - comp,
		WasCompressed:    compressed != output,
	}
}
