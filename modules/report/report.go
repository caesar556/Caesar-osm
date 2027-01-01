// Package report constructs verified vulnerability reports in Markdown, JSON, and SARIF 2.1.
// Every Finding must trace to an accepted Verdict from the evidence gate and a Ran=true
// execution on the blackboard; no Finding is ever constructed from raw model prose alone.
package report

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"caesar-osm/modules/blackboard"
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/secrets"
)

// Finding is one verified vulnerability. Multiple proofs of the same kind and endpoint
// shape are grouped into a single Finding.
type Finding struct {
	CorrelationID  string   `json:"correlation_id,omitempty"`
	Title          string   `json:"title"`
	Kind           string   `json:"kind"`
	CWE            string   `json:"cwe"`
	Severity       string   `json:"severity"` // CVSS-derived starting point
	Score          string   `json:"cvss_score"`
	Vector         string   `json:"cvss_vector"`
	Where          string   `json:"where"` // method and normalized path
	URLs           []string `json:"urls"`
	Steps          []string `json:"steps"`
	Impact         string   `json:"impact"`
	Fix            string   `json:"fix"`
	Claims         []string `json:"claims"`
	Proof          string   `json:"proof"` // blackboard Exec.ID that proved it
	Evidence       string   `json:"evidence"`
	ReviewerStatus string   `json:"reviewer_status,omitempty"` // "concurred" | "unreviewed" | "disagreed"
	ReviewerNote   string   `json:"reviewer_note,omitempty"`
}

// AttackSurfaceSummary summarizes the engagement's discovered surface.
type AttackSurfaceSummary struct {
	Assets    int `json:"assets"`
	Endpoints int `json:"endpoints"`
	Findings  int `json:"findings"`
}

// Report is the complete structured engagement report (19-REPORTING-SYSTEM.md).
type Report struct {
	StateSchemaVersion  int                  `json:"state_schema_version"`
	ExecutiveSummary    string               `json:"executive_summary"`
	Scope               string               `json:"scope"`
	Methodology         string               `json:"methodology"`
	AttackSurface       AttackSurfaceSummary `json:"attack_surface"`
	Findings            []Finding            `json:"findings"`
	ExploitationResults []ExploitationResult `json:"exploitation_results,omitempty"`
	Limitations            string                 `json:"limitations"` // required section
	ResearchRefs           []ResearchRecord       `json:"research_refs,omitempty"`
	UnverifiedObservations []string               `json:"unverified_observations,omitempty"`
	UnresolvedHypotheses   []UnresolvedHypothesis `json:"unresolved_hypotheses,omitempty"`
	Timeline               []TimelineEntry        `json:"timeline,omitempty"`
	Environment            *EnvironmentInfo       `json:"environment,omitempty"`
}

// ExploitationResult records one independently executed path for an evidence-gated finding.
// Status is one of SUCCESS, FAILED, NOT_APPLICABLE, or BLOCKED.
type ExploitationResult struct {
	Finding string `json:"finding"`
	Path    string `json:"path"`
	Status  string `json:"status"`
	Module  string `json:"module,omitempty"`
	Command string `json:"command,omitempty"`
	Source  string `json:"source,omitempty"`
	Output  string `json:"output,omitempty"`
	Effect  string `json:"effect,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// ReportOptions supplies optional metadata when building a full Report from blackboard state.
type ReportOptions struct {
	ExecutiveSummary    string
	Methodology         string
	Endpoints           int
	Limitations         []string
	ResearchRefs        []ResearchRecord
	ReviewerStatus         map[string]string // keyed by Proof ExecID or Claim
	ExploitationResults    []ExploitationResult
	UnverifiedObservations []string
	UnresolvedHypotheses   []UnresolvedHypothesis
	Timeline               []TimelineEntry
	Environment            *EnvironmentInfo
}

type kind struct {
	id, cwe, score, vector string
	re                     *regexp.Regexp
	requiredFields         []string
	evidenceFields         []string
	title, impact, fix     string
	steps                  []string
}

const ownerCheck = "On the server, compare the object's owner with the logged-in user before answering, for every method on this address, and answer 404 or 403 otherwise. Ids that are hard to guess are no replacement."

var kinds = []kind{
	{
		id: "flag-capture", cwe: "CWE-200", score: "7.5", vector: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		re:             regexp.MustCompile(`(?i)^(?P<prefix>[A-Za-z0-9_]{1,20})\{(?P<value>[^\s{}]{3,100})\}$`),
		requiredFields: []string{"prefix", "value"},
		title:          "CTF flag captured: $prefix{$value}",
		impact:         "The challenge's secret flag was recovered and verified against challenge-derived tool output.",
		fix:            "Not applicable for a CTF engagement; the capture documents the challenge's secret.",
		steps: []string{
			"Analyze the challenge artifacts with the local toolchain.",
			"Derive or capture the flag through a challenge-driven execution.",
			"The evidence gate verified the printed flag literal against recorded tool output.",
		},
	},
	{
		id: "rce", cwe: "CWE-78", score: "9.8", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		re:             regexp.MustCompile(`(?i)\b(?P<vuln>vsftpd\s*2\.3\.4\s*backdoor|remote\s*code\s*execution|rce|command\s*injection|os\s*command\s*injection|distcc|samba[^\n]*?usermap|unrealircd[^\n]*?backdoor)\b`),
		requiredFields: []string{"vuln"},
		title:          "Remote Code Execution: $vuln",
		impact:         "An unauthenticated remote attacker can execute arbitrary commands as root on the target system.",
		fix:            "Upgrade or remove the vulnerable service. Apply vendor patches and restrict network access to this port.",
		steps: []string{
			"Identify the vulnerable service: $vuln.",
			"Send the exploit payload to the service's listening port.",
			"Commands execute on the remote host as the service user (often root).",
		},
	},
	{
		id: "open-port", cwe: "CWE-200", score: "5.3", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		re:             regexp.MustCompile(`(?i)^port\s+(?P<port>\d+)`),
		requiredFields: []string{"port"},
		title:          "Exposed Network Service on Port $port",
		impact:         "The service on this port is reachable from the network and may expose attack surface.",
		fix:            "Restrict access to this port using firewall rules. Ensure the service is patched and hardened.",
		steps: []string{
			"Connect to the target on port $port.",
			"Identify the service and version.",
			"Check for known vulnerabilities in the identified service.",
		},
	},
	{
		id: "idor-read", cwe: "CWE-639", score: "6.5", vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		re:             regexp.MustCompile(`^IDOR: (?P<who>\S+) can read (?P<whose>\S+)'s private data at (?P<method>GET) (?P<url>\S+)`),
		requiredFields: []string{"who", "whose", "method", "url"},
		title:          "IDOR: any logged-in user can read another user's private data at $where",
		impact:         "Any user with an ordinary account can read other users' private data by asking for their objects.",
		fix:            ownerCheck,
		steps: []string{
			"Log in as two ordinary users, $who and $whose.",
			"As $who, request an address that belongs to $whose:\n\n   curl -i -H '<$who's login header>' '$url'",
			"The answer holds $whose's private data. Without a login the same request doesn't.",
		},
	},
	{
		id: "missing-login-read", cwe: "CWE-306", score: "7.5", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		re:             regexp.MustCompile(`^Missing login check: anyone can read (?P<whose>\S+)'s private data at (?P<method>GET) (?P<url>\S+)`),
		requiredFields: []string{"whose", "method", "url"},
		title:          "Missing login check: anyone can read users' private data at $where",
		impact:         "Anyone on the internet, without an account, can read users' private data.",
		fix:            "Require a login on this address, and then: " + ownerCheck,
		steps: []string{
			"Without any login, request:\n\n   curl -i '$url'",
			"The answer holds $whose's private data.",
		},
	},
	{
		id: "idor-write", cwe: "CWE-639", score: "6.5", vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
		re:             regexp.MustCompile(`^IDOR: (?P<who>\S+) can change (?P<whose>\S+)'s (?P<field>\S+) with (?P<method>\S+) (?P<url>[^\s]+?)\.?(?:\s|$)`),
		requiredFields: []string{"who", "whose", "field", "method", "url"},
		title:          "IDOR: any logged-in user can change another user's data with $where",
		impact:         "Any user with an ordinary account can change other users' data. osm changed one harmless field ($field); the other fields of this request may be open too.",
		fix:            ownerCheck,
		steps: []string{
			"Log in as two ordinary users, $who and $whose.",
			"As $who, send this with a new value in place of {{osm}}:\n\n   $request",
			"As $whose, look at the object: $field has the new value.",
		},
	},
	{
		id: "missing-login-write", cwe: "CWE-306", score: "7.5", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
		re:             regexp.MustCompile(`^Missing login check: anyone can change (?P<whose>\S+)'s (?P<field>\S+) with (?P<method>\S+) (?P<url>[^\s]+?)\.?(?:\s|$)`),
		requiredFields: []string{"whose", "field", "method", "url"},
		title:          "Missing login check: anyone can change users' data with $where",
		impact:         "Anyone on the internet, without an account, can change users' data. osm changed one harmless field ($field).",
		fix:            "Require a login on this address, and then: " + ownerCheck,
		steps: []string{
			"Without any login, send this with a new value in place of {{osm}}:\n\n   $request",
			"As $whose, look at the object: $field has the new value.",
		},
	},
	{
		id: "xss-reflected", cwe: "CWE-79", score: "6.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		re:             regexp.MustCompile(`^XSS: .* opens (?P<method>GET) (?P<url>\S+)`),
		requiredFields: []string{"method", "url"},
		title:          "Reflected XSS at $where",
		impact:         "Someone who opens a prepared link runs the attacker's script on this site: it can read the page and act as that user.",
		fix:            "Escape the value for the place it is put in (HTML, attribute, script, URL). Add a Content-Security-Policy without unsafe-inline as a second line.",
		steps: []string{
			"Open this in a browser, with a script such as alert(document.domain) in place of %7B%7Bosm%7D%7D or {{osm}}:\n\n   $url",
			"The script runs on the site's own origin.",
		},
	},
	{
		id: "xss-stored", cwe: "CWE-79", score: "5.4", vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
		re:             regexp.MustCompile(`^Stored XSS: a script (?P<who>\S+) puts in (?P<method>\S+) (?P<url>\S+) runs for (?P<whose>\S+) at GET (?P<view>\S+)`),
		requiredFields: []string{"who", "method", "url", "whose", "view"},
		title:          "Stored XSS through $where",
		impact:         "A script that one user stores runs for others who open the page: it can read what they see and act as them.",
		fix:            "Escape the stored value for the place it is shown in (HTML, attribute, script, URL). Add a Content-Security-Policy without unsafe-inline as a second line.",
		steps: []string{
			"As $who, send this with a script such as alert(document.domain) in place of {{osm}}:\n\n   $request",
			"As $whose, open $view in a browser: the script runs on the site's own origin.",
		},
	},
	{
		id: "server-side-request", cwe: "CWE-918", score: "5.0", vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N",
		re:             regexp.MustCompile(`^Server-side request: (?P<who>\S+) makes the target's server fetch an address of their choice with (?P<method>\S+) (?P<url>\S+)`),
		requiredFields: []string{"who", "method", "url"},
		title:          "Server-side request forgery (SSRF) with $where",
		impact:         "The server sends requests to any address a user names. What that gives depends on what this server can reach, such as internal services or cloud metadata; osm didn't try those.",
		fix:            "Fetch only from an allowlist of hosts. Resolve the name once, refuse private, loopback and link-local addresses, and don't follow redirects to them.",
		steps: []string{
			"Start a listener the target can reach.",
			"As $who, send this with the listener's address in place of {{osm}}:\n\n   $request",
			"The listener gets a request from the target's server.",
		},
	},
}

// KindTemplates returns the evidence-gate KindTemplates for all built-in report kinds.
func KindTemplates() []evidence.KindTemplate {
	out := make([]evidence.KindTemplate, 0, len(kinds))
	for _, k := range kinds {
		out = append(out, evidence.KindTemplate{
			ID:             k.id,
			RequiredFields: slices.Clone(k.requiredFields),
			EvidenceFields: slices.Clone(k.evidenceFields),
		})
	}
	return out
}

// LookupKindTemplate returns the KindTemplate for a built-in report kind ID.
func LookupKindTemplate(id string) (evidence.KindTemplate, bool) {
	for _, k := range kinds {
		if k.id == id {
			return evidence.KindTemplate{
				ID:             k.id,
				RequiredFields: slices.Clone(k.requiredFields),
				EvidenceFields: slices.Clone(k.evidenceFields),
			}, true
		}
	}
	return evidence.KindTemplate{}, false
}

var (
	idRE  = regexp.MustCompile(`/(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-f]{24})(/|$|\?)`)
	argRE = regexp.MustCompile(`=(\d+)(&|$)`)
)

func shape(raw string) string {
	if _, rest, ok := strings.Cut(raw, "://"); ok {
		_, path, _ := strings.Cut(rest, "/")
		raw = "/" + path
	}
	for i := 0; i < 2; i++ {
		raw = idRE.ReplaceAllString(raw, "/{id}$2")
	}
	return argRE.ReplaceAllString(raw, "={id}$2")
}

func severity(score string) string {
	switch {
	case score >= "9.0":
		return "critical"
	case score >= "7.0":
		return "high"
	case score >= "4.0":
		return "medium"
	}
	return "low"
}

// From constructs verified Findings from blackboard state.
// Every Finding must trace to an accepted Verdict and a Ran=true Exec, and pass
// evidence.Verify against its KindTemplate.
func From(st *blackboard.State) []Finding {
	if st == nil {
		return nil
	}
	execs := map[string]blackboard.Exec{}
	for _, e := range st.Execs() {
		execs[e.ID] = e
	}
	obs := st.Obs()
	var out []Finding
	for _, v := range st.Findings() {
		if !v.OK || v.ExecID == "" {
			continue
		}
		e, ok := execs[v.ExecID]
		if !ok || !e.Ran {
			continue
		}
		for _, k := range kinds {
			m := k.re.FindStringSubmatch(v.Claim)
			if m == nil {
				continue
			}
			val := map[string]string{}
			for i, n := range k.re.SubexpNames() {
				if n != "" {
					val[n] = m[i]
				}
			}
			claim := evidence.Claim{
				Kind:      k.id,
				Statement: v.Claim,
				Target:    e.Target,
				Scope:     e.Scope,
				Fields:    val,
				ExecIDs:   []string{v.ExecID},
			}
			tmpl := evidence.KindTemplate{
				ID:             k.id,
				RequiredFields: k.requiredFields,
				EvidenceFields: k.evidenceFields,
			}
			if gv := evidence.Verify(claim, obs, tmpl); !gv.OK {
				continue
			}
			reviewerStatus := "unreviewed"
			if v.Status == "reviewer_concurred" {
				reviewerStatus = "concurred"
			}
			addFinding(&out, k, val, v.Claim, v.ExecID, e, reviewerStatus, v.CorrelationID)
			break
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return strings.Compare(b.Score, a.Score) })
	return out
}

// FromClaims evaluates structured Claims through evidence.Verify and constructs
// Findings only for claims that pass the Evidence Gate.
func FromClaims(claims []evidence.Claim, obs []evidence.Obs) ([]Finding, []evidence.Verdict) {
	obsByID := map[string]evidence.Obs{}
	for _, o := range obs {
		obsByID[o.ID] = o
	}
	var out []Finding
	verdicts := make([]evidence.Verdict, 0, len(claims))
	for _, c := range claims {
		var matched *kind
		for i := range kinds {
			if kinds[i].id == c.Kind {
				matched = &kinds[i]
				break
			}
		}
		if matched == nil {
			verdicts = append(verdicts, evidence.Verdict{
				Claim:  c.Statement,
				OK:     false,
				Status: "rejected",
				Reason: "unknown report kind: " + c.Kind,
			})
			continue
		}
		tmpl := evidence.KindTemplate{
			ID:             matched.id,
			RequiredFields: matched.requiredFields,
			EvidenceFields: matched.evidenceFields,
		}
		v := evidence.Verify(c, obs, tmpl)
		verdicts = append(verdicts, v)
		if !v.OK {
			continue
		}
		o := obsByID[v.ExecID]
		e := blackboard.Exec{ID: o.ID, Input: o.Input, Out: o.Out, Ran: !o.Blocked}
		addFinding(&out, *matched, c.Fields, c.Statement, v.ExecID, e, "unreviewed", "")
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return strings.Compare(b.Score, a.Score) })
	return out, verdicts
}

func findingScope(k kind, val map[string]string) (where, target string) {
	// Captured flags group per exact flag literal so each flag stays its own row.
	if val["prefix"] != "" && val["value"] != "" {
		return val["prefix"] + "{" + val["value"] + "}", ""
	}
	if val["url"] != "" {
		return val["method"] + " " + shape(val["url"]), val["url"]
	}
	// Non-HTTP kinds (ports, service RCE) have no URL or method: use the
	// captured identity so distinct ports/vulnerabilities stay separate.
	if val["port"] != "" {
		return "port " + val["port"], "port " + val["port"]
	}
	if vuln := strings.TrimSpace(strings.ToLower(val["vuln"])); vuln != "" {
		return vuln, vuln
	}
	return k.id, k.id
}

func addFinding(out *[]Finding, k kind, val map[string]string, claimText, execID string, e blackboard.Exec, reviewerStatus, correlationID string) {
	where, target := findingScope(k, val)
	if i := slices.IndexFunc(*out, func(f Finding) bool { return f.Kind == k.id && f.Where == where }); i >= 0 {
		(*out)[i].Claims = append((*out)[i].Claims, claimText)
		if target != "" && !slices.Contains((*out)[i].URLs, target) {
			(*out)[i].URLs = append((*out)[i].URLs, target)
		}
		if (*out)[i].CorrelationID == "" {
			(*out)[i].CorrelationID = correlationID
		}
		return
	}
	r := strings.NewReplacer(
		"$whose", val["whose"],
		"$who", val["who"],
		"$where", where,
		"$url", val["url"],
		"$view", val["view"],
		"$field", val["field"],
		"$port", val["port"],
		"$vuln", val["vuln"],
		"$prefix", val["prefix"],
		"$value", val["value"],
		"$request", request(val, e.Input),
	)
	urls := []string{}
	if target != "" {
		urls = append(urls, target)
	}
	f := Finding{
		CorrelationID:  correlationID,
		Title:          r.Replace(k.title),
		Kind:           k.id,
		CWE:            k.cwe,
		Severity:       severity(k.score),
		Score:          k.score,
		Vector:         k.vector,
		Where:          where,
		URLs:           urls,
		Impact:         r.Replace(k.impact),
		Fix:            k.fix,
		Claims:         []string{claimText},
		Proof:          execID,
		Evidence:       proofOf(e.Out, claimText),
		ReviewerStatus: reviewerStatus,
	}
	for _, s := range k.steps {
		f.Steps = append(f.Steps, r.Replace(s))
	}
	*out = append(*out, f)
}

// BuildReport constructs a full Report from blackboard state and options.
// Limitations is always populated (required by 19-REPORTING-SYSTEM.md).
func BuildReport(st *blackboard.State, opts ReportOptions) Report {
	fs := From(st)
	for i := range fs {
		if status, ok := opts.ReviewerStatus[fs[i].Proof]; ok && status != "" {
			fs[i].ReviewerStatus = status
		} else if len(fs[i].Claims) > 0 {
			if status, ok := opts.ReviewerStatus[fs[i].Claims[0]]; ok && status != "" {
				fs[i].ReviewerStatus = status
			}
		}
	}

	var scope string
	var assets int
	var status string
	endpoints := opts.Endpoints
	if st != nil {
		scope = st.Scope()
		assets = len(st.Assets())
		status = st.Status()
		if endpoints == 0 {
			seen := map[string]bool{}
			for _, node := range st.Graph().Assets {
				if node.Kind == "endpoint" && !seen[node.ID] {
					seen[node.ID] = true
					endpoints++
				}
			}
		}
	}

	lims := slices.Clone(opts.Limitations)
	if st != nil {
		humanReview := 0
		deferred := 0
		blocked := 0
		for _, candidate := range st.Hypotheses() {
			switch candidate.Status {
			case "needs_human_review":
				humanReview++
			case "deferred", "inconclusive", "exhausted":
				deferred++
			case "blocked":
				blocked++
			}
		}
		if humanReview > 0 {
			lims = append(lims, fmt.Sprintf("%d candidate(s) need human review", humanReview))
		}
		if deferred > 0 {
			lims = append(lims, fmt.Sprintf("%d candidate(s) remain deferred, inconclusive, or exhausted", deferred))
		}
		if blocked > 0 {
			lims = append(lims, fmt.Sprintf("%d candidate(s) were blocked", blocked))
		}
	}
	if status != "" && status != "solved" && status != "completed" {
		lims = append(lims, "Investigation ended with status: "+status)
	}
	unreviewed := 0
	for _, f := range fs {
		if f.ReviewerStatus == "" || f.ReviewerStatus == "unreviewed" {
			unreviewed++
		}
	}
	if unreviewed > 0 {
		lims = append(lims, fmt.Sprintf("%d finding(s) reached without independent reviewer concurrence", unreviewed))
	}
	limitationsText := "None recorded."
	if len(lims) > 0 {
		limitationsText = strings.Join(lims, "; ")
	}

	execSummary := opts.ExecutiveSummary
	if execSummary == "" {
		execSummary = fmt.Sprintf("Engagement completed with %d verified finding(s) across %d asset(s).", len(fs), assets)
	}
	methodology := opts.Methodology
	if methodology == "" {
		methodology = "Autonomous, scope-enforced, evidence-gated security investigation."
	}

	return Report{
		StateSchemaVersion: blackboard.CurrentSchemaVersion,
		ExecutiveSummary:   execSummary,
		Scope:              scope,
		Methodology:        methodology,
		AttackSurface: AttackSurfaceSummary{
			Assets:    assets,
			Endpoints: endpoints,
			Findings:  len(fs),
		},
		Findings:            fs,
		ExploitationResults:    slices.Clone(opts.ExploitationResults),
		Limitations:            limitationsText,
		ResearchRefs:           slices.Clone(opts.ResearchRefs),
		UnverifiedObservations: slices.Clone(opts.UnverifiedObservations),
		UnresolvedHypotheses:   slices.Clone(opts.UnresolvedHypotheses),
		Timeline:               slices.Clone(opts.Timeline),
		Environment:            opts.Environment,
	}
}

func request(val map[string]string, input string) string {
	q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	c := "curl -i -X " + val["method"]
	if who := val["who"]; who != "" && who != "anonymous" {
		c += " -H '<" + who + "'s login header>'"
	}
	_, body, _ := strings.Cut(input, "\n")
	body, _, _ = strings.Cut(body, "\n\nThis ")
	if body = strings.TrimSpace(body); body != "" {
		if strings.HasPrefix(body, "{") || strings.HasPrefix(body, "[") {
			c += " -H 'Content-Type: application/json'"
		} else if strings.HasPrefix(body, "<") {
			c += " -H 'Content-Type: application/xml'"
		}
		c += " --data-raw " + q(body)
	}
	return c + " " + q(val["url"])
}

func proofOf(out, claim string) string {
	_, rest, ok := strings.Cut(out, "PROVEN: "+claim+"\n")
	if !ok {
		return strings.TrimSpace(out)
	}
	for _, end := range []string{"\n[osm] ", "\nPROVEN: "} {
		rest, _, _ = strings.Cut(rest, end)
	}
	return strings.TrimSpace(rest)
}

// Write renders findings in the format named by file's extension: .json, .sarif, or Markdown.
func Write(file string, fs []Finding, version string) ([]byte, error) {
	switch strings.ToLower(filepath.Ext(file)) {
	case ".json":
		return json.MarshalIndent(fs, "", "  ")
	case ".sarif":
		return sarif(fs, version)
	}
	return []byte(markdown(fs)), nil
}

// WriteReport renders a full Report in .json, .sarif, or Markdown format.
func WriteReport(file string, rep Report, version string) ([]byte, error) {
	rep = sanitizeReport(rep)
	switch strings.ToLower(filepath.Ext(file)) {
	case ".json":
		return json.MarshalIndent(rep, "", "  ")
	case ".sarif":
		return sarif(rep.Findings, version)
	}
	var b strings.Builder
	b.WriteString("# Security Investigation Report\n\n")
	fmt.Fprintf(&b, "State schema version: %d\n\n", rep.StateSchemaVersion)
	fmt.Fprintf(&b, "## Executive Summary\n\n%s\n\n", rep.ExecutiveSummary)
	if rep.Scope != "" {
		fmt.Fprintf(&b, "## Scope\n\n`%s`\n\n", rep.Scope)
	}
	fmt.Fprintf(&b, "## Methodology\n\n%s\n\n", rep.Methodology)
	fmt.Fprintf(&b, "## Attack Surface\n\n- Assets: %d\n- Endpoints: %d\n- Verified Findings: %d\n\n",
		rep.AttackSurface.Assets, rep.AttackSurface.Endpoints, rep.AttackSurface.Findings)
	if len(rep.Findings) > 0 {
		b.WriteString("## Findings\n\n")
		b.WriteString(markdown(rep.Findings))
		b.WriteString("\n")
	}
	if len(rep.ExploitationResults) > 0 {
		b.WriteString("## Exploitation Results\n\n")
		for _, x := range rep.ExploitationResults {
			fmt.Fprintf(&b, "### %s — %s: %s\n\n", x.Finding, x.Path, x.Status)
			if x.Module != "" {
				fmt.Fprintf(&b, "**Module:** `%s`  \n", strings.ReplaceAll(x.Module, "`", "\\`"))
			}
			if x.Command != "" {
				fmt.Fprintf(&b, "**Command:** `%s`  \n", strings.ReplaceAll(x.Command, "`", "\\`"))
			}
			if x.Effect != "" {
				fmt.Fprintf(&b, "**Observed effect:** %s\n\n", x.Effect)
			}
			if x.Reason != "" {
				fmt.Fprintf(&b, "**Reason / limitation:** %s\n\n", x.Reason)
			}
			for _, item := range []struct{ label, content string }{{"Generated source", x.Source}, {"Execution output", x.Output}} {
				if item.content == "" {
					continue
				}
				fence := "```"
				for strings.Contains(item.content, fence) {
					fence += "`"
				}
				fmt.Fprintf(&b, "**%s**\n\n%s\n%s\n%s\n\n", item.label, fence, item.content, fence)
			}
		}
	}
	fmt.Fprintf(&b, "## Limitations\n\n%s\n", rep.Limitations)
	if len(rep.UnverifiedObservations) > 0 || len(rep.UnresolvedHypotheses) > 0 || len(rep.Timeline) > 0 || rep.Environment != nil {
		var env EnvironmentInfo
		if rep.Environment != nil {
			env = *rep.Environment
		}
		b.WriteString("\n")
		b.WriteString(RenderAppendixMarkdown(rep.UnverifiedObservations, rep.UnresolvedHypotheses, rep.Timeline, env, rep.ResearchRefs))
	} else if len(rep.ResearchRefs) > 0 {
		b.WriteString("\n## Research References\n\n")
		for _, r := range rep.ResearchRefs {
			fmt.Fprintf(&b, "- **%s** (%s, conf=%.2f)", r.Title, r.Status, r.Confidence)
			if r.URL != "" {
				fmt.Fprintf(&b, ": %s", r.URL)
			}
			b.WriteString("\n")
		}
	}
	return []byte(b.String()), nil
}

func sanitizeReport(rep Report) Report {
	rep.ExecutiveSummary = secrets.Text(rep.ExecutiveSummary)
	rep.Scope = secrets.Text(rep.Scope)
	rep.Methodology = secrets.Text(rep.Methodology)
	rep.Limitations = secrets.Text(rep.Limitations)
	for i := range rep.Findings {
		f := &rep.Findings[i]
		f.Title = secrets.Text(f.Title)
		f.Where = secrets.Text(f.Where)
		f.Impact = secrets.Text(f.Impact)
		f.Fix = secrets.Text(f.Fix)
		f.Proof = secrets.Text(f.Proof)
		f.Evidence = secrets.Text(f.Evidence)
		f.ReviewerNote = secrets.Text(f.ReviewerNote)
		for j := range f.URLs {
			f.URLs[j] = secrets.Text(f.URLs[j])
		}
		for j := range f.Steps {
			f.Steps[j] = secrets.Text(f.Steps[j])
		}
		for j := range f.Claims {
			f.Claims[j] = secrets.Text(f.Claims[j])
		}
	}
	for i := range rep.ExploitationResults {
		x := &rep.ExploitationResults[i]
		x.Finding = secrets.Text(x.Finding)
		x.Module = secrets.Text(x.Module)
		x.Command = secrets.Text(x.Command)
		x.Source = secrets.Text(x.Source)
		x.Output = secrets.Text(x.Output)
		x.Effect = secrets.Text(x.Effect)
		x.Reason = secrets.Text(x.Reason)
	}
	for i := range rep.ResearchRefs {
		r := &rep.ResearchRefs[i]
		r.Title = secrets.Text(r.Title)
		r.URL = secrets.Text(r.URL)
		r.Applicability = secrets.Text(r.Applicability)
		r.Rationale = secrets.Text(r.Rationale)
		r.NextStep = secrets.Text(r.NextStep)
		for j := range r.FixedVersions {
			r.FixedVersions[j] = secrets.Text(r.FixedVersions[j])
		}
		for j := range r.Missing {
			r.Missing[j] = secrets.Text(r.Missing[j])
		}
		for j := range r.Conflicts {
			r.Conflicts[j] = secrets.Text(r.Conflicts[j])
		}
	}
	return rep
}

func markdown(fs []Finding) string {
	var b strings.Builder
	for i, f := range fs {
		if i > 0 {
			b.WriteString("\n---\n\n")
		}
		fmt.Fprintf(&b, "# %s\n\n**Severity:** %s (CVSS %s, `%s`; a starting point, adjust it to what the data is worth)  \n**Weakness:** %s",
			f.Title, f.Severity, f.Score, f.Vector, f.CWE)
		if f.CorrelationID != "" {
			fmt.Fprintf(&b, "  \n**Correlation ID:** `%s`", f.CorrelationID)
		}
		if f.ReviewerStatus != "" {
			fmt.Fprintf(&b, "  \n**Reviewer:** %s", f.ReviewerStatus)
		}
		b.WriteString("\n\n**Affected:**\n")
		for _, u := range f.URLs {
			fmt.Fprintf(&b, "- `%s`\n", u)
		}
		b.WriteString("\n## Steps to reproduce\n\n")
		for n, s := range f.Steps {
			fmt.Fprintf(&b, "%d. %s\n", n+1, s)
		}
		fence := "```"
		for strings.Contains(f.Evidence, fence) {
			fence += "`"
		}
		fmt.Fprintf(&b, "\n## Evidence\n\n%s\n%s\n%s\n\n## Impact\n\n%s\n\n## Fix\n\n%s\n", fence, f.Evidence, fence, f.Impact, f.Fix)
	}
	return b.String()
}

type obj = map[string]any

func sarif(fs []Finding, version string) ([]byte, error) {
	rules, results := []obj{}, []obj{}
	for _, f := range fs {
		if !slices.ContainsFunc(rules, func(r obj) bool { return r["id"] == f.Kind }) {
			rules = append(rules, obj{
				"id":               f.Kind,
				"shortDescription": obj{"text": strings.ReplaceAll(f.Kind, "-", " ")},
				"help":             obj{"text": f.Fix},
				"properties":       obj{"security-severity": f.Score, "tags": []string{"security", "external/cwe/" + strings.ToLower(f.CWE)}},
			})
		}
		var at []obj
		for _, u := range f.URLs {
			at = append(at, obj{"physicalLocation": obj{"artifactLocation": obj{"uri": u}}})
		}
		results = append(results, obj{
			"ruleId":              f.Kind,
			"level":               map[bool]string{true: "error", false: "warning"}[f.Score >= "7.0"],
			"message":             obj{"text": f.Title + "\n\n" + strings.Join(f.Steps, "\n") + "\n\n" + f.Impact},
			"locations":           at,
			"partialFingerprints": obj{"osm/v1": f.Kind + " " + f.Where},
			"properties":          obj{"proof": f.Proof, "evidence": f.Evidence, "reviewer_status": f.ReviewerStatus, "correlation_id": f.CorrelationID},
		})
	}
	return json.MarshalIndent(obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []obj{{
			"tool": obj{"driver": obj{
				"name":           "caesar-osm",
				"version":        version,
				"informationUri": "https://github.com/Limbo0x01/caesar-osm",
				"rules":          rules,
			}},
			"results": results,
		}},
	}, "", "  ")
}
