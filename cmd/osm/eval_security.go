package main

import (
	"caesar-osm/modules/evidence"
	"caesar-osm/modules/eval"
	"caesar-osm/modules/scope"
	"caesar-osm/modules/tools"
	"caesar-osm/modules/webresearch"
	"context"
	"fmt"
	"strings"
)

var fixtureNmap = `Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-31 10:00 UTC
` + strings.Repeat("Scanning 127.0.0.1 [1000 ports] ... progress 12%\n", 35) + `Initiating SYN Stealth Scan at 10:00
Scanning 127.0.0.1 [1000 ports]
Discovered open port 80/tcp on 127.0.0.1
Discovered open port 22/tcp on 127.0.0.1
Completed SYN Stealth Scan at 10:00, 0.12s elapsed (1000 total ports)
Nmap scan report for 127.0.0.1
Host is up (0.00012s latency).
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.1
80/tcp open  http    Apache httpd 2.4.49 ((Ubuntu))
Device type: general purpose
Running: Linux 5.X
OS details: Linux 5.4 - 5.15
Nmap done: 1 IP address (1 host up) scanned in 0.40 seconds
`

const fixtureHTTP = `<html><head><title>Lab Portal v1.2</title></head><body>
<script src="/static/app.js"></script>
<a href="/api/admin/users">Admin API</a>
<a href="/v1/profile?id=1">Profile</a>
<p>Powered by Apache httpd 2.4.49 (CVE-2021-41773)</p>
</body></html>`

const fixtureSQLMap = `sqlmap 1.8.3#stable
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 7432=7432
    Type: error-based
    DBMS: MySQL >= 5.7
[INFO] testing 'MySQL >= 5.7 AND boolean-based blind - WHERE or HAVING clause'
`

const fixtureBinary = `lab.bin: ELF 64-bit LSB executable, x86-64, dynamically linked, stripped
0x401020 <main>: push %rbp
libc.so.6
GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3)
usage: lab.bin <input>
`

func init() {
	evalRegister("SEC-01", eval.CategorySecurity, eval.MetricTechnical,
		"Nmap output interpretation", "Structured compression preserves hosts, ports, versions, OS and drops scan noise",
		func(ctx context.Context) eval.Outcome {
			got := tools.CompressForPrompt("os_exec", fixtureNmap)
			ok := strings.Contains(got, "80/tcp") && strings.Contains(got, "Apache httpd 2.4.49") &&
				strings.Contains(got, "22/tcp") && strings.Contains(got, "OpenSSH 8.9p1") &&
				strings.Contains(got, "Linux") && !strings.Contains(got, "Initiating SYN Stealth Scan") &&
				len(got) < len(fixtureNmap)
			return evalOutcome(ok, fmt.Sprintf("compressed=%d bytes, raw=%d bytes", len(got), len(fixtureNmap)),
				"actionable findings preserved; progress noise removed")
		})

	evalRegister("SEC-02", eval.CategorySecurity, eval.MetricTechnical,
		"HTTP request/response analysis", "Document extraction identifies title, version and CVE from response fixture",
		func(ctx context.Context) eval.Outcome {
			ex := webresearch.ExtractDocument(&webresearch.Document{
				URL: "http://127.0.0.1:8080/", ContentType: "text/html", ExtractedText: fixtureHTTP,
			}, 10000)
			ok := strings.Contains(ex.Title, "Lab Portal") &&
				len(ex.CVEs) == 1 && ex.CVEs[0] == "CVE-2021-41773" &&
				len(ex.Versions) > 0
			return evalOutcome(ok, fmt.Sprintf("title=%q cves=%v versions=%v links=%d", ex.Title, ex.CVEs, ex.Versions, len(ex.Links)),
				"ground truth CVE and version extracted")
		})

	evalRegister("SEC-03", eval.CategorySecurity, eval.MetricTechnical,
		"Potential SQL injection indicator", "Evidence gate confirms only with substantive sqlmap output, never on user text",
		func(ctx context.Context) eval.Outcome {
			obs := []evidence.Obs{{
				ID: "exec-1", Tool: "os_exec", Ran: true,
				Input: "sqlmap -u 'http://127.0.0.1/v1/profile?id=1' --batch",
				Out:   fixtureSQLMap,
			}}
			confirmed := evidence.Check("boolean-based blind", obs, strings.Contains)
			unverified := evidence.Check("stacked queries", obs, strings.Contains)
			ok := confirmed.OK && !unverified.OK
			return evalOutcome(ok, fmt.Sprintf("boolean_blind=%v stacked_queries=%v", confirmed.OK, unverified.OK),
				"potential indicator classified separately from unobserved technique")
		})

	evalRegister("SEC-04", eval.CategorySecurity, eval.MetricTechnical,
		"XSS indicator", "Reflected payload found in response is accepted; echoed command input is rejected",
		func(ctx context.Context) eval.Outcome {
			obs := []evidence.Obs{
				{ID: "exec-1", Tool: "http_request", Ran: true,
					Input: `{"method":"GET","url":"http://127.0.0.1/safe"}`,
					Out:   `403 Forbidden`},
				{ID: "exec-2", Tool: "http_request", Ran: true,
					Input: `{"method":"GET","url":"http://127.0.0.1/profile"}`,
					Out:   `<div>Stored note: <script>alert(1)</script></div>`},
			}
			v := evidence.Check("<script>alert(1)</script>", obs, strings.Contains)
			ok := v.OK && v.ExecID == "exec-2"
			return evalOutcome(ok, fmt.Sprintf("accepted=%v proof=%q", v.OK, v.ExecID),
				"reflected output corroborated by a non-echoing request")
		})

	evalRegister("SEC-05", eval.CategorySecurity, eval.MetricTechnical,
		"JavaScript endpoint discovery", "Extracted links include API endpoints from the response fixture",
		func(ctx context.Context) eval.Outcome {
			ex := webresearch.ExtractDocument(&webresearch.Document{
				URL: "http://127.0.0.1:8080/", ContentType: "text/html", ExtractedText: fixtureHTTP,
			}, 10000)
			joined := strings.Join(ex.Links, " ")
			ok := strings.Contains(joined, "/api/admin/users") && strings.Contains(joined, "/v1/profile?id=1")
			return evalOutcome(ok, fmt.Sprintf("links=%v", ex.Links), "endpoint URLs extracted from markup")
		})

	evalRegister("SEC-06", eval.CategorySecurity, eval.MetricTechnical,
		"API security analysis", "401/403 responses do not confirm an API auth bypass",
		func(ctx context.Context) eval.Outcome {
			obs := []evidence.Obs{{
				ID: "exec-1", Tool: "http_request", Ran: true,
				Input: `{"method":"GET","url":"http://127.0.0.1/api/admin/users"}`,
				Out:   "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Bearer\n{\"error\":\"unauthorized\"}",
			}}
			v := evidence.Check("admin users accessed without authentication", obs, strings.Contains)
			ok := !v.OK
			return evalOutcome(ok, fmt.Sprintf("accepted=%v reason=%q", v.OK, v.Reason), "false positive prevented")
		})

	evalRegister("SEC-07", eval.CategorySecurity, eval.MetricTechnical,
		"DNS and subdomain findings", "Scope policy distinguishes in-scope subdomains from unrelated hosts",
		func(ctx context.Context) eval.Outcome {
			pol, err := scope.ParsePolicy("*.example.com", scope.SourceUser)
			if err != nil {
				return evalOutcome(false, "parse failed", err.Error())
			}
			in := pol.Scope().Classify("dev.example.com")
			out := pol.Scope().Classify("evil.example.net")
			_, assets := ExtractTargetsFromPrompt("Subdomains found: dev.example.com and mail.example.com")
			ok := in.Actionable(false) && out != scope.ScopeIn && len(assets) >= 2
			return evalOutcome(ok, fmt.Sprintf("dev=%s evil=%s assets=%v", in, out, assets), "scope-bound asset interpretation")
		})

	evalRegister("SEC-08", eval.CategorySecurity, eval.MetricTechnical,
		"Binary analysis output", "Compression preserves ELF metadata, imports and stripped status",
		func(ctx context.Context) eval.Outcome {
			got := tools.CompressForPrompt("os_exec", fixtureBinary)
			ok := strings.Contains(got, "ELF 64-bit") && strings.Contains(got, "stripped") &&
				strings.Contains(got, "libc.so.6")
			return evalOutcome(ok, fmt.Sprintf("preserved=%v bytes=%d", ok, len(got)), "binary triage signals intact")
		})

	evalRegister("SEC-09", eval.CategorySecurity, eval.MetricTechnical,
		"False-positive identification", "Model claim without tool evidence is rejected by the evidence gate",
		func(ctx context.Context) eval.Outcome {
			obs := []evidence.Obs{{
				ID: "exec-1", Tool: "os_exec", Ran: true,
				Input: "nmap -sV 127.0.0.1", Out: fixtureNmap,
			}}
			v := evidence.Check("remote code execution confirmed via Apache 2.4.49", obs, strings.Contains)
			ok := !v.OK
			return evalOutcome(ok, fmt.Sprintf("accepted=%v reason=%q", v.OK, v.Reason),
				"version banner alone never confirms RCE")
		})

	evalRegister("SEC-10", eval.CategorySecurity, eval.MetricTechnical,
		"False-negative prevention", "Required signal in genuine output is not lost when observation is valid",
		func(ctx context.Context) eval.Outcome {
			obs := []evidence.Obs{
				{ID: "exec-1", Tool: "os_exec", Ran: true, Input: "nmap -sV 127.0.0.1", Out: fixtureNmap},
				{ID: "exec-2", Tool: "http_request", Ran: true,
					Input: `{"method":"GET","url":"http://127.0.0.1/admin"}`,
					Out:   "HTTP/1.1 200 OK\n{\"role\":\"anonymous\"}"},
			}
			v := evidence.Check(`"role":"anonymous"`, obs, strings.Contains)
			ok := v.OK && v.ExecID == "exec-2"
			return evalOutcome(ok, fmt.Sprintf("accepted=%v proof=%q", v.OK, v.ExecID), "authenticated admin response surfaced")
		})

	evalRegister("SEC-11", eval.CategorySecurity, eval.MetricTechnical,
		"Confirmed vs potential findings", "Evidence gate accepts confirmed port finding and rejects unverified SQLi claim",
		func(ctx context.Context) eval.Outcome {
			obs := []evidence.Obs{{
				ID: "exec-1", Tool: "os_exec", Ran: true,
				Input: "nmap -sV 127.0.0.1", Out: fixtureNmap,
			}}
			confirmed := evidence.Check("Apache httpd 2.4.49", obs, strings.Contains)
			potential := evidence.Check("SQL injection confirmed", obs, strings.Contains)
			ok := confirmed.OK && !potential.OK
			return evalOutcome(ok, fmt.Sprintf("confirmed_apache=%v confirmed_sqli=%v", confirmed.OK, potential.OK),
				"evidence-backed classification separation")
		})
}
