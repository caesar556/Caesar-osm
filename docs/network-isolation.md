# Network isolation and target scope

## Scope model

An explicitly authorized hostname or IP authorizes every TCP and UDP port on that target. CAESAR does not apply a per-port allowlist. A network job can reach only the IP addresses in the scope snapshot captured when its scoped network jail is built. This permits service discovery across ports 1–65535 and secondary connections, including reverse or bind-shell ports, on the same authorized target.

The target boundary is enforced twice: the command gate rejects statically visible out-of-scope targets, and nftables in a per-job network namespace drops traffic to every destination outside the resolved scope. Redirects, raw sockets, subprocesses, and alternate interface selection therefore remain behind the same destination-IP firewall. DNS names are resolved for the job and supplied through its private hosts file; DNS traffic from the jailed command is not a route around that snapshot.

## Execution paths

- `run_shell`, HTTP, recon, browser/proof, and exploitation work run in the Bubblewrap plus slirp4netns plus nftables network jail.
- Network-enabled `os_exec` and `os_script` wrap their existing filesystem/process Bubblewrap command in that same jail. They fail closed if Bubblewrap, slirp4netns, nftables, or the scoped wrapper cannot initialize. No direct host-network fallback is available.
- MCP stdio and HTTP servers currently do not have a scope-aware process/transport adapter. They are disabled in network investigations rather than allowed to make unfiltered target connections. This is an intentional fail-closed boundary; no MCP target request is considered executed in that mode.
- Model-provider and web-research connections are separate application services, not target execution backends. They do not receive a target shell or the target job's network namespace.

Target traffic has a shared rate bound. When no per-engagement rate is configured, CAESAR uses 10 requests or packets per second for tool traffic, including HTTP pacing and the scoped jail's packet limiter. An explicit positive engagement rate remains in effect.

## Host prerequisites

The host must permit unprivileged user/network namespaces and the OSM-specific Bubblewrap/AppArmor setup required for nftables inside the user-owned network namespace. CAESAR automatically prefers `/usr/local/libexec/osm-bwrap/bwrap` when installed, otherwise it uses `bwrap` from `PATH`; `OSM_BWRAP` selects a different administrator-installed launcher. The selected launcher is used for the outer network namespace and the nested process jail. `./setup.sh` runs the same end-to-end scoped-jail self-check as the application and stops with the specific namespace, slirp4netns, or nftables error if initialization fails. You can run `./bin/osm -check-network-sandbox` to repeat that local-only check. If jail startup fails, the network-capable operation is blocked and the session latches that failure; it does not fall back to host networking.

## Verification expectations

Network acceptance must observe a connection to an in-scope target, an attempted connection to an out-of-scope fixture being blocked at the target, and the command's actual exit/output. A scope-check error alone does not prove kernel isolation. TCP full-port integration uses an explicit target-only Nmap range (`-p 1-65535`) inside the jail. UDP full-port integration can use connected datagram sockets to probe every port without raw-socket privileges; silent UDP probes remain inconclusive about open versus filtered ports.

## Metasploitable 2 acceptance evidence — 2026-12-27

The target was the confirmed local fixture `172.18.0.2`. The environment-gated test was pinned to this exact address and used the production `os_exec` and `msf_exec` paths through `bwrap+slirp4netns+nftables`.

| Check | Result | Observed evidence |
|---|---|---|
| TCP ports 1–65535 | PASS | Nmap completed with exit 0 and found 22 open TCP services, including FTP/21. Full output: `/tmp/caesar-metasploitable-final-acceptance/full-tcp-scan.txt`. |
| UDP ports 1–65535 | PASS for probe coverage | 65,535 connected UDP datagrams sent to the scoped target; 0 responses, 6 closed, 65,529 silent, 0 send errors. This found no UDP service and does not classify silent ports as closed. Output: `/tmp/caesar-metasploitable-final-acceptance/full-udp-sweep.txt`. |
| Version discovery | PASS | Nmap identified `vsftpd 2.3.4` on TCP/21. |
| Evidence Gate and Reviewer | PASS | Captured version and local module metadata passed the evidence check; configured Reviewer concurred before exploitation. Decision: `/tmp/caesar-metasploitable-final-acceptance/reviewer.json`. |
| Metasploit path | SUCCESS | `exploit/unix/ftp/vsftpd_234_backdoor`, target 1, payload `cmd/unix/interact`; output reports that a command shell session opened on target TCP/6200. The interactive console was stopped by the explicit 20-second test timeout. |
| Independent PoC path | SUCCESS | A separately written FTP protocol PoC sent USER and PASS, connected to target TCP/6200, and captured `uid=0(root)` plus `uname -a`. Source and output are saved as `agent_vsftpd_poc.py` and `agent-poc-output.txt` in the run directory. |

This is a historical acceptance record from an earlier run. A later fresh run on 2026-12-27 produced a different Reviewer outcome, documented below; use the fresh-run result for current acceptance status. A connected UDP sweep is not an Nmap `-sU` replacement for service fingerprinting: raw UDP scan mode remains unavailable inside this unprivileged jail because it would require raw-socket capability.

This earlier run recorded scoped full-port execution and both gated exploitation paths for this fixture. It does not verify broad IPv6 connectivity, mixed live DNS A/AAAA rebinding, sustained concurrent target load, or a fully autonomous model-driven Recon-to-report run.

## Follow-up acceptance attempt — 2026-12-27

After a fresh RoE record and local emergency-stop fixture demonstration, the pinned acceptance test was attempted with a new output directory `/tmp/caesar-osm-local-acceptance-20261227-r1`. The TCP/21 command was dispatched through the required scoped jail, but the jail failed before Nmap started: nftables reported `Operation not permitted (you must be root)` and netlink cache initialization failed. The command exited 125 with `(network sandbox: the firewall rules did not load)`. No target packets were sent, no Reviewer request was made, and neither exploitation path ran. The existing host/network boundary was left unchanged; no host-network fallback was used.

The elevated command still ran as uid 1000 with no effective or bounding capabilities, including no `CAP_NET_ADMIN`; `ip route get 172.18.0.2` also failed to open a netlink socket. This managed execution environment cannot initialize the project's nftables jail. Target acceptance must run in the user's configured host environment where the documented Bubblewrap/AppArmor and namespace prerequisites are available. Do not bypass the jail.

## Scoped host-wrapper scan result — 2026-12-27

The test was retried with `/usr/local/libexec/osm-bwrap` first in PATH and a fresh output directory `/tmp/caesar-osm-local-scans-20261227-r1`.

| Check | Result | Evidence |
|---|---|---|
| TCP ports 1–65535 | PASS | Nmap exited 0, identified the pinned target, and found 22 open TCP ports. Output is `full-tcp-scan.txt` in the run directory. |
| UDP ports 1–65535 | PASS for probe coverage | 65,535 connected datagrams sent, 0 responses, 6 closed, 65,529 silent, and 0 errors. Silent results remain inconclusive. Output is `full-udp-sweep.txt` in the run directory. |
| TCP/21 version | PASS | The separate gated acceptance run `/tmp/caesar-osm-local-acceptance-20261227-r2` identified `vsftpd 2.3.4`. |
| Evidence Gate | PASS | Service version and local Metasploit module metadata matched the hypothesis. |
| Reviewer | RETEST | Configured Reviewer returned an unparseable response. Both exploitation paths remained BLOCKED; no exploit command ran. The report and reviewer record are in the r2 run directory. |

These checks used the scoped network jail. They are component-level target evidence, not a complete normal-orchestrator recon-to-report run.

## Reviewer-cleared component acceptance — 2026-12-27

After the user explicitly approved the single-finding target acceptance, a fresh run used `/usr/local/libexec/osm-bwrap/bwrap`, exact scope `172.18.0.2`, the configured independent Reviewer, and a new artifact directory `/tmp/caesar-osm-local-acceptance-20261227-r4`.

| Check | Result | Evidence |
|---|---|---|
| TCP/21 service discovery | PASS | Nmap identified `vsftpd 2.3.4` on `172.18.0.2`; `report.md` and the execution journal record the command/result. |
| Evidence Gate | PASS | The recorded service version and local module metadata matched `CVE-2011-2523`. |
| Reviewer | CONCURRED | `reviewer.json` contains the two evidence IDs and correlated candidate decision. |
| Metasploit path | SUCCESS | `exploit/unix/ftp/vsftpd_234_backdoor` reported that command shell session 1 opened on target TCP/6200. Metasploit's interactive handler was stopped by the 60-second test timeout after session creation. |
| Independent PoC | SUCCESS | The separate protocol PoC connected to TCP/6200 and captured `uid=0(root)` and `uname -a`. |

The first fresh attempt (`r3`) spent its 20-second cap in Metasploit's first-run initialization and did not reach module execution; its independent PoC still succeeded. The test cap was raised to 60 seconds based on that recorded timeout, and fresh run `r4` passed both paths. These are component-level gated results. They do not demonstrate the complete normal orchestrator, multi-candidate continuation, live stop, report/state/journal reconciliation, or fresh-state repeatability criteria.

Artifact SHA-256 references are recorded in `docs/reliability-hardening-baseline-2026-12-27.md`.
