# Network isolation and target scope

## Scope model

An explicitly authorized hostname or IP authorizes every TCP and UDP port on that target. CAESAR does not apply a per-port allowlist. A network job can reach only the IP addresses in the scope snapshot captured when its scoped network jail is built. This permits service discovery across ports 1–65535 and secondary connections, including reverse or bind-shell ports, on the same authorized target.

The target boundary is enforced twice: the command gate rejects statically visible out-of-scope targets, and nftables in a per-job network namespace drops traffic to every destination outside the resolved scope. Redirects, raw sockets, subprocesses, and alternate interface selection therefore remain behind the same destination-IP firewall. DNS names are resolved for the job and supplied through its private hosts file; DNS traffic from the jailed command is not a route around that snapshot.

## Execution paths

- `run_shell`, HTTP, recon, browser/proof, and exploitation work run in the Bubblewrap plus slirp4netns plus nftables network jail.
- Network-enabled `os_exec` and `os_script` wrap their existing filesystem/process Bubblewrap command in that same jail. They fail closed if Bubblewrap, slirp4netns, nftables, or the scoped wrapper cannot initialize. No direct host-network fallback is available.
- MCP stdio and HTTP servers currently do not have a scope-aware process/transport adapter. They are disabled in network investigations rather than allowed to make unfiltered target connections. This is an intentional fail-closed boundary; no MCP target request is considered executed in that mode.
- Model-provider and web-research connections are separate application services, not target execution backends. They do not receive a target shell or the target job's network namespace.

## Host prerequisites

The host must permit unprivileged user/network namespaces and the OSM-specific Bubblewrap/AppArmor setup required for nftables inside the user-owned network namespace. `setup.sh` reports missing dependencies and unusable namespace support. If jail startup fails, the network-capable operation is blocked and the session latches that failure; it does not fall back to host networking.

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

The complete test report, state, audit log, reviewer decision, execution journal, scan outputs, PoC source, and tool outputs are in `/tmp/caesar-metasploitable-final-acceptance`. A connected UDP sweep is not an Nmap `-sU` replacement for service fingerprinting: raw UDP scan mode remains unavailable inside this unprivileged jail because it would require raw-socket capability.

This acceptance confirms scoped full-port execution and both exploitation paths for this fixture. It does not verify broad IPv6 connectivity, mixed live DNS A/AAAA rebinding, sustained concurrent target load, or a fully autonomous model-driven Recon-to-report run.
