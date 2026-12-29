#!/usr/bin/env python3
"""Drive the real OSM CLI interactively for acceptance runs.

Feeds lines into ./bin/osm's REPL over piped stdin, captures the full ANSI
transcript, answers scoped approval prompts (only when the requested action
references an explicitly authorized target token), runs follow-up slash
commands after the investigation reports STATUS, and exits cleanly.

Only the operator-supplied allowlist tokens can ever be approved; anything
else is denied and recorded.
"""

import argparse
import json
import os
import re
import select
import subprocess
import sys
import time

ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][B0]")

PROMPT_MARK = "OSM"
APPROVAL_MARK = "Allow? ["
STATUS_MARK = "STATUS"


def clean(s: str) -> str:
    return ANSI_RE.sub("", s)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--bin", default="./bin/osm")
    p.add_argument("--scope", required=True)
    p.add_argument("--mode", default="yolo")
    p.add_argument("--prompt", required=True)
    p.add_argument("--allow", required=True,
                    help="comma-separated tokens; approvals whose action mentions one are allowed")
    p.add_argument("--deny-always", default="",
                    help="comma-separated tokens that force denial even if an allow token matches")
    p.add_argument("--after", default="",
                    help="semicolon-separated slash commands sent after the first STATUS line")
    p.add_argument("--exit-cmd", default="/exit")
    p.add_argument("--cwd", default=os.getcwd())
    p.add_argument("--timeout", type=int, default=3600)
    p.add_argument("--transcript", required=True)
    p.add_argument("--meta", required=True)
    args = p.parse_args()

    allow_tokens = [t.strip() for t in args.allow.split(",") if t.strip()]
    deny_tokens = [t.strip() for t in args.deny_always.split(",") if t.strip()]
    after_cmds = [c.strip() for c in args.after.split(";") if c.strip()]

    cmd = [args.bin, "-scope", args.scope, "-mode", args.mode]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, cwd=args.cwd,
                            env=dict(os.environ), bufsize=1)

    raw_f = open(args.transcript, "wb")
    lines: list[str] = []
    recent: list[str] = []
    sent_initial = False
    sent_after = False
    session_id = ""
    approvals = []
    start = time.time()
    deadline = start + args.timeout

    def send(line: str) -> None:
        try:
            proc.stdin.write((line + "\n").encode())
            proc.stdin.flush()
        except BrokenPipeError:
            pass

    send(args.prompt)
    sent_initial = True

    fd = proc.stdout.fileno()
    while time.time() < deadline and proc.poll() is None:
        ready, _, _ = select.select([fd], [], [], 1.0)
        if not ready:
            continue
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        raw_f.write(chunk)
        raw_f.flush()
        text = chunk.decode("utf-8", "replace")
        for part in text.split("\n"):
            line = clean(part).strip()
            if not line:
                continue
            lines.append(line)
            recent.append(line)
            if len(recent) > 60:
                recent.pop(0)
            if "Initialized investigation" in line and not session_id:
                m = re.search(r"Initialized investigation (\S+)", line)
                if m:
                    session_id = m.group(1)
            if APPROVAL_MARK in line:
                ctx = "\n".join(recent[-40:])
                action_ok = any(tok and tok in ctx for tok in allow_tokens)
                forced_deny = any(tok and tok in ctx for tok in deny_tokens)
                allow = action_ok and not forced_deny
                approvals.append({"context": ctx[-2000:], "allowed": allow})
                send("y" if allow else "n")
            if STATUS_MARK in line and sent_initial and not sent_after:
                sent_after = True
                time.sleep(1.0)
                for c in after_cmds:
                    send(c)
                    time.sleep(1.5)
                send(args.exit_cmd)
            # REPL idling again (prompt re-rendered) after a real session start
            # also counts as completion, so an errored run still reports and exits.
            if (session_id and line.startswith("OSM[") and sent_initial and not sent_after
                    and time.time() - start > 180):
                sent_after = True
                time.sleep(1.0)
                for c in after_cmds:
                    send(c)
                    time.sleep(1.5)
                send(args.exit_cmd)

    if proc.poll() is None:
        send(args.exit_cmd)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
    raw_f.close()

    meta = {
        "bin": args.bin,
        "scope": args.scope,
        "mode": args.mode,
        "session_id": session_id,
        "prompt": args.prompt,
        "allow_tokens": allow_tokens,
        "deny_tokens": deny_tokens,
        "after_cmds": after_cmds,
        "exit_code": proc.returncode,
        "seconds": round(time.time() - start, 1),
        "approvals": approvals,
        "transcript": args.transcript,
        "lines": len(lines),
    }
    with open(args.meta, "w") as f:
        json.dump(meta, f, indent=2)

    tail = "\n".join(lines[-120:])
    print(tail)
    print(f"[driver] exit={proc.returncode} session={session_id} approvals={len(approvals)} "
          f"allowed={sum(1 for a in approvals if a['allowed'])}")
    return proc.returncode or 0


if __name__ == "__main__":
    sys.exit(main())
