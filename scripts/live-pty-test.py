#!/usr/bin/env python3
"""Drive OSM interactively through a pseudo-terminal for live end-to-end testing.

Uses only the Python standard library. Captures ANSI output (including spinner
frames and raw-mode prompt redraws), sends a prompt when the OSM prompt appears,
optionally waits for an expected substring, then exits cleanly.

Examples:
  python3 scripts/live-pty-test.py --prompt "hi" --wait-for "How can I help" --timeout 30
  python3 scripts/live-pty-test.py --prompt "search on web about php5 cve" --timeout 120
  python3 scripts/live-pty-test.py --bin /tmp/opencode/osm --debug --prompt "Investigate example.com"
  python3 scripts/live-pty-test.py --config /tmp/test-config.json --home /tmp/osm-home --prompt "hi"

Secrets are never printed: keep API keys in the config file, not on the command line.
"""

import argparse
import os
import pty
import re
import select
import subprocess
import sys
import time

SPINNER_FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SPINNER_RUN_RE = re.compile(r"(?:[" + SPINNER_FRAMES + r"] [^\n]*?\.{3})+")


def parse_args():
    p = argparse.ArgumentParser(description="Live PTY test harness for OSM")
    p.add_argument("--bin", default="./bin/osm", help="OSM binary to run (default: ./bin/osm)")
    p.add_argument("--prompt", default="hi", help="Text to type at the OSM prompt")
    p.add_argument("--config", default=None, help="Optional path to config.json passed as -config")
    p.add_argument("--home", default=None, help="Optional HOME override (isolates ~/.osm sessions)")
    p.add_argument("--env", action="append", default=[], metavar="KEY=VAL",
                   help="Extra environment variable (repeatable)")
    p.add_argument("--debug", action="store_true", help="Set OSM_DEBUG=1")
    p.add_argument("--timeout", type=int, default=60, help="Seconds to capture output")
    p.add_argument("--wait-for", default=None, help="Stop early once this text appears in output")
    p.add_argument("--exit-cmd", default="/exit", help="Command to send before exiting (default: /exit)")
    p.add_argument("--out", default=None, help="Save full raw captured text to this file")
    p.add_argument("--raw", action="store_true", help="Print raw ANSI output instead of cleaned text")
    p.add_argument("--collapse-spinner", action="store_true",
                   help="Collapse consecutive spinner frames into <SPINNER> in cleaned output")
    return p.parse_args()


def main():
    args = parse_args()
    env = dict(os.environ)
    if args.home:
        env["HOME"] = args.home
    if args.debug:
        env["OSM_DEBUG"] = "1"
    for item in args.env:
        if "=" not in item:
            sys.exit(f"invalid --env {item!r}, expected KEY=VAL")
        k, v = item.split("=", 1)
        env[k] = v

    cmd = [args.bin]
    if args.config:
        cmd += ["-config", args.config]

    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave,
                                close_fds=True, env=env)
    finally:
        os.close(slave)

    chunks = []
    deadline = time.time() + args.timeout
    sent_prompt = False
    matched_at = None
    start = time.time()

    while time.time() < deadline:
        if proc.poll() is not None:
            break
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            except OSError:
                break
        text = b"".join(chunks).decode("utf-8", "replace")
        if not sent_prompt and "OSM >" in text:
            os.write(master, args.prompt.encode("utf-8") + b"\r")
            sent_prompt = True
        if sent_prompt and args.wait_for and matched_at is None and args.wait_for in text:
            matched_at = time.time()
        # After a match, let streaming settle briefly before sending /exit.
        if matched_at is not None and time.time() - matched_at >= 1.0:
            break

    if sent_prompt and proc.poll() is None and args.exit_cmd:
        try:
            os.write(master, args.exit_cmd.encode("utf-8") + b"\r")
        except OSError:
            pass
        grace = time.time() + 5
        while time.time() < grace and proc.poll() is None:
            r, _, _ = select.select([master], [], [], 0.1)
            if r:
                try:
                    chunk = os.read(master, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                except OSError:
                    break

    if proc.poll() is None:
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
    os.close(master)

    raw = b"".join(chunks).decode("utf-8", "replace")
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(raw)

    cleaned = raw if args.raw else ANSI_RE.sub("", raw)
    if args.collapse_spinner and not args.raw:
        cleaned = SPINNER_RUN_RE.sub("<SPINNER>", cleaned)

    i = cleaned.find("OSM > " + args.prompt)
    print(cleaned[i:] if i >= 0 else cleaned)
    frames = sorted(set(SPINNER_FRAMES) & set(raw))
    print(f"\n--- [pty] exit={proc.returncode} elapsed={time.time()-start:.1f}s "
          f"prompt_sent={sent_prompt} spinner_frames={len(frames)} "
          f"matched={args.wait_for in raw if args.wait_for else 'n/a'} ---")
    return 0 if args.wait_for is None or args.wait_for in raw else 1


if __name__ == "__main__":
    sys.exit(main())
