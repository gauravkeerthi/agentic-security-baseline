#!/usr/bin/env python3
"""gen-exec-allowlist.py: OpenClaw exec allow list for one agent, from agent-policy.yaml.

OpenClaw's exec policy (security "allowlist", ask "on-miss") approves commands
by executable, not by full command line. This derives the executables named
at the start of each shell.allow regex ("^git (status|log)..." -> git,
"^(ls|cat|head)..." -> ls, cat, head), resolves them to absolute paths, and
prints JSON you merge into the agent's exec approvals file.

The allow list is therefore WIDER than the policy: it admits every argument to
an approved binary. Keep the exact-match check by also running the policy hook
from an OpenClaw plugin, or by approving narrow wrapper scripts instead of
general binaries (for example a fleet-git-status script instead of git).
Regexes whose first word cannot be determined are listed under "unmapped".

UNVERIFIED: the exec approvals file layout ("agents" -> name -> "allowlist" ->
[{"pattern": path}]) is taken from the OpenClaw docs current when this was
written. Check it before merging.

Usage: gen-exec-allowlist.py --agent NAME [--policy PATH]
Exit: 0 ok, 2 policy or usage error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
from typing import List, Optional  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "tools")))
from _policy import PolicyError, load_policy  # noqa: E402

WORD = r"[A-Za-z0-9_.+-]+"


def leading_commands(rx: str) -> Optional[List[str]]:
    """First word(s) of an anchored allow regex, or None if not determinable."""
    body = rx[1:] if rx.startswith("^") else rx
    m = re.match(rf"\(((?:{WORD}\|)*{WORD})\)(?=[ $\\(]|$)", body)
    if m:
        return m.group(1).split("|")
    m = re.match(rf"({WORD})(?=[ $\\(]|$)", body)
    return [m.group(1)] if m else None


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate an OpenClaw exec allow list for one agent.")
    ap.add_argument("--agent", required=True)
    ap.add_argument("--policy", default=os.path.join("security", "agent-policy.yaml"))
    args = ap.parse_args()
    try:
        ac = load_policy(os.path.expanduser(args.policy)).agent(args.agent)
    except PolicyError as exc:
        print(f"gen-exec-allowlist: policy error: {exc}", file=sys.stderr)
        return 2
    entries, unmapped, seen = [], [], set()
    for p in ac.shell_allow:
        cmds = leading_commands(p.pattern)
        if not cmds:
            unmapped.append(p.pattern)
            continue
        for cmd in cmds:
            path = shutil.which(cmd)
            if path and path not in seen:
                seen.add(path)
                entries.append({"pattern": os.path.realpath(path), "source_regex": p.pattern})
            elif not path:
                unmapped.append(f"{cmd} (not found on PATH) from {p.pattern}")
    note = "binary-level allow list: wider than the policy's exact-match regexes; see README"
    if ac.mode == "deny-list":
        note = ("agent is in deny-list mode, which an executable allow list cannot express; run the policy hook "
                "from an OpenClaw plugin instead (see README). Entries below are only the explicitly allowed commands.")
    print(json.dumps({
        "agents": {args.agent: {"security": "allowlist", "ask": "on-miss", "allowlist": entries}},
        "mode": ac.mode, "unmapped": unmapped, "note": note,
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
