#!/usr/bin/env python3
"""hook-wrapper.py: translate a Codex CLI pre-tool hook call into the policy
hook's shape, decide in-process, and map the decision back.

UNVERIFIED: the Codex hook payload shape below is assumed from the Codex docs
current when this was written and from Codex's stated compatibility with the
Claude Code hook format. Test with a known-deny call before relying on it:

  echo '{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":["bash","-lc","cat ~/.ssh/id_rsa"]},"cwd":"'"$PWD"'"}' \
    | python3 security/adapters/openai-codex/hook-wrapper.py --agent NAME; echo "exit $?"

Assumed input (stdin JSON):
  {"hook_event_name": "PreToolUse", "session_id": "...", "cwd": "...",
   "tool_name": "shell" | "exec_command" | "apply_patch" | "read_file" | "web_search" | "mcp__s__t" | ...,
   "tool_input": {...}}
Mapping:
  shell / local_shell / exec_command / unified_exec  -> Bash {"command": str}
      (["bash", "-lc", SCRIPT] becomes SCRIPT; other argv lists are shell-joined)
  apply_patch                                         -> one Edit per "*** Add/Update/Delete File:" path
  read_file / list_dir / grep_files / view_image      -> Read / LS / Grep / Read
  web_search                                          -> WebSearch
  anything else                                       -> passed through unchanged (unknown tools deny)
Output: Claude-style hookSpecificOutput JSON on stdout; exit 0 allow/ask, exit 2 deny.
Any error -> deny.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import importlib.util  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
from typing import Any, Dict, List, Tuple  # noqa: E402

TOOLS_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
SHELL_TOOLS = {"shell", "local_shell", "exec_command", "unified_exec", "container.exec"}
SIMPLE = {"read_file": "Read", "view_image": "Read", "list_dir": "LS", "grep_files": "Grep", "web_search": "WebSearch"}
PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", re.M)


def _load_hook():
    spec = importlib.util.spec_from_file_location("policy_hook", os.path.join(TOOLS_DIR, "policy-hook.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["policy_hook"] = mod  # dataclasses resolve the module through sys.modules
    spec.loader.exec_module(mod)
    return mod


def translate(tool: str, tin: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    """Return one or more (tool_name, tool_input) calls in the policy-hook shape."""
    if tool in SHELL_TOOLS:
        cmd = tin.get("command", tin.get("cmd"))
        if isinstance(cmd, list):
            parts = [str(c) for c in cmd]
            cmd = parts[2] if len(parts) == 3 and os.path.basename(parts[0]) in ("bash", "sh", "zsh") and parts[1] in ("-lc", "-c") else shlex.join(parts)
        return [("Bash", {"command": cmd})]
    if tool == "apply_patch":
        patch = str(tin.get("input") or tin.get("patch") or "")
        paths = PATCH_FILE_RE.findall(patch)
        return [("Edit", {"file_path": p.strip()}) for p in paths] or [("Edit", {})]
    if tool in SIMPLE:
        return [(SIMPLE[tool], tin)]
    return [(tool, tin)]


def main() -> int:
    ap = argparse.ArgumentParser(description="Codex CLI adapter for policy-hook.py (shape UNVERIFIED, see docstring).")
    ap.add_argument("--agent")
    ap.add_argument("--policy")
    ap.add_argument("--unattended", action="store_true")
    args = ap.parse_args()
    try:
        hook = _load_hook()
        payload = json.loads(sys.stdin.read())
        tool, tin = payload.get("tool_name"), payload.get("tool_input") or {}
        if not isinstance(tool, str) or not isinstance(tin, dict):
            raise ValueError("missing tool_name / tool_input")
        decisions = [hook.decide(t, i, args.agent, args.policy, cwd=payload.get("cwd"),
                                 session_id=str(payload.get("session_id") or ""),
                                 unattended=True if args.unattended else None)
                     for t, i in translate(tool, tin)]
        rank = {"deny": 2, "ask": 1, "allow": 0}
        d = max(decisions, key=lambda x: rank.get(x.decision, 2))
        out = d.hook_json()
    except Exception as exc:  # fail closed
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                      "permissionDecisionReason": f"codex hook wrapper error: {type(exc).__name__}: {exc}"}}
    print(json.dumps(out))
    decision = out["hookSpecificOutput"]["permissionDecision"]
    if decision == "deny":
        print(f"policy-hook: deny: {out['hookSpecificOutput']['permissionDecisionReason']}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException:
        print('{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"wrapper crashed"}}')
        sys.exit(2)
