#!/usr/bin/env python3
"""hook-wrapper.py: translate a GitHub Copilot CLI preToolUse call into the
policy hook's shape, decide in-process, and answer in Copilot's format.

UNVERIFIED: shapes assumed from the Copilot hooks docs current when this was
written. Input on stdin:
  {"timestamp": ..., "cwd": "...", "toolName": "bash", "toolArgs": "{\"command\": \"...\"}"}
(toolArgs is a JSON string). Output on stdout:
  {"permissionDecision": "deny", "permissionDecisionReason": "..."}
Copilot only acts on "deny", so "ask" is answered as deny (fail closed); in
interactive use the reason tells the human what to approve out of band.
Exit code is 0 whenever a decision was printed, because Copilot treats hook
errors and timeouts as allow. Mapping:
  bash -> Bash(command); view -> Read(path); create -> Write(path);
  edit / str_replace / str_replace_editor -> Edit(path); web_fetch -> WebFetch(url);
  anything else passes through (unknown names are denied by the policy).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import importlib.util  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
from typing import Any, Dict, Tuple  # noqa: E402

TOOLS_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
NAME_MAP = {"bash": "Bash", "view": "Read", "create": "Write", "edit": "Edit", "str_replace": "Edit",
            "str_replace_editor": "Edit", "web_fetch": "WebFetch"}


def _load_hook():
    spec = importlib.util.spec_from_file_location("policy_hook", os.path.join(TOOLS_DIR, "policy-hook.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules["policy_hook"] = mod  # dataclasses resolve the module through sys.modules
    spec.loader.exec_module(mod)
    return mod


def translate(name: str, args: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    tool = NAME_MAP.get(name, name)
    if tool in ("Read", "Write", "Edit") and "file_path" not in args:
        path = args.get("path") or args.get("file")
        args = {**args, "file_path": path} if path else args
        args.pop("path", None)
    return tool, args


def main() -> int:
    ap = argparse.ArgumentParser(description="Copilot CLI adapter for policy-hook.py (shape UNVERIFIED, see docstring).")
    ap.add_argument("--agent")
    ap.add_argument("--policy")
    args = ap.parse_args()
    try:
        payload = json.loads(sys.stdin.read())
        raw_args = payload.get("toolArgs") or "{}"
        targs = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
        if not isinstance(targs, dict):
            raise ValueError("toolArgs is not an object")
        tool, tin = translate(str(payload.get("toolName") or ""), targs)
        d = _load_hook().decide(tool, tin, args.agent, args.policy, cwd=payload.get("cwd"))
        decision, reason = d.decision, d.reason
    except Exception as exc:  # fail closed
        decision, reason = "deny", f"copilot hook wrapper error: {type(exc).__name__}: {exc}"
    if decision == "allow":
        print(json.dumps({"permissionDecision": "allow"}))
    else:
        if decision == "ask":
            reason = f"needs human approval (Copilot hooks cannot ask): {reason}"
        print(json.dumps({"permissionDecision": "deny", "permissionDecisionReason": reason}))
        print(f"policy-hook: deny: {reason}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException:
        print('{"permissionDecision": "deny", "permissionDecisionReason": "wrapper crashed"}')
        sys.exit(0)
