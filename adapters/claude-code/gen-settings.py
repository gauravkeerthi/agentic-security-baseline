#!/usr/bin/env python3
"""gen-settings.py: Claude Code settings for one agent, generated from agent-policy.yaml.

Emits a settings JSON with:
  - hooks.PreToolUse  -> tools/policy-hook.py --agent NAME (fail closed: "|| exit 2")
  - hooks.SessionStart -> lockfile.py verify and mcp-defs-hash.py verify
  - permissions.allow -> WebFetch(domain:host) per allowed domain, exact MCP tool names
  - permissions.deny  -> Read(...) from the credential pattern file's "#glob:" hints,
                         Edit(...) from the config pattern file's hints, and
                         WebFetch entirely when the agent has no egress
  - sandbox           -> enabled, required, no unsandboxed escape, network.allowedDomains
                         mirrored from the policy

Claude Code evaluates deny before allow, so this generator never emits the
blanket "WebFetch(domain:*)" deny next to per-domain allows; it denies
WebFetch outright only when allowed_domains is empty. Merge the output into
.claude/settings.json (or managed-settings.json) by hand and review the diff.

Usage: gen-settings.py --agent NAME [--policy PATH] [--unattended] [--hook-root DIR] [--out PATH]
Exit: 0 ok, 2 policy or usage error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "tools")))
from _policy import PolicyError, load_glob_hints, load_policy  # noqa: E402


def _glob_rule(tool: str, glob: str) -> str:
    # Claude Code path rules: "~/" home, "//" absolute, "**/x" any depth.
    return f"{tool}({'/' + glob if glob.startswith('/') else glob})"


def build(policy_path: str, agent: str, unattended: bool, hook_root: str) -> dict:
    pol = load_policy(policy_path)
    ac = pol.agent(agent)
    sec = f"{hook_root}/security"
    hook = (f'python3 "{sec}/tools/policy-hook.py" --agent {agent} --policy "{pol.path}"'
            f'{" --unattended" if unattended else ""} || exit 2')
    start = (f'cd "{hook_root}" && python3 security/tools/lockfile.py verify && '
             f'{{ [ ! -f security/mcp-defs.lock.json ] || python3 security/tools/mcp-defs-hash.py verify; }} || exit 2')
    allow = []
    if "*" in ac.allowed_domains:
        allow.append("WebFetch")
    else:
        allow += [f"WebFetch(domain:{d})" for d in ac.allowed_domains]
    allow += [f"mcp__{s}__{t}" for s, tools in sorted(ac.mcp_allow.items()) for t in tools]
    deny = [_glob_rule("Read", g) for g in load_glob_hints(pol.pattern_paths["credential_paths"])]
    deny += [_glob_rule("Edit", g) for g in load_glob_hints(pol.pattern_paths["config_paths"])]
    if not ac.allowed_domains:
        deny.append("WebFetch")
    permissions = {"allow": allow, "deny": deny}
    if unattended:
        permissions["defaultMode"] = "dontAsk"
    return {
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [
                {"type": "command", "command": hook, "timeout": 15, "onFailure": "block"}]}],
            "SessionStart": [{"hooks": [{"type": "command", "command": start, "timeout": 120}]}],
        },
        "permissions": permissions,
        "sandbox": {
            "enabled": True,
            "failIfUnavailable": True,
            "allowUnsandboxedCommands": False,
            "filesystem": {
                "denyWrite": [".git", "security", ".claude", ".mcp.json"],
                "denyRead": [g for g in load_glob_hints(pol.pattern_paths["credential_paths"]) if g.startswith("~/")],
            },
            "network": {"allowedDomains": ac.allowed_domains},
        },
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate Claude Code settings for one agent from agent-policy.yaml.")
    ap.add_argument("--agent", required=True)
    ap.add_argument("--policy", default=os.path.join("security", "agent-policy.yaml"))
    ap.add_argument("--unattended", action="store_true", help="dontAsk mode; the hook turns ask into deny + request")
    ap.add_argument("--hook-root", default="$CLAUDE_PROJECT_DIR",
                    help="fleet root as the hook sees it (default: %(default)s; use an absolute path for managed settings)")
    ap.add_argument("--out", help="write here instead of stdout")
    args = ap.parse_args()
    try:
        settings = build(os.path.expanduser(args.policy), args.agent, args.unattended, args.hook_root)
    except PolicyError as exc:
        print(f"gen-settings: policy error: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(settings, indent=2) + "\n"
    if args.out:
        with open(os.path.expanduser(args.out), "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
