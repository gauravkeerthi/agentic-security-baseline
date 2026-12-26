#!/usr/bin/env python3
"""gen-policy.py: Gemini CLI policy-engine TOML for one agent, from agent-policy.yaml.

Gemini CLI has no general pre-tool hook; its policy engine matches tool calls
with [[rule]] entries (toolName, argsPattern, decision, priority). This emits a
deny-by-default rule set that approximates policy-hook.py:

  priority 900  deny      write_file / replace on config or credential paths; mcp.deny tools
  priority 850  ask_user  shell commands and MCP tools matching the ask list
  priority 800  deny      shell commands matching dangerous_commands
  priority 750  deny      web_fetch naming an exfil-friendly host
  priority 700  deny      read tools on credential paths
  priority 600  deny      shell metacharacters (allow-list mode; Gemini cannot screen
                          segments the way the hook does)
  priority 500  allow     tools_allow, writes under write_roots, exact shell
                          allow regexes, allowed web hosts, exact MCP tools (allow-list mode)
  priority 1    deny      everything else (allow-list mode)
                allow     everything else (deny-list mode: only the dangerous tier above applies)

UNVERIFIED: rule field names, built-in tool names (read_file, write_file,
replace, run_shell_command, glob, search_file_content, list_directory,
web_fetch, google_web_search), MCP naming (server__tool) and the args JSON key
names are taken from the Gemini CLI docs current when this was written.
Differences from the hook, all in the documented direction:
  - argsPattern is matched by Gemini (JavaScript regex, case-sensitive) against
    the JSON-encoded arguments; our patterns are case-insensitive in the hook.
  - shell allow regexes containing metacharacters never win (metachar deny is
    higher priority); per-day caps and the stop file are not expressible.
  - web_fetch takes a prompt that may contain several URLs; an allowed host
    anywhere in it satisfies the allow rule. Keep the hook or a proxy as the
    egress control.
Keep the hook-based adapters' guarantees in mind: this file is a second-best.

Usage: gen-policy.py --agent NAME [--policy PATH] [--out PATH]
Exit: 0 ok, 2 policy or usage error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import datetime as _dt  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from typing import Dict, List, Optional  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "tools")))
from _policy import PolicyError, load_policy  # noqa: E402

TOOL_MAP = {"Read": ["read_file", "read_many_files"], "Glob": ["glob"], "Grep": ["search_file_content"],
            "LS": ["list_directory"], "Write": ["write_file"], "Edit": ["replace"], "WebFetch": ["web_fetch"],
            "WebSearch": ["google_web_search"], "TodoWrite": ["write_todos"]}
READ_TOOLS = ["read_file", "read_many_files", "glob", "search_file_content", "list_directory"]
WRITE_TOOLS = ["write_file", "replace"]
PATH_KEY = '"(?:file_path|absolute_path|path|dir_path)":"'
CMD_KEY = '"command":"'


def anchors_to_json(rx: str) -> str:
    """Rewrite ^ and $ anchors so a path/command regex works inside a JSON string
    value: ^ -> just after the opening quote, $ -> just before the closing quote.
    Characters inside [...] and escaped characters are left alone. Python's
    scoped (?-i:...) becomes (?:...): Gemini (JavaScript) regexes are
    case-sensitive already and do not accept scoped flags."""
    rx = rx.replace("(?-i:", "(?:")
    out, i, in_class = [], 0, False
    while i < len(rx):
        c = rx[i]
        if c == "\\" and i + 1 < len(rx):
            out.append(rx[i:i + 2])
            i += 2
            continue
        if in_class:
            in_class = c != "]"
            out.append(c)
        elif c == "[":
            in_class = True
            out.append(c)
            if rx[i + 1:i + 2] == "^":
                out.append("^")
                i += 1
        elif c == "^":
            out.append('(?<=")')
        elif c == "$":
            out.append('(?=")')
        else:
            out.append(c)
        i += 1
    return "".join(out)


def outer_body(rx: str) -> str:
    """Strip one leading ^ and trailing $ (the hook anchors allow regexes anyway)."""
    rx = rx[1:] if rx.startswith("^") else rx
    return rx[:-1] if rx.endswith("$") and not rx.endswith("\\$") else rx


def rule(tool: Optional[str], decision: str, priority: int, args: Optional[str] = None, note: str = "") -> Dict:
    r: Dict = {}
    if tool:
        r["toolName"] = tool
    if args:
        r["argsPattern"] = args
    r["decision"] = decision
    r["priority"] = priority
    if note:
        r["_note"] = note
    return r


def build(policy_path: str, agent: str) -> List[Dict]:
    pol = load_policy(policy_path)
    ac = pol.agent(agent)
    cred = [p.pattern for p in pol.patterns["credential_paths"]]
    conf = [p.pattern for p in pol.patterns["config_paths"]]
    deny_list = ac.mode == "deny-list"
    rules: List[Dict] = []
    for server, tools in sorted(ac.mcp_deny.items()):
        for t in tools:
            rules.append(rule(f"{server}__{t}", "deny", 900, note="mcp.deny"))
    for rx in cred + conf:
        for t in WRITE_TOOLS:
            rules.append(rule(t, "deny", 900, f"{PATH_KEY}(?=[^\"]*{anchors_to_json(rx)})", "protected path"))
    for entry in ac.ask:
        words = [re.escape(w) for w in entry.split()]
        rules.append(rule("run_shell_command", "ask_user", 850, CMD_KEY + "[^\"]*" + "[^\"]*".join(rf"\b{w}\b" for w in words), f"ask: {entry}"))
    for server, tools in sorted(ac.mcp_allow.items()):
        for t in tools:
            tw = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+", t)
            if any(e.lower() in [w.lower() for w in tw] for e in ac.ask if " " not in e):
                rules.append(rule(f"{server}__{t}", "ask_user", 850, note="ask list"))
    for p in pol.patterns["dangerous_commands"]:
        rules.append(rule("run_shell_command", "deny", 800, CMD_KEY + "[^\"]*?" + anchors_to_json(p.pattern), "dangerous_commands"))
    for host in ac.exfil_exceptions:
        rules.append(rule("web_fetch", "allow", 760, rf"https?://{re.escape(host)}(?=[/:?\"\s]|$)", "exfil exception"))
    for p in pol.patterns["exfil_domains"]:
        host_rx = anchors_to_json(p.pattern).replace('(?<=")', "").replace('(?=")', "")
        rules.append(rule("web_fetch", "deny", 750, rf"https?://(?:[^/\"\s]*\.)?{host_rx}(?=[/:?\"\s]|$)", "exfil domain"))
    for rx in cred:
        for t in READ_TOOLS:
            rules.append(rule(t, "deny", 700, f"{PATH_KEY}(?=[^\"]*{anchors_to_json(rx)})", "credential path"))
    if deny_list:
        rules.append(rule(None, "allow", 1, note="deny-list mode: allow everything not denied above"))
        return rules
    rules.append(rule("run_shell_command", "deny", 600, CMD_KEY + r'[^"]*(?:;|&|\||`|\$\(|\$\{|>|<|\\n|\\r)', "metacharacters"))
    for tool in ac.tools_allow:
        for t in TOOL_MAP.get(tool, []):
            if t in WRITE_TOOLS:
                for root in ac.write_roots:
                    root_rx = re.escape(root).replace(r"\*", '[^/"]*').replace(r"\?", '[^/"]')
                    rules.append(rule(t, "allow", 500, f"{PATH_KEY}{root_rx}/", "write root"))
            elif t == "web_fetch":
                if "*" in ac.allowed_domains:
                    rules.append(rule(t, "allow", 500))
                for d in ac.allowed_domains:
                    if d != "*":
                        rules.append(rule(t, "allow", 500, rf"https?://{re.escape(d)}(?=[/:?\"\s]|$)", "allowed domain"))
            elif t == "google_web_search":
                if "*" in ac.allowed_domains:
                    rules.append(rule(t, "allow", 500))
            else:
                rules.append(rule(t, "allow", 500))
    for p in ac.shell_allow:
        rules.append(rule("run_shell_command", "allow", 500, CMD_KEY + outer_body(p.pattern) + '"', "exact command"))
    for server, tools in sorted(ac.mcp_allow.items()):
        for t in tools:
            rules.append(rule(f"{server}__{t}", "allow", 500, note="mcp.allow"))
    rules.append(rule(None, "deny", 1, note="deny by default"))
    return rules


def to_toml(rules: List[Dict], agent: str, policy_path: str) -> str:
    lines = [f"# Gemini CLI policy for agent {agent!r}, generated from {policy_path}",
             f"# by adapters/gemini-cli/gen-policy.py at {_dt.datetime.now(_dt.timezone.utc):%Y-%m-%dT%H:%M:%SZ}.",
             "# Do not edit by hand: change the policy file and regenerate. UNVERIFIED field names; see gen-policy.py.",
             "# Install in the ADMIN policy tier, root-owned and not writable by the agent user.", ""]
    for r in rules:
        note = r.pop("_note", "")
        lines.append("[[rule]]" + (f"  # {note}" if note else ""))
        for k, v in r.items():
            lines.append(f"{k} = {json.dumps(v) if isinstance(v, str) else v}")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate a Gemini CLI policy-engine TOML for one agent.")
    ap.add_argument("--agent", required=True)
    ap.add_argument("--policy", default=os.path.join("security", "agent-policy.yaml"))
    ap.add_argument("--out", help="write here instead of stdout")
    args = ap.parse_args()
    try:
        text = to_toml(build(os.path.expanduser(args.policy), args.agent), args.agent, args.policy)
    except PolicyError as exc:
        print(f"gen-policy: policy error: {exc}", file=sys.stderr)
        return 2
    if args.out:
        with open(os.path.expanduser(args.out), "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
