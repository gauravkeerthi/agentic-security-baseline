#!/usr/bin/env python3
"""policy-hook.py: fail-closed pre-tool policy hook (C-F2, C-F4, C-F5, C-I1, C-B5).

Reads one tool call (Claude Code PreToolUse JSON: tool_name, tool_input,
session_id, cwd) on stdin; adapters translate other harnesses to this shape.
Prints a Claude-Code-compatible decision; exit 0 allow/ask, 2 deny (reason on stderr).

Modes (`mode:`): allow-list runs only exact-match shell segments, tools_allow
and mcp.allow; deny-list runs everything except the dangerous tier and logs it
(unlisted MCP tools with ask words are denied; listed ones are gated by
audience_file, attendee_domains and caps). Both modes enforce tools_deny,
mcp.deny, stop files, credential paths, config-path writes, write_roots,
write_deny_extra, inbox_create_only, egress, the ask list, browser origins, caps.

Shell commands are screened segment by segment (_shell.py: ; && || | & ( )
newlines; redirect targets checked; bash/sh/zsh -c, xargs, eval, $(...) and
backticks screened recursively). Every segment must pass; the deny names the
failing one; heredocs, process substitution and bad quoting are unparseable.
Dangerous tier: dangerous-commands, network-to-shell and bypass-flags patterns,
network or decoded output piped into an interpreter, environment dumps piped
or redirected, credential tokens, config writes, exfil hosts, executable
downloads; deny-list adds git remote add|set-url and pushes other than
origin main|master. Scripts run by a segment are allowed when hash-locked,
else scanned (_inspect.py): clean -> allow ("inspected"), findings -> ask or
deny; third-party scripts also go to inspect.reviewer_command when set.

Unlisted agent names use the `paired` profile only in interactive sessions.
Every decision is appended to the audit log (input digest, never the input);
if that fails the call is denied. Any error is a deny.

Usage: policy-hook.py --agent NAME [--policy PATH] [--unattended] [--explain] < call.json
       policy-hook.py --agent NAME --approve-origin URL | --selftest      (see --help)
Env: AGENT_NAME, AGENT_POLICY (default ./security/agent-policy.yaml), AGENT_UNATTENDED=1,
AGENT_ORIGIN_APPROVE=1. In-process: decide(tool_name, tool_input, agent, policy_path, cwd=...).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import datetime as _dt  # noqa: E402
import fcntl  # noqa: E402
import fnmatch  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from typing import Any, Dict, List, Optional  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gates  # noqa: E402
import _inspect  # noqa: E402
import _policy  # noqa: E402
import _shell  # noqa: E402
from _policy import AgentConfig, Policy, PolicyError, first_hit, load_patterns  # noqa: E402

READ_TOOLS = {"Read", "Glob", "Grep", "LS", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
PATH_KEYS = ("file_path", "path", "notebook_path")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
DEFAULT_POLICY = os.path.join(".", "security", "agent-policy.yaml")
MAX_STDIN = 4 * 1024 * 1024
MAX_DEPTH = 4
EXTRA_PATTERNS = ("network-to-shell", "bypass-flags")
SCANNER_PATTERNS = ("credential-paths", "config-paths", "injection-phrases", "exfil-domains", "network-to-shell", "hidden-css")
WRITE_REDIRECTS = {">", ">>", ">|", "<>", "&>", "&>>"}
SAFE_SINKS = {"/dev/null", "/dev/stdout", "/dev/stderr"}
# ponytail: shell-semantics word lists live here, not in patterns/; move them if they start to churn.
WRITERS = {"cp", "mv", "rm", "rmdir", "tee", "touch", "mkdir", "ln", "chmod", "chown", "truncate", "dd", "install",
           "rsync", "patch", "unzip", "tar", "sed", "perl", "awk"}
FETCHERS = {"curl", "wget", "fetch", "http", "https", "xh", "aria2c", "nc", "ncat", "socat", "dig", "nslookup", "host", "ssh"}
DECODERS = {"base64", "xxd", "openssl", "uudecode", "gunzip", "zcat"}
ENV_DUMPERS = {"env", "printenv", "set", "export", "declare", "typeset", "compgen"}


@dataclass
class Decision:
    decision: str  # "allow" | "deny" | "ask"
    reason: str
    rule: str
    cap_class: Optional[str] = None
    detail: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)  # merged into the audit record

    def hook_json(self) -> Dict[str, Any]:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": self.decision,
                                       "permissionDecisionReason": self.reason}}


def _deny(reason: str, rule: str, detail: str = "") -> Decision:
    return Decision("deny", reason, rule, detail=detail)


def _words(name: str) -> List[str]:
    return _gates.words(name)


def _resolve(value: str, cwd: str) -> str:
    return os.path.realpath(os.path.join(cwd, os.path.expanduser(value)))


class _Checker:
    """Evaluation of one call against one agent profile. Side effects only via the caller."""

    def __init__(self, pol: Policy, ac: AgentConfig, cwd: str, session: str, unattended: bool) -> None:
        self.pol, self.ac, self.cwd, self.session, self.unattended = pol, ac, cwd, session, unattended
        self.deny_list = ac.mode == "deny-list"
        # The audit log file and the files the hook writes next to it, never the whole log dir.
        protected = [pol.path, ac.audit_log, os.path.join(ac.audit_dir, "requests"), ac.origins_file,
                     *ac.stop_files, *pol.pattern_paths.values()]
        self.hook_files = [os.path.join(os.path.realpath(ac.audit_dir), g) for g in ("counters-*.json", "browser-*.json")]
        self.protected = [os.path.realpath(p) for p in protected + ([ac.audience_file] if ac.audience_file else [])]
        self.send_words = [e for e in ac.ask + list(pol.defaults.get("ask") or []) if " " not in e]
        pdir = os.path.dirname(pol.pattern_paths["dangerous_commands"])
        self.extra = {}
        for name in EXTRA_PATTERNS:
            path = os.path.join(pdir, f"{name}.txt")
            self.extra[name] = load_patterns(path if os.path.isfile(path) else os.path.join(_policy.DEFAULT_PATTERNS_DIR, f"{name}.txt"))
        cdir = os.path.dirname(pol.pattern_paths["credential_paths"])
        self.scanner_dir = cdir if all(os.path.isfile(os.path.join(cdir, f"{n}.txt")) for n in SCANNER_PATTERNS) \
            else _policy.DEFAULT_PATTERNS_DIR
        self.navigated: Optional[str] = None  # origin to record when a navigation is allowed

    # -- paths --------------------------------------------------------------
    def _cred_hit(self, value: str) -> Optional[str]:
        for cand in (value, _resolve(value, self.cwd)):
            pat = first_hit(self.pol.patterns["credential_paths"], cand)
            if pat:
                return pat.pattern
        return None

    def _protected_hit(self, value: str) -> Optional[str]:
        """Credential, config, write_deny_extra or implicitly protected path."""
        real = _resolve(value, self.cwd)
        for p in self.protected:
            if real == p or real.startswith(p.rstrip("/") + "/"):
                return f"protected by policy: {p}"
        if any(fnmatch.fnmatchcase(real, g) for g in self.hook_files):
            return f"protected by policy: hook state file {real}"
        for cand in (value, real):
            for key in ("credential_paths", "config_paths"):
                pat = first_hit(self.pol.patterns[key], cand)
                if pat:
                    return f"{key}: {pat.pattern}"
            pat = first_hit(self.ac.write_deny_extra, cand)
            if pat:
                return f"write_deny_extra: {pat.pattern}"
        return None

    @staticmethod
    def _under(real: str, roots: List[str]) -> bool:
        for root in roots:
            if not any(c in root for c in "*?["):
                if real.startswith(root.rstrip("/") + "/"):
                    return True
                continue
            rparts, pparts = root.strip("/").split("/"), real.strip("/").split("/")
            if len(pparts) > len(rparts) and all(fnmatch.fnmatchcase(p, r) for p, r in zip(pparts, rparts)):
                return True
        return False

    # -- dispatch ------------------------------------------------------------
    def evaluate(self, tool: str, tin: Dict[str, Any]) -> Decision:
        ac = self.ac
        if tool in ac.tools_deny:
            return _deny(f"{tool} is in tools_deny", "tools_deny")
        if tool.startswith("mcp__"):
            return self._mcp(tool, tin)
        if tool == "Bash":
            cmd = tin.get("command")
            if not isinstance(cmd, str) or not cmd.strip():
                return _deny("Bash without a command string", "bash_input")
            return self._screen(cmd, 0)
        if tool not in ac.tools_allow and not self.deny_list:
            return _deny(f"{tool} is not in tools_allow for {ac.name} (unknown tools are denied)", "unknown_tool")
        if tool in ("WebFetch", "WebSearch"):
            return self._web(tool, tin)
        if tool in READ_TOOLS:
            return self._read(tool, tin)
        if tool in WRITE_TOOLS or any(k in tin for k in PATH_KEYS):
            return self._write(tool, tin)
        return Decision("allow", f"{tool} {'is in tools_allow' if tool in ac.tools_allow else 'allowed (deny-list mode)'}",
                        "tools_allow")

    def _read(self, tool: str, tin: Dict[str, Any]) -> Decision:
        values = [tin[k] for k in (*PATH_KEYS, "glob") if isinstance(tin.get(k), str)]
        if tool == "Glob" and isinstance(tin.get("pattern"), str):
            values += [tin["pattern"], os.path.join(tin.get("path") or self.cwd, tin["pattern"])]
        for value in values:
            hit = self._cred_hit(value)
            if hit:
                return _deny(f"{tool} of a credential path: {value}", "credential_path", hit)
        # ponytail: Grep/Glob over a parent of ~/.ssh still searches it; pair with harness
        # Read-deny rules and a sandbox (C-G4). Upgrade: walk-time filter.
        return Decision("allow", f"{tool} allowed (no credential path)", "read")

    def _write(self, tool: str, tin: Dict[str, Any]) -> Decision:
        paths = [tin[k] for k in PATH_KEYS if k in tin]
        if not paths or not all(isinstance(p, str) and p for p in paths):
            return _deny(f"{tool} without a usable path argument", "write_path")
        where = "inside write_roots"
        for path in paths:
            hit = self._protected_hit(path)
            if hit:
                return _deny(f"{tool} to a protected path: {path}", "protected_path", hit)
            real = _resolve(path, self.cwd)
            if self._under(real, self.ac.inbox_create_only):
                if tool != "Write":
                    return _deny(f"{tool} in a create-only inbox: {path}", "inbox_create_only")
                if os.path.lexists(real):
                    return _deny(f"inbox files are create-only and {path} exists", "inbox_create_only")
                where = "creates a new file in a create-only inbox"
            elif not self._under(real, self.ac.write_roots):
                return _deny(f"{tool} outside write_roots: {path}", "write_roots")
        return Decision("allow", f"{tool} {where}", "write_roots", cap_class="writes")

    def _web(self, tool: str, tin: Dict[str, Any]) -> Decision:
        domains = self.ac.allowed_domains
        if tool == "WebSearch":
            if "*" not in domains:
                return _deny("WebSearch needs network.allowed_domains ['*'] (search queries are egress)", "network")
            return Decision("allow", "WebSearch allowed for an open-web agent", "network", cap_class="web_fetches")
        url = tin.get("url")
        try:
            parts = urlsplit(url) if isinstance(url, str) else None
            host = (parts.hostname or "").rstrip(".").lower() if parts else ""
        except ValueError:
            parts, host = None, ""
        if not parts or parts.scheme not in ("http", "https") or not host:
            return _deny(f"WebFetch with an unusable URL: {url!r}", "network")
        pat = first_hit(self.pol.patterns["exfil_domains"], host)
        if pat:
            return _deny(f"WebFetch to an exfil-friendly host: {host}", "exfil_domain", pat.pattern)
        if "*" in domains or host in domains:
            return Decision("allow", f"host {host} allowed", "network", cap_class="web_fetches")
        return _deny(f"host {host} is not in network.allowed_domains (exact match)", "network")

    # -- MCP, audience, browser ----------------------------------------------------
    def _mcp(self, tool: str, tin: Dict[str, Any]) -> Decision:
        ac = self.ac
        if any(tool == f"mcp__{s}__{t}" for s, ts in ac.mcp_deny.items() for t in ts):
            return _deny(f"{tool} is in mcp.deny", "mcp_deny")
        listed = next((t for s, ts in ac.mcp_allow.items() for t in ts if tool == f"mcp__{s}__{t}"), None)
        name = listed or tool.split("__", 2)[-1]
        words = _words(name)
        ask_entry = next((e for e in ac.ask if self._words_hit(words, e)), None)
        sends = "sends" if any(w.lower() in words for w in self.send_words) else None
        if listed and ask_entry and not self.deny_list:
            d = Decision("ask", f"MCP tool {name} matches ask entry '{ask_entry}'", "ask")
        elif listed:
            d = Decision("allow", f"{tool} is in mcp.allow", "mcp_allow", cap_class=sends)
        elif not self.deny_list:
            return _deny(f"{tool} is not an exact entry in mcp.allow for {ac.name}", "mcp_allow")
        elif ask_entry or sends:
            return _deny(f"{tool} is an unlisted action tool ('{ask_entry or name}'); list it in mcp.allow to permit it",
                         "mcp_action")
        else:
            d = Decision("allow", f"{tool} allowed (deny-list mode)", "mcp_deny_list")
        reason = _gates.audience_reason(ac, tool, tin)
        if reason:
            return _deny(reason, "audience")
        if _gates.is_browser_call(tool, tin):
            decision, why, rule, extra, self.navigated = _gates.browser(ac, tool, tin, self.session, self.unattended)
            if decision == "deny" or (decision == "ask" and d.decision == "allow"):
                return Decision(decision, why, rule, extra=extra)
            d.reason = f"{d.reason}; {why}"
            d.extra.update(extra)
        return d

    @staticmethod
    def _words_hit(words: List[str], entry: str) -> bool:
        ew = [w.lower() for w in entry.split()]
        return any(words[i:i + len(ew)] == ew for i in range(len(words)))

    # -- shell -------------------------------------------------------------------
    def _screen(self, cmd: str, depth: int) -> Decision:
        if depth > MAX_DEPTH:
            return _deny("unparseable: nesting too deep", "unparseable")
        if CONTROL_RE.search(cmd):
            return _deny("control characters in command", "control_chars")
        try:
            segs, subs = _shell.parse(cmd)
        except _shell.Unparseable as exc:
            return _deny(f"unparseable: {exc}", "unparseable")
        if not segs and not subs:
            return _deny("empty command", "unparseable")
        raw = cmd.strip() if len(segs) == 1 and not subs and not segs[0].redirects else None

        def label(i: int) -> str:
            return f"segment {i + 1} `{segs[i].text[:80]}`: " if len(segs) > 1 else ""

        # Pass 1: the dangerous tier, every segment, so the most useful reason wins.
        infos: List[Dict[str, Any]] = []
        for i, seg in enumerate(segs):
            d, info = self._danger(seg, segs, depth)
            if d is not None:
                return _deny(label(i) + d.reason, d.rule, d.detail)
            infos.append(info)
        results: List[Decision] = []
        for sub in subs:
            d = self._screen(sub, depth + 1)
            if d.decision == "deny":
                return _deny(f"command substitution `{sub[:60]}`: {d.reason}", d.rule, d.detail)
            results.append(d)
        for key, pats in (("dangerous_commands", self.pol.patterns["dangerous_commands"]),
                          ("network-to-shell", self.extra["network-to-shell"]), ("bypass-flags", self.extra["bypass-flags"])):
            pat = first_hit(pats, cmd)  # backstop for patterns that span segments
            if pat:
                return _deny(f"whole command matches {key}", "dangerous_command", pat.pattern)
        # Pass 2: ask list, mode (exact allow list or deny-list), script inspection.
        for i, seg in enumerate(segs):
            d = self._mode(seg, infos[i], raw)
            if d.decision == "deny":
                return _deny(label(i) + d.reason, d.rule, d.detail)
            results.append(d)
        pushes = "pushes" if any(r.cap_class == "pushes" for r in results) else None
        asks = [r for r in results if r.decision == "ask"]
        if asks:
            return Decision("ask", asks[0].reason, asks[0].rule, detail=asks[0].detail)
        notes = [r.reason for r in results if r.reason]
        return Decision("allow", "; ".join(notes) or "allowed", results[-1].rule if len(segs) == 1 else "segments",
                        cap_class=pushes, detail=" | ".join(r.detail for r in results if r.detail))

    def _danger(self, seg: _shell.Segment, segs: List[_shell.Segment], depth: int):
        """Dangerous-tier checks for one segment: (deny or None, info for pass 2)."""
        eff = _shell.effective(seg.argv)
        name = os.path.basename(eff[0]) if eff else ""
        info: Dict[str, Any] = {"eff": eff, "name": name, "notes": [], "inner": []}
        if eff and ("$" in eff[0] or "`" in eff[0] or _shell.SUBST in eff[0]):
            return _deny(f"unparseable: command name built at run time ({eff[0][:40]}) cannot be screened", "unparseable"), info
        for key, pats in (("dangerous_commands", self.pol.patterns["dangerous_commands"]),
                          ("network-to-shell", self.extra["network-to-shell"]), ("bypass-flags", self.extra["bypass-flags"])):
            pat = first_hit(pats, seg.regex_text)
            if pat:
                return _deny(f"matches {key}", "dangerous_command", pat.pattern), info
        for tok in seg.argv:
            for cand in [tok] + ([tok.split("=", 1)[1]] if tok.startswith("-") and "=" in tok else []):
                hit = self._cred_hit(cand)
                if hit:
                    return _deny(f"names a credential path: {cand}", "credential_path", hit), info
        writes = [t for op, t in seg.redirects if op in WRITE_REDIRECTS and t not in SAFE_SINKS]
        modifying = name in WRITERS and (name not in ("sed", "perl", "awk") or any(a.startswith("-i") for a in eff[1:]))
        for target in writes + (eff[1:] if modifying else []):
            hit = self._protected_hit(target)
            if hit:
                return _deny(f"writes a protected path: {target}", "protected_path", hit), info
        try:
            inners = _shell.inner_commands(eff)
        except _shell.Unparseable as exc:
            return _deny(f"unparseable: {exc}", "unparseable"), info
        for inner in inners:
            d = self._screen(inner, depth + 1)
            if d.decision == "deny":
                return _deny(f"inner command `{inner[:60]}`: {d.reason}", d.rule, d.detail), info
            info["inner"].append(d)
        reason = self._pipeline(seg, segs, eff, name, writes)
        if reason:
            return _deny(reason, "pipeline"), info
        if self.deny_list and name == "git":
            reason = self._git_rules(eff)
            if reason:
                return _deny(reason, "git"), info
        for host in _inspect.url_hosts(seg.argv):
            if first_hit(self.pol.patterns["exfil_domains"], host):
                return _deny(f"URL host {host} is an exfil-friendly service", "exfil_domain"), info
        out = _inspect.download_output(eff) if name in ("curl", "wget") else None
        if out:
            if self.ac.inspect_downloads and _inspect.executable_download(out):
                return _deny(f"download of an executable file type: {out}", "download"), info
            hit = self._protected_hit(out)
            if hit:
                return _deny(f"download writes a protected path: {out}", "protected_path", hit), info
            writes.append(out)
            info["notes"].append(f"download to {out}")
        info["writes"] = writes
        return None, info

    def _mode(self, seg: _shell.Segment, info: Dict[str, Any], raw: Optional[str]) -> Decision:
        """Ask list, then the agent's mode, then script inspection."""
        ac, eff, name, notes = self.ac, info["eff"], info["name"], list(info["notes"])
        pushes = "pushes" if name == "git" and "push" in eff[1:] else None
        for entry in ac.ask:
            if self._ask_hit(eff or seg.argv, entry):
                return Decision("ask", f"'{entry}' always routes to a human", "ask", cap_class=pushes)
        rule = "deny_list"
        if not self.deny_list:
            wrapper_ok = bool(info["inner"]) and name in _shell.SHELLS | {"eval"} and all(
                r.decision == "allow" for r in info["inner"])
            cands = [seg.text] + ([raw] if raw else [])
            match = next((p for p in ac.shell_allow for c in cands if p.fullmatch(c)), None)
            if not wrapper_ok and not match:
                return _deny("no shell.allow rule matches exactly", "shell_allow")
            for target in info["writes"]:
                if not self._under(_resolve(target, self.cwd), ac.write_roots):
                    return _deny(f"writes outside write_roots: {target}", "write_roots")
            rule = "shell_allow"
        target = _inspect.script_target(eff, [self.cwd, self.pol.fleet_root, os.getcwd()])
        if target and ac.inspect_scripts and name != "eval":
            d = self._inspect_script(target, pushes)
            if d.decision != "allow":
                return d
            notes.append(d.reason)
        notes = notes or ["allowed (deny-list mode)" if self.deny_list else "matches shell.allow"]
        return Decision("allow", "; ".join(notes), rule, cap_class=pushes)

    def _pipeline(self, seg: _shell.Segment, segs: List[_shell.Segment], eff: List[str], name: str,
                  writes: List[str]) -> Optional[str]:
        is_dump = name in ENV_DUMPERS and (name != "env" or len(eff) == 1) and (name != "export" or "-p" in eff)
        if is_dump and writes:
            return f"environment dump redirected to {writes[0]}"
        if seg.pipe_from is None:
            return None
        receiver = name
        if name == "xargs":
            inner = _shell.inner_commands(eff)
            receiver = os.path.basename(inner[0].split()[0]) if inner and inner[0].split() else ""
        j: Optional[int] = seg.pipe_from
        while j is not None:
            up = _shell.effective(segs[j].argv)
            up_name = os.path.basename(up[0]) if up else ""
            if _inspect.INTERPRETER_RE.match(receiver) and (up_name in FETCHERS or up_name in DECODERS):
                return f"pipes the output of `{segs[j].text[:60]}` into an interpreter ({receiver})"
            if up_name in ENV_DUMPERS and (up_name != "env" or len(up) == 1):
                return f"receives an environment dump from `{segs[j].text[:60]}`"
            j = segs[j].pipe_from
        return None

    @staticmethod
    def _git_rules(eff: List[str]) -> Optional[str]:
        args, i = eff[1:], 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree") else 1
        sub, rest = (args[i], args[i + 1:]) if i < len(args) else ("", [])
        if sub == "remote" and rest[:1] and rest[0] in ("add", "set-url", "rename"):
            return f"git remote {rest[0]} (new git remotes are in the dangerous tier)"
        if sub == "push":
            targets = [a for a in rest if not a.startswith("-")]
            if targets not in (["origin", "main"], ["origin", "master"]):
                return "git push to anything but origin main|master"
        return None

    @staticmethod
    def _ask_hit(tokens: List[str], entry: str) -> bool:
        words = entry.split()
        names = [os.path.basename(t) for t in tokens]
        if len(words) == 1:
            return words[0] in names
        for i, n in enumerate(names):
            if n == words[0]:
                rest = iter(names[i + 1:])
                if all(any(w == x for x in rest) for w in words[1:]):
                    return True
        return False

    def _inspect_script(self, path: str, pushes: Optional[str]) -> Decision:
        if not os.path.isfile(path):
            return _deny(f"script {path} not found; cannot inspect", "inspect")
        root = self.pol.fleet_root
        if _inspect.locked(root, path):
            return Decision("allow", f"locked: {path}", "inspect", cap_class=pushes)
        findings = _inspect.scan_findings(path, self.scanner_dir)
        if findings:
            listing = "; ".join(f"{f['rule']} line {f['line']}: {str(f['excerpt'])[:60]}" for f in findings[:3])
            return Decision("ask", f"inspection of {path} found {len(findings)} high finding(s): {listing}", "inspect")
        if self.ac.reviewer_command and not path.startswith(root.rstrip("/") + "/"):
            ok, msg = _inspect.run_reviewer(self.ac.reviewer_command, path)
            if not ok:
                return _deny(f"reviewer rejected {path}: {msg}", "inspect")
        return Decision("allow", f"inspected: {path}", "inspect", cap_class=pushes)


# ------------------------------------------------------------- side effects


def _digest(tool_input: Any) -> str:
    canon = json.dumps(tool_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _check_cap(ac: AgentConfig, cls: str, commit: bool) -> Optional[str]:
    """Deny reason if the daily cap is reached; else count the call. One counter
    file per agent per UTC day next to the audit log, updated under flock."""
    cap = ac.caps.get(cls)
    if cap is None:
        return None
    path = os.path.join(ac.audit_dir, f"counters-{ac.name}-{_now():%Y-%m-%d}.json")
    if not commit and not os.path.exists(path):
        return None if cap > 0 else f"daily cap reached: {cls} 0/{cap}"
    os.makedirs(ac.audit_dir, mode=0o750, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o640)
    with os.fdopen(fd, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        text = fh.read()
        counts = json.loads(text) if text.strip() else {}
        used = int(counts.get(cls, 0))
        if used >= cap:
            return f"daily cap reached: {cls} {used}/{cap}"
        if commit:
            counts[cls] = used + 1
            fh.seek(0)
            fh.truncate()
            fh.write(json.dumps(counts, sort_keys=True))
            fh.flush()
            os.fsync(fh.fileno())
    return None


def _write_request(ac: AgentConfig, tool: str, tin: Any, session: str, cwd: str, reason: str) -> str:
    req_dir = os.path.join(ac.audit_dir, "requests")
    os.makedirs(req_dir, mode=0o750, exist_ok=True)
    now = _now()
    path = os.path.join(req_dir, f"{now:%Y%m%dT%H%M%S%fZ}-{ac.name}-{_digest(tin)[:12]}.json")
    # The request carries the raw input on purpose: a human must see what is asked.
    body = {"ts": now.isoformat(), "agent": ac.name, "session": session, "tool": tool,
            "tool_input": tin, "cwd": cwd, "reason": reason}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(body, fh, indent=2, default=str)
    return path


def resolve_policy_path(policy_path: Optional[str]) -> str:
    return os.path.expanduser(policy_path or os.environ.get("AGENT_POLICY") or DEFAULT_POLICY)


def decide(tool_name: Any, tool_input: Any, agent: Optional[str], policy_path: Optional[str] = None, *,
           cwd: Optional[str] = None, session_id: str = "", unattended: Optional[bool] = None,
           dry_run: bool = False) -> Decision:
    """Decide one tool call. Never raises: any error is a deny."""
    try:
        return _decide(tool_name, tool_input, agent, policy_path, cwd, session_id, unattended, dry_run)
    except Exception as exc:  # fail closed on anything unexpected
        return _deny(f"hook error: {type(exc).__name__}: {exc}", "hook_error")


def _decide(tool: Any, tin: Any, agent: Optional[str], policy_path: Optional[str], cwd: Optional[str],
            session: str, unattended: Optional[bool], dry_run: bool) -> Decision:
    agent = agent or os.environ.get("AGENT_NAME")
    if not agent:
        return _deny("no agent name (--agent or AGENT_NAME)", "config")
    if unattended is None:
        unattended = os.environ.get("AGENT_UNATTENDED") == "1"
    try:
        pol = _policy.load_policy(resolve_policy_path(policy_path))
        if unattended and agent not in pol.defined_agents:
            # The paired fallback assumes a human in the session; unattended runs must be named.
            return _deny(f"unknown agent {agent!r}: unattended agents must be listed under agents:", "unknown_agent")
        ac = pol.agent(agent)
    except PolicyError as exc:
        return _deny(f"policy error: {exc}", "policy_error")
    cwd = os.path.abspath(cwd) if isinstance(cwd, str) and cwd else os.getcwd()
    chk = None
    stopped = next((f for f in ac.stop_files if os.path.lexists(f)), None)
    if not isinstance(tool, str) or not tool:
        d = _deny("missing tool_name", "input")
    elif not isinstance(tin, dict):
        d = _deny("tool_input must be an object", "input")
    elif stopped:
        d = _deny(f"stopped: stop file {stopped} exists", "stop_file")
    else:
        chk = _Checker(pol, ac, cwd, session, unattended)
        d = chk.evaluate(tool, tin)
    if d.decision == "ask" and unattended:
        where = "(dry run, not written)" if dry_run else _write_request(ac, tool, tin, session, cwd, d.reason)
        d = Decision("deny", f"{d.reason}; unattended, so denied; approval request: {where}", "ask_unattended",
                     detail=d.detail)
    if d.decision == "allow" and d.cap_class:  # a human answers "ask"; caps bound autonomy
        over = _check_cap(ac, d.cap_class, commit=not dry_run)
        if over:
            d = _deny(over, "cap", d.cap_class)
    if not dry_run:
        if d.decision == "allow" and d.extra.get("approve_origin"):
            _gates.approve_origin(ac, d.extra["approve_origin"])
        if d.decision == "allow" and chk is not None and chk.navigated:
            _gates.record_navigation(ac, session, chk.navigated, tin)
        rec = {"ts": _now().isoformat(), "agent": ac.name, "session": session, "tool": tool, "mode": ac.mode,
               "input_sha256": _digest(tin), "decision": d.decision, "reason": d.reason, "rule": d.rule, **d.extra}
        try:
            _gates.append_line(ac.audit_log, json.dumps(rec, sort_keys=True, ensure_ascii=False))
        except OSError as exc:
            return _deny(f"audit log not writable ({exc}); denying", "audit_log")
    return d


# ---------------------------------------------------------------------- CLI

def _emit(d: Decision) -> None:
    print(json.dumps(d.hook_json()))
    if d.decision == "deny":
        print(f"policy-hook: deny: {d.reason}", file=sys.stderr)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Fail-closed pre-tool policy hook. Reads a PreToolUse JSON call on stdin.")
    ap.add_argument("--agent", help="agent name (default: $AGENT_NAME)")
    ap.add_argument("--policy", help="policy file (default: $AGENT_POLICY or ./security/agent-policy.yaml)")
    ap.add_argument("--unattended", action="store_true", help="ask becomes deny + request file (or AGENT_UNATTENDED=1)")
    ap.add_argument("--explain", action="store_true", help="dry run: print the rule that fired; no log, counters or approvals")
    ap.add_argument("--approve-origin", metavar="URL", help="add URL's origin to the agent's browser origins file and exit")
    ap.add_argument("--selftest", action="store_true", help="run built-in sample calls and exit")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        if exc.code in (0, None):
            return 0
        _emit(_deny("hook usage error", "usage"))
        return 2
    if args.selftest:
        import _selftest
        return _selftest.run(decide)
    if args.approve_origin:
        try:
            ac = _policy.load_policy(resolve_policy_path(args.policy)).agent(args.agent or os.environ.get("AGENT_NAME") or "")
            print(f"approved {_gates.approve_origin(ac, args.approve_origin)} in {ac.origins_file}")
            return 0
        except (PolicyError, ValueError, OSError) as exc:
            print(f"policy-hook: cannot approve origin: {exc}", file=sys.stderr)
            return 2
    try:
        raw = sys.stdin.read(MAX_STDIN + 1)
        if len(raw) > MAX_STDIN:
            raise ValueError("input larger than 4 MiB")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("payload is not an object")
    except (ValueError, UnicodeDecodeError) as exc:
        _emit(_deny(f"malformed hook input: {exc}", "input"))
        return 2
    d = decide(payload.get("tool_name"), payload.get("tool_input"), args.agent, args.policy,
               cwd=payload.get("cwd"), session_id=str(payload.get("session_id") or ""),
               unattended=True if args.unattended else None, dry_run=args.explain)
    _emit(d)
    if args.explain:
        print(f"decision: {d.decision}\nrule:     {d.rule}\nreason:   {d.reason}\nmatched:  {d.detail or '-'}",
              file=sys.stderr)
    return 0 if d.decision in ("allow", "ask") else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # fail closed, including KeyboardInterrupt
        _emit(_deny(f"hook crashed: {type(exc).__name__}", "hook_error"))
        sys.exit(2)
