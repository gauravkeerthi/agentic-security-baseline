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
failing one; heredoc bodies are data unless an interpreter consumes them (then
code); process substitution and bad quoting are unparseable.
Dangerous tier: dangerous-commands, network-to-shell and bypass-flags patterns,
network or decoded output piped into an interpreter, environment dumps piped
or redirected, credential tokens, config writes, exfil hosts, executable
downloads; deny-list adds git remote add|set-url and pushes other than
origin main|master. Scripts run by a segment are allowed when hash-locked,
else scanned (_inspect.py): clean -> allow ("inspected"), findings -> ask or
deny; third-party scripts also go to inspect.reviewer_command when set.

Implicit write roots (scratchpads, $TMPDIR, harness memory, ~/.cache) always
apply; scripts under write roots are self-authored and not inspected. Attended
deny-list sessions ask, not deny, for credentials outside the core set.
Unlisted agent names use the `paired` profile only in interactive sessions.
Every decision is appended to the audit log (input digest, never the input);
if that fails the call is denied. Any error is a deny.

Usage: policy-hook.py --agent NAME [--profile BLOCK] [--policy PATH] [--unattended] [--explain] < call.json
       policy-hook.py --selftest
Env: AGENT_NAME, AGENT_PROFILE, AGENT_POLICY (default ./security/agent-policy.yaml), AGENT_UNATTENDED=1.
In-process: decide(tool_name, tool_input, agent, policy_path, cwd=...).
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
from typing import Any, Dict, List, Optional  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _gates  # noqa: E402
import _policy  # noqa: E402
import _send  # noqa: E402
from _screening import Decision, ScreeningMixin, _deny, _resolve, join_reasons  # noqa: E402
from _policy import AgentConfig, Policy, PolicyError, first_hit, load_patterns  # noqa: E402

READ_TOOLS = {"Read", "Glob", "Grep", "LS", "NotebookRead"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
PATH_KEYS = ("file_path", "path", "notebook_path")
WRITE_KEYS = ("file_path", "notebook_path")
WRITE_NAME_RE = re.compile(r"write|edit|save|create_file|append", re.IGNORECASE)
DEFAULT_POLICY = os.path.join(".", "security", "agent-policy.yaml")
MAX_STDIN = 4 * 1024 * 1024
EXTRA_PATTERNS = ("network-to-shell", "bypass-flags")
SCANNER_PATTERNS = ("credential-paths", "config-paths", "injection-phrases", "exfil-domains", "network-to-shell", "hidden-css")
# Credential locations that always deny, even with a human present: keys, cloud
# credentials and harness logins (plus the fleet's own ~/.config dir, derived).
# ponytail: a constant, not a pattern file; move it if fleets need to tune it.
CORE_CREDENTIALS = [re.compile(p, re.IGNORECASE) for p in (
    r"(^|/)\.ssh(/|$)", r"(^|/)\.aws(/|$)", r"(^|/)\.claude/\.credentials\.json$", r"(^|/)\.claude\.json$",
    r"(^|/)\.codex/auth\.json$", r"(^|/)\.gemini/(oauth_creds|google_accounts|mcp-oauth-tokens)",
    r"(^|/)\.config/github-copilot(/|$)", r"(^|/)\.copilot(/|$)", r"(^|/)\.openclaw/(credentials|auth|secrets)")]


def implicit_roots() -> List[str]:
    """Always-writable roots, both modes: session scratchpads, harness memory and
    tool-result dirs, ~/.cache and $TMPDIR. Config and credential denies still apply."""
    home = os.path.realpath(os.path.expanduser("~"))
    roots = ["/private/tmp/claude-*", "/tmp/claude-*", f"{home}/.claude/projects/*/memory",
             f"{home}/.claude/projects/*/tool-results", f"{home}/.codex/memory", f"{home}/.gemini/memory", f"{home}/.cache"]
    if os.environ.get("TMPDIR"):
        roots.append(os.path.realpath(os.environ["TMPDIR"]))
    return roots


def _words(name: str) -> List[str]:
    return _gates.words(name)


class _Checker(ScreeningMixin):
    """Evaluation of one call against one agent profile. Side effects only via the caller."""

    def __init__(self, pol: Policy, ac: AgentConfig, cwd: str, session: str, unattended: bool,
                 suppressed: Optional[set] = None) -> None:
        self.pol, self.ac, self.cwd, self.session, self.unattended = pol, ac, cwd, session, unattended
        self.suppressed = set(suppressed or ())  # features switched off or being monitored
        self.deny_list = ac.mode == "deny-list"
        # The audit log file and the files the hook writes next to it, never the whole log dir.
        protected = [pol.path, ac.audit_log, os.path.join(ac.audit_dir, "requests"), ac.origins_file,
                     ac.approved_downloads, *ac.stop_files, *pol.pattern_paths.values()]
        self.hook_files = [os.path.join(os.path.realpath(ac.audit_dir), g) for g in ("counters-*.json", "browser-*.json")]
        self.protected = [os.path.realpath(p) for p in protected + ([ac.audience_file] if ac.audience_file else [])]
        self.send_words = [e for e in ac.ask + list(pol.defaults.get("ask") or []) if " " not in e]
        pdir = os.path.dirname(pol.pattern_paths["dangerous_commands"])
        self.extra = {}
        for name in EXTRA_PATTERNS:
            path = os.path.join(pdir, f"{name}.txt")
            self.extra[name] = load_patterns(path if os.path.isfile(path) else os.path.join(_policy.DEFAULT_PATTERNS_DIR, f"{name}.txt"))
        # (pattern, markers, source) for segment screening; see patterns/dangerous-commands.txt.
        marks = _policy.pattern_markers(pol.pattern_paths["dangerous_commands"])

        def tagged(m: set) -> str:
            return next((t[1:] for t in m if t.startswith("@")), "run_safety")

        self.rules = [(p, marks.get(p.pattern, set()), "dangerous_commands", tagged(marks.get(p.pattern, set())))
                      for p in pol.patterns["dangerous_commands"]]
        self.rules += [(p, set(), "network-to-shell", "run_safety") for p in self.extra["network-to-shell"]]
        self.rules += [(p, {"anywhere"}, "bypass-flags", "run_safety") for p in self.extra["bypass-flags"]]
        self.attended_dl = self.deny_list and not unattended
        ext_file = os.path.join(pdir, "dangerous-extensions.txt")
        ext_file = ext_file if os.path.isfile(ext_file) else os.path.join(_policy.DEFAULT_PATTERNS_DIR, "dangerous-extensions.txt")
        self.dangerous_exts = [e.lower().lstrip(".") for e in _gates.read_list(ext_file)]
        secret_file = os.path.join(pdir, "secret-patterns.txt")
        self.secrets = _policy.load_named_patterns(
            secret_file if os.path.isfile(secret_file) else os.path.join(_policy.DEFAULT_PATTERNS_DIR, "secret-patterns.txt"))
        cdir = os.path.dirname(pol.pattern_paths["credential_paths"])
        self.scanner_dir = cdir if all(os.path.isfile(os.path.join(cdir, f"{n}.txt")) for n in SCANNER_PATTERNS) \
            else _policy.DEFAULT_PATTERNS_DIR
        self.navigated: Optional[str] = None  # origin to record when a navigation is allowed
        self.roots = ac.write_roots + implicit_roots()
        home_config = os.path.join(os.path.realpath(os.path.expanduser("~")), ".config")
        self.fleet_config = {os.path.join(home_config, os.path.basename(pol.fleet_root))} | {
            os.path.dirname(os.path.realpath(f)) for f in ac.stop_files if f.startswith(home_config + "/")}

    # -- paths --------------------------------------------------------------
    def _path_forms(self, value: str) -> List[str]:
        """The absolute path and, inside the fleet, the fleet-relative path (no
        leading slash), so a pattern anchored with ^ anchors to the fleet root."""
        real = _resolve(value, self.cwd)
        root = self.pol.fleet_root.rstrip("/") + "/"
        return [real] + ([real[len(root):]] if real.startswith(root) else [])

    def _cred_hit(self, value: str) -> Optional[str]:
        for cand in self._path_forms(value):
            pat = first_hit(self.pol.patterns["credential_paths"], cand)
            if pat:
                return pat.pattern
        return None

    def _cred_verdict(self, value: str, what: str) -> Optional[Decision]:
        """None, or deny / ask for a credential path. Attended deny-list sessions ask
        for credentials outside the always-denied set (another repo's .env.local)."""
        hit = self._cred_hit(value)
        if not hit:
            return None
        real = _resolve(value, self.cwd)
        core = any(r.search(c) for r in CORE_CREDENTIALS for c in (value, real)) or any(
            real == d or real.startswith(d + "/") for d in self.fleet_config)
        if self.deny_list and not self.unattended and not core:
            return Decision("ask", f"{what} a credential path: {value}; a human must approve", "credential_path", detail=hit)
        return _deny(f"{what} a credential path: {value}", "credential_path", hit)

    def _exfil(self, host: str) -> Optional[str]:
        if host in self.ac.exfil_exceptions:
            return None
        pat = first_hit(self.pol.patterns["exfil_domains"], host)
        return pat.pattern if pat else None

    def _protected_hit(self, value: str, cred: bool = True) -> Optional[str]:
        """Config, write_deny_extra, implicitly protected and (if cred) credential path."""
        real = _resolve(value, self.cwd)
        for p in self.protected:
            if real == p or real.startswith(p.rstrip("/") + "/"):
                return f"protected by policy: {p}"
        if any(fnmatch.fnmatchcase(real, g) for g in self.hook_files):
            return f"protected by policy: hook state file {real}"
        for cand in self._path_forms(value):
            for key in ("credential_paths", "config_paths") if cred else ("config_paths",):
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
        named_write = bool(WRITE_NAME_RE.search(tool)) and "path" in tin  # e.g. save_file(path=...), not TodoWrite
        if tool in WRITE_TOOLS or any(k in tin for k in WRITE_KEYS) or named_write:
            return self._write(tool, tin)
        if isinstance(tin.get("path"), str):  # a bare path on another tool is read-like, not a write
            verdict = self._g(self._cred_verdict(tin["path"], f"{tool} of"))
            if verdict:
                return verdict
        return Decision("allow", f"{tool} {'is in tools_allow' if tool in ac.tools_allow else 'allowed (deny-list mode)'}",
                        "tools_allow")

    def _read(self, tool: str, tin: Dict[str, Any]) -> Decision:
        values = [tin[k] for k in (*PATH_KEYS, "glob") if isinstance(tin.get(k), str)]
        if tool == "Glob" and isinstance(tin.get("pattern"), str):
            values += [tin["pattern"], os.path.join(tin.get("path") or self.cwd, tin["pattern"])]
        for value in values:
            verdict = self._g(self._cred_verdict(value, f"{tool} of"))
            if verdict:
                return verdict
        # ponytail: Grep/Glob over a parent of ~/.ssh still searches it; pair with harness
        # Read-deny rules and a sandbox (C-G4). Upgrade: walk-time filter.
        return Decision("allow", f"{tool} allowed (no credential path)", "read")

    def _write(self, tool: str, tin: Dict[str, Any]) -> Decision:
        paths = [tin[k] for k in PATH_KEYS if k in tin]
        if not paths or not all(isinstance(p, str) and p for p in paths):
            return _deny(f"{tool} without a usable path argument", "write_path")
        where = "inside write_roots"
        for path in paths:
            hit = self._protected_hit(path, cred=False)
            d = self._g(_deny(f"{tool} to a protected path: {path}", "protected_path", hit)) if hit else None
            d = d or self._g(self._cred_verdict(path, f"{tool} to"))
            if d:
                return d
            real = _resolve(path, self.cwd)
            if self._under(real, self.ac.inbox_create_only):
                if tool != "Write":
                    d = self._g(_deny(f"{tool} in a create-only inbox: {path}", "inbox_create_only"))
                elif os.path.lexists(real):
                    d = self._g(_deny(f"inbox files are create-only and {path} exists", "inbox_create_only"))
                if d:
                    return d
                where = "creates a new file in a create-only inbox"
            elif not self._under(real, self.roots):
                d = self._g(_deny(f"{tool} outside write_roots: {path}", "write_roots"))
                if d:
                    return d
        return Decision("allow", f"{tool} {where}", "write_roots", cap_class="writes")

    def _web(self, tool: str, tin: Dict[str, Any]) -> Decision:
        """Reads are free for any host; only data leaving through the URL is guarded."""
        if tool == "WebSearch":
            return Decision("allow", "WebSearch is a read", "read", cap_class="web_fetches")
        url = tin.get("url")
        try:
            parts = urlsplit(url) if isinstance(url, str) else None
            host = (parts.hostname or "").rstrip(".").lower() if parts else ""
        except ValueError:
            parts, host = None, ""
        if not parts or parts.scheme not in ("http", "https") or not host:
            return _deny(f"WebFetch with an unusable URL: {url!r}", "input")
        d = self._g(self._secret(url, "WebFetch URL")) or self._g(self._url_send(url, False, "WebFetch"))
        if d:
            return d
        return Decision("allow", f"WebFetch of {host} is a read", "read", cap_class="web_fetches")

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
            d = Decision("ask", f"MCP tool {name} matches ask entry '{ask_entry}'", "ask", feature="recipients")
        elif listed:
            d = Decision("allow", f"{tool} is in mcp.allow", "mcp_allow", cap_class=sends)
        elif not self.deny_list:
            return _deny(f"{tool} is not an exact entry in mcp.allow for {ac.name}", "mcp_allow")
        elif ask_entry or sends:
            d = self._g(self._soft(_deny(f"{tool} is an unlisted action tool ('{ask_entry or name}'); "
                                         "list it in mcp.allow to permit it", "mcp_action")))
            if d:
                return d
            d = Decision("allow", f"{tool} allowed (recipients feature off)", "mcp_deny_list")
        else:
            d = Decision("allow", f"{tool} allowed (deny-list mode)", "mcp_deny_list")
        if d.decision == "ask" and d.feature in self.suppressed:
            d = Decision("allow", f"{tool} is in mcp.allow", "mcp_allow", cap_class=sends)
        text = _send.mcp_send_text(words, tin)
        if tool in _gates.BROWSER_SCRIPT:
            text = json.dumps(tin, sort_keys=True)
        gated = self._g(self._secret(text, f"{name} input")) if text else None
        if gated:
            return gated
        reason = _gates.audience_reason(ac, tool, tin)
        gated = self._g(_deny(reason, "audience")) if reason else None
        if gated:
            return gated
        if _gates.is_browser_call(tool, tin):
            decision, why, rule, extra, self.navigated = _gates.browser(ac, tool, tin, self.session, self.unattended)
            b = Decision(decision, why, rule, extra=extra)
            if decision == "deny" and "no known tab origin" in why:
                b = self._soft(b)
            b = self._g(b)
            if b and (b.decision == "deny" or (b.decision == "ask" and d.decision == "allow")):
                return b
            d.reason = f"{d.reason}; {why}"
            d.extra.update(extra)
        return d

    @staticmethod
    def _words_hit(words: List[str], entry: str) -> bool:
        ew = [w.lower() for w in entry.split()]
        return any(words[i:i + len(ew)] == ew for i in range(len(words)))

    # -- shell -------------------------------------------------------------------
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
           dry_run: bool = False, profile: Optional[str] = None) -> Decision:
    """Decide one tool call. Never raises: any error is a deny."""
    try:
        return _decide(tool_name, tool_input, agent, policy_path, cwd, session_id, unattended, dry_run, profile)
    except Exception as exc:  # fail closed on anything unexpected
        return _deny(f"hook error: {type(exc).__name__}: {exc}", "hook_error")


def _decide(tool: Any, tin: Any, agent: Optional[str], policy_path: Optional[str], cwd: Optional[str],
            session: str, unattended: Optional[bool], dry_run: bool, profile: Optional[str] = None) -> Decision:
    agent = agent or os.environ.get("AGENT_NAME")
    profile = profile or os.environ.get("AGENT_PROFILE") or None
    if not agent:
        return _deny("no agent name (--agent or AGENT_NAME)", "config")
    if unattended is None:
        unattended = os.environ.get("AGENT_UNATTENDED") == "1"
    try:
        pol = _policy.load_policy(resolve_policy_path(policy_path))
        if unattended and agent not in pol.defined_agents and not profile:
            # The paired fallback assumes a human in the session; unattended runs must be named
            # (or name their profile explicitly with --profile).
            return _deny(f"unknown agent {agent!r}: unattended agents must be listed under agents:", "unknown_agent")
        ac = pol.agent(agent, profile)
    except PolicyError as exc:
        return _deny(f"policy error: {exc}", "policy_error")
    cwd = os.path.abspath(cwd) if isinstance(cwd, str) and cwd else os.getcwd()
    chk = None
    state = ac.features
    suppressed = {f for f in _policy.FEATURES if state.get(f) == "off"}
    monitored: List[Decision] = []  # what a monitored feature would have done
    stopped = next((f for f in ac.stop_files if os.path.lexists(f)), None) if "kill_switch" not in suppressed else None
    if not isinstance(tool, str) or not tool:
        d = _deny("missing tool_name", "input")
    elif not isinstance(tin, dict):
        d = _deny("tool_input must be an object", "input")
    else:
        d = _deny(f"stopped: stop file {stopped} exists", "stop_file") if stopped else None
        if d is not None and state.get("kill_switch") == "monitor":
            monitored.append(d)
            d = None
        while d is None or (d.decision != "allow" and state.get(d.feature) == "monitor" and d.feature not in suppressed):
            if d is not None:  # monitor: note it, switch the feature off, look again
                monitored.append(d)
                suppressed.add(d.feature)
            chk = _Checker(pol, ac, cwd, session, unattended, suppressed)
            d = chk.evaluate(tool, tin)
    if d.decision == "ask" and unattended:
        where = "(dry run, not written)" if dry_run else _write_request(ac, tool, tin, session, cwd, d.reason)
        d = d.relabel(f"{d.reason}; unattended, so denied; approval request: {where}", "deny")
        d.rule = "ask_unattended"  # the feature stays that of the original ask
    if d.decision == "allow" and d.cap_class and state.get("caps") != "off":  # caps bound autonomy
        over = _check_cap(ac, d.cap_class, commit=not dry_run)
        if over and state.get("caps") == "monitor":
            monitored.append(_deny(over, "cap", d.cap_class))
        elif over:
            d = _deny(over, "cap", d.cap_class)
    if d.decision == "allow" and monitored:
        d = d.relabel(join_reasons([d.reason, f"monitor: would {monitored[0].decision} ({monitored[0].feature}): "
                                              f"{monitored[0].reason}"]))
        d.extra.update({"would": monitored[0].decision, "feature": monitored[0].feature, "would_reason": monitored[0].reason})
    if not dry_run:
        if d.decision == "allow" and chk is not None and chk.navigated:
            _gates.record_navigation(ac, session, chk.navigated, tin)
        rec = {"ts": _now().isoformat(), "agent": ac.name, "session": session, "tool": tool, "mode": ac.mode,
               "input_sha256": _digest(tin), "decision": d.decision, "reason": d.reason, "rule": d.rule,
               "feature": d.feature, **d.extra}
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
    ap.add_argument("--profile", help="resolve this agents: block instead of the agent's own; the audit log stays "
                                      "the agent's (default: $AGENT_PROFILE)")
    ap.add_argument("--unattended", action="store_true", help="ask becomes deny + request file (or AGENT_UNATTENDED=1)")
    ap.add_argument("--explain", action="store_true", help="dry run: print the rule that fired; no log, counters or approvals")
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
               unattended=True if args.unattended else None, dry_run=args.explain, profile=args.profile)
    _emit(d)
    if args.explain:
        try:
            for w in sorted(set(_policy.load_policy(resolve_policy_path(args.policy)).warnings)):
                print(f"warning:  {w}", file=sys.stderr)
        except PolicyError:
            pass
        feature = d.extra.get("feature", d.feature)
        print(f"decision: {d.decision}\nfeature:  {feature}\nrule:     {d.rule}\nreason:   {d.reason}\n"
              f"matched:  {d.detail or '-'}", file=sys.stderr)
    return 0 if d.decision in ("allow", "ask") else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except BaseException as exc:  # fail closed, including KeyboardInterrupt
        _emit(_deny(f"hook crashed: {type(exc).__name__}", "hook_error"))
        sys.exit(2)
