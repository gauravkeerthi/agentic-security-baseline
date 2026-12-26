"""Recipient and browser gates for policy-hook.py (C-B5, C-F2).

audience_reason(): audience_file and attendee_domains checks for MCP calls.
browser(): first-use origin approval for navigation and approved-origin-only
script execution, with per-session tab origins kept next to the audit log.
Gates return plain values; the hook turns them into decisions and logs them.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

from _policy import AgentConfig

AUDIENCE_FIELDS = {"chatId", "chat_id", "to", "recipients", "members"}
# Only calls that send or change something are audience-gated; reads with a chatId are not.
SEND_CLASS_WORDS = {"send", "reply", "create", "post", "update", "forward", "invite"}
ATTENDEE_CLASS_WORDS = {"create", "update"}
INLINE_COMMENT_RE = re.compile(r"\s+#.*$")
# ponytail: browser servers by name; add yours here (or make it a policy key) if you run another.
BROWSER_PREFIXES = ("mcp__claude-in-chrome__", "mcp__playwright__")
BROWSER_NAV = {"mcp__claude-in-chrome__navigate", "mcp__playwright__browser_navigate"}
BROWSER_SCRIPT = {"mcp__claude-in-chrome__javascript_tool", "mcp__playwright__browser_evaluate"}

# (decision, reason, rule, extra audit fields, origin navigated to or None)
GateResult = Tuple[str, str, str, Dict[str, Any], Optional[str]]


def origin(url: Any) -> Optional[str]:
    """scheme://host[:port] for an http(s) URL or bare host, else None."""
    if not isinstance(url, str):
        return None
    if "://" not in url:
        url = "https://" + url.strip()
    try:
        parts = urlsplit(url.strip())
        host, port = (parts.hostname or "").rstrip(".").lower(), parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host:
        return None
    default = {"http": 80, "https": 443}[parts.scheme]
    return f"{parts.scheme}://{host}" + (f":{port}" if port and port != default else "")


def read_list(path: str) -> List[str]:
    """Non-blank lines; "#" at line start or after whitespace starts a comment."""
    with open(path, encoding="utf-8") as fh:
        lines = [INLINE_COMMENT_RE.sub("", ln).strip() for ln in fh if not ln.lstrip().startswith("#")]
    return [ln for ln in lines if ln]


def words(name: str) -> List[str]:
    """transitionIssue -> [transition, issue]; send-chat-message -> [send, chat, message]."""
    return [w.lower() for w in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+", name)]


def append_line(path: str, line: str, mode: int = 0o640) -> None:
    """Append one line with a single O_APPEND write."""
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    data = (line.rstrip("\n") + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode)
    try:
        if os.write(fd, data) != len(data):
            raise OSError(f"short write to {path}")
    finally:
        os.close(fd)


def _find_keys(obj: Any, keys: set) -> Iterator[Any]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in keys:
                yield v
            yield from _find_keys(v, keys)
    elif isinstance(obj, list):
        for v in obj:
            yield from _find_keys(v, keys)


def _ids(value: Any) -> Optional[List[str]]:
    """Recipient ids/addresses from a str, list, or {id|address|email|emailAddress} objects; None if unrecognised."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: List[str] = []
        for v in value:
            got = _ids(v)
            if got is None:
                return None
            out += got
        return out
    if isinstance(value, dict):
        for key in ("id", "chatId", "address", "email", "userPrincipalName"):
            if isinstance(value.get(key), str):
                return [value[key]]
        if isinstance(value.get("emailAddress"), dict):
            return _ids(value["emailAddress"])
    return None


def audience_reason(ac: AgentConfig, tool: str, tin: Dict[str, Any]) -> Optional[str]:
    """Deny reason if a send/create-class call reaches outside the agent's audience."""
    tool_words = set(words(tool.split("__", 2)[-1]))
    values = list(_find_keys(tin, AUDIENCE_FIELDS)) if tool_words & SEND_CLASS_WORDS else []
    if values and ac.audience_file:
        if not os.path.isfile(ac.audience_file):
            return f"audience_file {ac.audience_file} is missing; recipient calls are denied"
        allowed = set(read_list(ac.audience_file))
        for v in values:
            ids = _ids(v)
            if ids is None:
                return "recipient field in an unrecognised shape; denied"
            bad = [i for i in ids if i not in allowed]
            if bad:
                return f"recipient(s) not in audience_file: {', '.join(bad[:3])}"
    if ac.attendee_domains and tool_words & ATTENDEE_CLASS_WORDS:
        for v in _find_keys(tin, {"attendees"}):
            addrs = _ids(v)
            if addrs is None:
                return "attendees in an unrecognised shape; denied"
            for a in addrs:
                dom = a.rsplit("@", 1)[-1].lower() if "@" in a else ""
                if not any(dom == d or dom.endswith("." + d) for d in ac.attendee_domains):
                    return f"attendee {a} is outside attendee_domains"
    return None


def is_browser_call(tool: str, tin: Dict[str, Any]) -> bool:
    return tool.startswith(BROWSER_PREFIXES) and (tool in BROWSER_NAV | BROWSER_SCRIPT or isinstance(tin.get("url"), str))


def session_file(ac: AgentConfig, session: str) -> str:
    sid = re.sub(r"[^A-Za-z0-9_.-]", "_", session)[:64] or "nosession"
    return os.path.join(ac.audit_dir, f"browser-{ac.name}-{sid}.json")


def approved(ac: AgentConfig) -> set:
    f = ac.origins_file
    return {o for o in (origin(x) for x in read_list(f)) if o} if os.path.isfile(f) else set()


def browser(ac: AgentConfig, tool: str, tin: Dict[str, Any], session: str, unattended: bool) -> GateResult:
    if tool in BROWSER_SCRIPT:
        org = origin(tin.get("url"))
        if org is None:
            try:
                with open(session_file(ac, session), encoding="utf-8") as fh:
                    state = json.load(fh)
                org = (state.get("tabs") or {}).get(str(tin.get("tabId"))) or state.get("last")
            except (OSError, ValueError):
                org = None
        if org is None:
            return "deny", "browser script with no known tab origin", "browser_script", {}, None
        host = urlsplit(org).hostname or ""
        if host in ac.script_deny_origins:
            return "deny", f"script execution is always denied on {host}", "browser_script", {}, None
        if org not in approved(ac):
            return "deny", f"script execution on unapproved origin {org}", "browser_script", {}, None
        body = next((tin[k] for k in ("text", "function", "script", "code", "expression") if k in tin), tin)
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()
        return "allow", f"script on approved origin {org}", "browser_script", {"script_sha256": digest}, None
    org = origin(tin.get("url"))
    if org is None:
        return "deny", f"browser navigation to an unusable URL: {tin.get('url')!r}", "browser_origin", {}, None
    if org in approved(ac):
        return "allow", f"origin {org} approved", "browser_origin", {}, org
    if os.environ.get("AGENT_ORIGIN_APPROVE") == "1":
        return ("allow", f"origin {org} approved now (AGENT_ORIGIN_APPROVE)", "browser_origin",
                {"approve_origin": org}, org)
    if ac.first_use == "deny" or unattended:
        return "deny", f"origin {org} is not approved (first use; add it to {ac.origins_file})", "browser_origin", {}, org
    return "ask", f"first use of origin {org}; approving adds it to {ac.origins_file}", "browser_origin", {}, org


def approve_origin(ac: AgentConfig, url: str) -> str:
    org = origin(url)
    if org is None:
        raise ValueError(f"not an http(s) URL: {url!r}")
    append_line(ac.origins_file, org)
    return org


def record_navigation(ac: AgentConfig, session: str, org: str, tin: Dict[str, Any]) -> None:
    path = session_file(ac, session)
    try:
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    state["last"] = org
    if tin.get("tabId") is not None:
        state.setdefault("tabs", {})[str(tin["tabId"])] = org
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)
