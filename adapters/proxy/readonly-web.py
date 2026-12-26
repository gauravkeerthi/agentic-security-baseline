"""readonly-web.py: mitmproxy addon for a read-only web (optional; C-C1, C-E4).

  AGENT_NAME=researcher AGENT_POLICY=/abs/fleet/security/agent-policy.yaml \
    mitmdump -s security/adapters/proxy/readonly-web.py --listen-host 127.0.0.1 --listen-port 8080

Per request, for the agent named in AGENT_NAME:
  - hosts in the agent's network.allowed_domains (exact) get full access;
    "*" is NOT treated as "full access everywhere": it lists no host, so every
    host is read-only (that is the point for open-web agents)
  - exfil-friendly hosts (patterns/exfil-domains.txt) are blocked entirely,
    except hosts in the agent's network.exfil_exceptions
  - every other host: GET and HEAD only, URL at most 2048 characters, no
    request body, no multipart/form-data
  - every request is logged as one JSON line (PROXY_LOG, default
    <audit dir>/proxy-<agent>.jsonl) and the first request to a host each UTC
    day prints "NEW DOMAIN <host>"
mitmproxy is imported lazily, so the decision logic is testable without it.
HTTPS inspection requires the agents' environment to trust the mitmproxy CA.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sys
from typing import Optional, Tuple

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools")))
from _policy import first_hit, load_policy  # noqa: E402

MAX_URL = 2048
READ_METHODS = {"GET", "HEAD"}


def decide_request(method: str, host: str, url: str, content_type: str, body_len: int,
                   allowed: set, exfil_patterns: list, exfil_exceptions: frozenset = frozenset()) -> Tuple[bool, str]:
    """(allowed, reason) for one request. Pure function."""
    host = (host or "").rstrip(".").lower()
    if host not in exfil_exceptions and first_hit(exfil_patterns, host):
        return False, f"exfil-friendly host {host}"
    if host in allowed:
        return True, "allow-listed host"
    if method.upper() not in READ_METHODS:
        return False, f"{method} to unlisted host {host} (read-only web)"
    if len(url) > MAX_URL:
        return False, f"URL longer than {MAX_URL} characters"
    if "multipart/form-data" in (content_type or "").lower():
        return False, "multipart upload to unlisted host"
    if body_len > 0:
        return False, "request body to unlisted host"
    return True, "read-only request"


class ReadonlyWeb:
    def __init__(self, agent: Optional[str] = None, policy: Optional[str] = None) -> None:
        agent = agent or os.environ.get("AGENT_NAME")
        policy = policy or os.environ.get("AGENT_POLICY") or os.path.join("security", "agent-policy.yaml")
        if not agent:
            raise SystemExit("readonly-web: set AGENT_NAME")
        pol = load_policy(policy)
        ac = pol.agent(agent)
        self.agent = agent
        self.allowed = {d for d in ac.allowed_domains if d != "*"}
        self.exfil = pol.patterns["exfil_domains"]
        self.exfil_exceptions = frozenset(ac.exfil_exceptions)
        self.log_path = os.environ.get("PROXY_LOG") or os.path.join(ac.audit_dir, f"proxy-{agent}.jsonl")
        self.seen_dir = os.path.dirname(self.log_path)
        self._seen_day, self._seen = "", set()

    def _new_domain(self, host: str) -> bool:
        day = f"{_dt.datetime.now(_dt.timezone.utc):%Y-%m-%d}"
        path = os.path.join(self.seen_dir, f"proxy-seen-{self.agent}-{day}.txt")
        if day != self._seen_day:
            self._seen_day = day
            self._seen = set(open(path, encoding="utf-8").read().split()) if os.path.isfile(path) else set()
        if host in self._seen:
            return False
        self._seen.add(host)
        os.makedirs(self.seen_dir, exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(host + "\n")
        return True

    def request(self, flow) -> None:  # mitmproxy hook
        from mitmproxy import http  # lazy: only needed when running under mitmproxy

        req = flow.request
        body_len = len(req.raw_content or b"")
        ok, reason = decide_request(req.method, req.pretty_host, req.pretty_url, req.headers.get("content-type", ""),
                                    body_len, self.allowed, self.exfil, self.exfil_exceptions)
        if self._new_domain(req.pretty_host.lower()):
            print(f"NEW DOMAIN {req.pretty_host} (agent {self.agent})", flush=True)
        rec = {"ts": _dt.datetime.now(_dt.timezone.utc).isoformat(), "agent": self.agent, "method": req.method,
               "host": req.pretty_host, "url": req.pretty_url[:MAX_URL], "body_bytes": body_len,
               "decision": "allow" if ok else "block", "reason": reason}
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        if not ok:
            flow.response = http.Response.make(403, f"blocked by readonly-web: {reason}\n".encode(),
                                               {"Content-Type": "text/plain"})


# mitmproxy discovers addons through this module-level list; skip it when imported for tests.
addons = [ReadonlyWeb()] if "mitmproxy" in sys.modules else []
