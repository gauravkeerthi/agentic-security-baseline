"""readonly-web.py: mitmproxy addon enforcing read-freely, guard-sends (optional; C-C1).

  AGENT_NAME=researcher AGENT_POLICY=/abs/fleet/security/agent-policy.yaml \
    mitmdump -s security/adapters/proxy/readonly-web.py --listen-host 127.0.0.1 --listen-port 8899

Per request, for the agent named in AGENT_NAME, using the same policy file as
the hook:
  - hosts in PROXY_IGNORE_HOSTS (default api.anthropic.com,*.anthropic.com)
    pass through untouched and unlogged
  - send_guard: GET and HEAD go anywhere; other methods, and data smuggled in
    a URL (over-long query, long encoded value, any query to an exfil-service
    host), only to hosts in network.send_to; URLs over 2048 characters blocked
  - secret_scan: secret formats in the URL or request body are blocked
  - downloads: a dangerous file type (URL path, or Content-Disposition in the
    response) is blocked unless the URL starts with an approved prefix
  - each feature honours the agent's features: on | off | monitor (monitor
    lets the request through and logs "would")
  - every decision is one JSON line (PROXY_LOG, default <audit dir>/proxy-<agent>.jsonl)
    with the feature, and the first request to a host each UTC day prints
    "NEW DOMAIN <host>"
mitmproxy is imported lazily, so the decision logic is testable without it.
This is the only control that sees what a self-written program sends; HTTPS
inspection requires the agents' environment to trust the mitmproxy CA.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import sys
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
TOOLS = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "tools"))
sys.path.insert(0, TOOLS)
import _gates  # noqa: E402
import _send  # noqa: E402
from _policy import DEFAULT_PATTERNS_DIR, first_hit, load_named_patterns, load_policy  # noqa: E402

MAX_URL = 2048
READ_METHODS = {"GET", "HEAD"}
DEFAULT_IGNORE = ["api.anthropic.com", "*.anthropic.com"]
Verdict = Tuple[bool, str, str, Optional[str]]  # (allowed, reason, feature, would)


class Rules:
    """Everything a decision needs, loaded once from the policy (or built by tests)."""

    def __init__(self, send_to: List[str], exfil: list, exfil_exceptions: List[str], secrets: list,
                 extensions: List[str], approved: List[str], features: Dict[str, str], ignore_hosts: List[str]) -> None:
        self.send_to, self.exfil, self.exfil_exceptions = send_to, exfil, set(exfil_exceptions)
        self.secrets, self.extensions, self.approved = secrets, extensions, approved
        self.features, self.ignore_hosts = features, ignore_hosts


def _first(findings: List[Tuple[str, str]], rules: Rules) -> Verdict:
    """Apply feature states to (feature, reason) findings in order."""
    would = None
    for feature, reason in findings:
        state = rules.features.get(feature, "on")
        if state == "off":
            continue
        if state == "monitor":
            would = would or f"{feature}: {reason}"
            continue
        return False, reason, feature, None
    return True, "allowed", "none", would


def ignored(host: str, rules: Rules) -> bool:
    return _send.host_allowed(host, rules.ignore_hosts)


def decide_request(method: str, url: str, body: bytes, rules: Rules) -> Verdict:
    """Verdict for one request. Pure function."""
    host = _send.host_of(url)
    allowed = _send.host_allowed(host, rules.send_to)
    exfil = host not in rules.exfil_exceptions and bool(first_hit(rules.exfil, host))
    findings: List[Tuple[str, str]] = []
    text = url + " " + body[:_send.MAX_PAYLOAD].decode("utf-8", "replace")
    family = _send.secret_family(text, rules.secrets)
    if family:
        findings.append(("secret_scan", f"secret in the request ({family})"))
    if not allowed:
        if len(url) > MAX_URL:
            findings.append(("send_guard", f"URL longer than {MAX_URL} characters to {host}"))
        if method.upper() not in READ_METHODS:
            findings.append(("send_guard", f"{method.upper()} to {host}, which is not in send_to"))
        elif body:
            findings.append(("send_guard", f"request body to {host}, which is not in send_to"))
        issue = _send.url_data_issue(url)
        if issue:
            findings.append(("send_guard", f"URL to {host} carries data ({issue})"))
        if exfil and _send.has_query(url):
            findings.append(("send_guard", f"query to the exfil-service host {host}"))
    ext = _extension(url, "", rules)
    if ext:
        findings.append(("downloads", f"download of an executable type ({ext}) needs human approval"))
    return _first(findings, rules)


def decide_response(url: str, content_disposition: str, rules: Rules) -> Verdict:
    """Downloads check on the response's Content-Disposition file name."""
    ext = _extension("", content_disposition, rules) if not _approved(url, rules) else None
    findings = [("downloads", f"download of an executable type ({ext}) needs human approval")] if ext else []
    return _first(findings, rules)


def _approved(url: str, rules: Rules) -> bool:
    return any(url.startswith(p) for p in rules.approved)


def _extension(url: str, content_disposition: str, rules: Rules) -> Optional[str]:
    if url and _approved(url, rules):
        return None
    names = []
    if url:
        try:
            names.append(os.path.basename(urlsplit(url).path))
        except ValueError:
            pass
    m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", content_disposition or "", re.IGNORECASE)
    if m:
        names.append(m.group(1))
    for name in names:
        if "." in name and name.rsplit(".", 1)[1].lower() in rules.extensions:
            return name.rsplit(".", 1)[1].lower()
    return None


def rules_from_policy(agent: str, policy: str) -> Tuple[Rules, str]:
    """(Rules, audit dir) for an agent, read from the same policy as the hook."""
    pol = load_policy(policy)
    ac = pol.agent(agent)
    pdir = os.path.dirname(pol.pattern_paths["dangerous_commands"])

    def pattern_file(name: str) -> str:
        path = os.path.join(pdir, name)
        return path if os.path.isfile(path) else os.path.join(DEFAULT_PATTERNS_DIR, name)

    approved = _gates.read_list(ac.approved_downloads) if os.path.isfile(ac.approved_downloads) else []
    ignore = [h.strip().lower() for h in os.environ.get("PROXY_IGNORE_HOSTS", ",".join(DEFAULT_IGNORE)).split(",") if h.strip()]
    rules = Rules(ac.send_to, pol.patterns["exfil_domains"], ac.exfil_exceptions,
                  load_named_patterns(pattern_file("secret-patterns.txt")),
                  [e.lower().lstrip(".") for e in _gates.read_list(pattern_file("dangerous-extensions.txt"))],
                  approved, ac.features, ignore)
    return rules, ac.audit_dir


class ReadonlyWeb:
    def __init__(self, agent: Optional[str] = None, policy: Optional[str] = None) -> None:
        agent = agent or os.environ.get("AGENT_NAME")
        policy = policy or os.environ.get("AGENT_POLICY") or os.path.join("security", "agent-policy.yaml")
        if not agent:
            raise SystemExit("readonly-web: set AGENT_NAME")
        self.agent = agent
        self.rules, audit_dir = rules_from_policy(agent, policy)
        self.log_path = os.environ.get("PROXY_LOG") or os.path.join(audit_dir, f"proxy-{agent}.jsonl")
        self._seen_day, self._seen = "", set()

    def _new_domain(self, host: str) -> bool:
        day = f"{_dt.datetime.now(_dt.timezone.utc):%Y-%m-%d}"
        path = os.path.join(os.path.dirname(self.log_path), f"proxy-seen-{self.agent}-{day}.txt")
        if day != self._seen_day:
            self._seen_day = day
            self._seen = set(open(path, encoding="utf-8").read().split()) if os.path.isfile(path) else set()
        if host in self._seen:
            return False
        self._seen.add(host)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(host + "\n")
        return True

    def _log(self, flow, verdict: Verdict, phase: str) -> None:
        req = flow.request
        ok, reason, feature, would = verdict
        rec = {"ts": _dt.datetime.now(_dt.timezone.utc).isoformat(), "agent": self.agent, "phase": phase,
               "method": req.method, "host": req.pretty_host, "url": req.pretty_url[:MAX_URL],
               "body_bytes": len(req.raw_content or b""), "decision": "allow" if ok else "block",
               "reason": reason, "feature": feature}
        if would:
            rec["would"] = would
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    def _block(self, flow, reason: str) -> None:
        from mitmproxy import http  # lazy: only needed when running under mitmproxy
        flow.response = http.Response.make(403, f"blocked by readonly-web: {reason}\n".encode(),
                                           {"Content-Type": "text/plain"})

    def request(self, flow) -> None:  # mitmproxy hook
        req = flow.request
        if ignored(req.pretty_host.lower(), self.rules):
            return
        if self._new_domain(req.pretty_host.lower()):
            print(f"NEW DOMAIN {req.pretty_host} (agent {self.agent})", flush=True)
        verdict = decide_request(req.method, req.pretty_url, req.raw_content or b"", self.rules)
        self._log(flow, verdict, "request")
        if not verdict[0]:
            self._block(flow, verdict[1])

    def response(self, flow) -> None:  # mitmproxy hook
        if flow.response is None or ignored(flow.request.pretty_host.lower(), self.rules):
            return
        verdict = decide_response(flow.request.pretty_url, flow.response.headers.get("content-disposition", ""), self.rules)
        if not verdict[0] or verdict[3]:
            self._log(flow, verdict, "response")
        if not verdict[0]:
            self._block(flow, verdict[1])


# mitmproxy discovers addons through this module-level list; skip it when imported for tests.
addons = [ReadonlyWeb()] if "mitmproxy" in sys.modules else []
