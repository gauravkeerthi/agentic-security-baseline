"""Send detection for policy-hook.py (send_guard) and the proxy addon.

Reading is free; this module recognises the ways a command or URL sends data
out, so the hook can allow it only to hosts in network.send_to:
  - HTTP with a body or a non-read method (curl, wget, httpie/xh)
  - data smuggled in a read URL (command output, an over-long query, a long
    base64/hex query value)
  - any query string or body to an exfil-service host
  - non-HTTP channels (scp, sftp, rsync, nc/ncat/socat, ssh forwarding or a
    remote command, ftp, telnet)
Pure functions; no policy or I/O.
"""
from __future__ import annotations

import os
import re
from typing import List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

SUBST = "__cmdsubst__"  # placeholder _shell leaves where $(...) or backticks were
URL_RE = re.compile(r"https?://[^\s\"'<>|;&)]+", re.I)
CURL_DATA = ("-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "-F", "--form",
             "--form-string", "-T", "--upload-file", "--json")
SEND_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
HTTPIE = {"http", "https", "xh", "xhs"}
# Programs that open network connections; URL-looking arguments of anything else
# (grep, sed, echo, printf, ...) are text, not requests.
NETWORK_CLIENTS = HTTPIE | {"curl", "wget", "aria2c", "nc", "ncat", "netcat", "socat", "scp", "sftp", "rsync",
                            "ssh", "ftp", "tftp", "telnet"}


def is_network_client(eff: List[str]) -> bool:
    name = os.path.basename(eff[0]) if eff else ""
    return name in NETWORK_CLIENTS or (name == "gh" and eff[1:2] == ["api"])
WGET_SEND = ("--post-data", "--post-file", "--body-data", "--body-file")
B64_HEX_RE = re.compile(r"^([A-Za-z0-9+/_-]+={0,2}|[0-9a-fA-F]+)$")
MAX_QUERY = 512
MAX_QUERY_VALUE = 200


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def host_allowed(host: str, send_to: List[str]) -> bool:
    """Exact host, "*.domain" suffix (subdomains only), or "*" for anywhere."""
    host = host.lower().rstrip(".")
    for entry in send_to:
        if entry == "*" or entry == host or (entry.startswith("*.") and host.endswith(entry[1:])):
            return True
    return False


def urls(argv: List[str]) -> List[str]:
    return [m.group(0) for tok in argv for m in URL_RE.finditer(tok)]


def url_data_issue(url: str) -> Optional[str]:
    """Why a read URL is carrying data out, or None."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "unparseable URL"
    if SUBST in parts.path or SUBST in parts.query:
        return "command output embedded in the URL"
    if len(parts.query) > MAX_QUERY:
        return f"query string longer than {MAX_QUERY} characters"
    for _, value in parse_qsl(parts.query, keep_blank_values=True):
        if len(value) > MAX_QUERY_VALUE and B64_HEX_RE.match(value):
            return f"a query value of {len(value)} encoded characters"
    return None


def has_query(url: str) -> bool:
    try:
        return bool(urlsplit(url).query)
    except ValueError:
        return True


def _flag_value_forms(tok: str, flags: Tuple[str, ...]) -> bool:
    """-dDATA, --data=DATA and the bare flag all count."""
    for f in flags:
        if tok == f or tok.startswith(f + "="):
            return True
        if len(f) == 2 and tok.startswith(f) and not tok.startswith("--") and len(tok) > 2:
            return True
    return False


def http_send(eff: List[str]) -> Optional[str]:
    """Reason when an HTTP client command sends a body or uses a non-read method."""
    if not eff:
        return None
    name, args = os.path.basename(eff[0]), eff[1:]
    if name == "curl":
        for i, a in enumerate(args):
            if _flag_value_forms(a, CURL_DATA):
                return f"curl {a.split('=')[0][:16]} sends a request body"
            method = None
            if a in ("-X", "--request") and i + 1 < len(args):
                method = args[i + 1]
            elif a.startswith("-X") and len(a) > 2:
                method = a[2:]
            elif a.startswith("--request="):
                method = a.split("=", 1)[1]
            if method and method.upper() in SEND_METHODS:
                return f"curl {method.upper()} request"
    elif name == "wget":
        for a in args:
            if any(a == f or a.startswith(f + "=") for f in WGET_SEND):
                return f"wget {a.split('=')[0]} sends a request body"
            if a.startswith("--method") and not re.search(r"=(GET|HEAD)$", a, re.I):
                return "wget --method with a non-read method"
    elif name in HTTPIE:
        rest = [a for a in args if not a.startswith("-")]
        if rest and rest[0].upper() in SEND_METHODS:
            return f"{name} {rest[0].upper()} request"
        for a in rest[1:] if rest else []:
            if re.match(r"^[^\s=:@/]+==", a):
                continue  # query parameter
            if re.match(r"^[^\s=:@/]+(:=@?|=@?|@)", a):
                return f"{name} request item {a.split('=')[0].split(':')[0][:20]} sends data"
    return None


def channel_send(eff: List[str]) -> Optional[Tuple[str, str]]:
    """(reason, destination host) for a non-HTTP channel that can move data out."""
    if not eff:
        return None
    name, args = os.path.basename(eff[0]), eff[1:]
    pos = [a for a in args if not a.startswith("-")]
    if name in ("scp", "sftp"):
        remote = next((a for a in pos if re.match(r"^([^/@:\s]+@)?[^/:\s]+:", a)), pos[0] if name == "sftp" and pos else "")
        return (f"{name} transfer", _host_part(remote)) if remote or name == "scp" else None
    if name == "rsync":
        remote = next((a for a in pos if a.startswith("rsync://") or re.match(r"^([^/@:\s]+@)?[^/:\s]+::?", a)), "")
        if remote:
            return "rsync to a remote host", host_of(remote) if remote.startswith("rsync://") else _host_part(remote)
        return None
    if name in ("nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp"):
        host = next((a for a in pos if not a.isdigit()), "")
        if name == "socat":
            m = re.search(r"(?:TCP|UDP|OPENSSL|SSL)[46]?(?:-CONNECT)?:([^:,\s]+)", " ".join(pos), re.I)
            host = m.group(1) if m else ""
        return f"{name} connection", host.lower()
    if name == "ssh":
        forwarding = any(re.fullmatch(r"-[a-zA-Z]*[RLD]", a) or re.match(r"-[RLD]\S", a) for a in args)
        host_i = next((i for i, a in enumerate(args) if not a.startswith("-") and not _is_ssh_opt_value(args, i)), None)
        remote_cmd = host_i is not None and host_i + 1 < len(args)
        if forwarding or remote_cmd:
            host = _host_part(args[host_i]) if host_i is not None else ""
            return ("ssh port forwarding" if forwarding else "ssh remote command"), host
    return None


MAX_PAYLOAD = 256 * 1024
AUTH_HEADER_RE = re.compile(r"^\s*(proxy-)?authorization\s*:", re.IGNORECASE)
SEND_FIELD_RE = re.compile(r"message|body|content|description|text|comment|subject|title|html", re.IGNORECASE)


def secret_family(text: str, patterns) -> Optional[str]:
    """Name of the first secret family found in text (capped at 256 KB), or None."""
    text = text[:MAX_PAYLOAD]
    return next((name for pat, name in patterns if pat.search(text)), None)


def http_payload(eff: List[str], auth_exempt: bool) -> str:
    """Outbound text of an HTTP client command: URLs, body values and header values.
    With auth_exempt (every destination is in send_to), Authorization headers and
    -u/--user credentials are left out: that is normal API authentication."""
    if not eff:
        return ""
    name, args = os.path.basename(eff[0]), eff[1:]
    parts: List[str] = []
    skip_next = False
    for i, a in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a in ("-H", "--header"):
            skip_next = True
            if not (auth_exempt and AUTH_HEADER_RE.match(nxt)):
                parts.append(nxt)
        elif a.startswith("--header="):
            if not (auth_exempt and AUTH_HEADER_RE.match(a.split("=", 1)[1])):
                parts.append(a.split("=", 1)[1])
        elif a in ("-u", "--user", "-a", "--auth", "--password", "--http-password"):
            skip_next = True
            if not auth_exempt:
                parts.append(nxt)
        elif a.startswith(("-u", "--user=", "--password=", "--http-password=", "--auth=")) and not a.startswith("--url"):
            if not auth_exempt:
                parts.append(a)
        elif name in HTTPIE and re.match(r"^[A-Za-z0-9-]+:(?!=)", a) and AUTH_HEADER_RE.match(a.replace(":", ": ", 1)):
            if not auth_exempt:
                parts.append(a)
        else:
            parts.append(a)
    return " ".join(parts)


def mcp_send_text(tool_words: List[str], tin) -> str:
    """Text fields of an MCP send/create/update/post/reply/forward call, else empty."""
    if not set(tool_words) & {"send", "create", "update", "post", "reply", "forward"}:
        return ""
    out: List[str] = []

    def walk(obj, take: bool) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, take or bool(SEND_FIELD_RE.search(str(k))))
        elif isinstance(obj, list):
            for v in obj:
                walk(v, take)
        elif isinstance(obj, str) and take:
            out.append(obj)

    walk(tin, False)
    return "\n".join(out)


def _is_ssh_opt_value(args: List[str], i: int) -> bool:
    return i > 0 and args[i - 1] in ("-i", "-p", "-o", "-l", "-F", "-J", "-L", "-R", "-D", "-E", "-c", "-m", "-b", "-W")


def _host_part(spec: str) -> str:
    spec = spec.split("://", 1)[-1]
    return spec.split("@", 1)[-1].split(":", 1)[0].split("/", 1)[0].lower()
