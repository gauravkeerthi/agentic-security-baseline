"""Inspect-then-allow helpers for policy-hook.py (C-F2): scripts and downloads.
Dangerous download types are listed in patterns/dangerous-extensions.txt.

Scripts: a segment that runs a script file is allowed when the file is
hash-locked in security/extensions.lock.json; otherwise it is scanned with
scan-extension.py in-process and, for third-party scripts, optionally piped to
a reviewer command. Downloads: the output file name and URL host are checked.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shlex
import subprocess
import sys
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
INTERPRETER_RE = re.compile(r"^(bash|sh|zsh|dash|ksh|python[0-9.]*|node|perl|ruby|deno|bun|php|lua|osascript|pwsh)$")
SCRIPT_RUNNER_RE = re.compile(r"^(bash|sh|zsh|dash|ksh|python[0-9.]*|node|perl|ruby)$")
# Binaries under these roots are installed programs, not downloaded scripts; text
# scripts there are still inspected.
SYSTEM_PREFIXES = ("/Applications/", "/usr/", "/bin/", "/sbin/", "/opt/", "/Library/", "/System/",
                   os.path.join(os.path.expanduser("~"), "Applications") + "/")
URL_RE = re.compile(r"https?://[^\s\"'<>|;&)]+", re.I)
_SCANNER = None


def _locate(arg: str, bases: List[str]) -> str:
    """Resolve a script path: absolute or ~ as is; relative against each base in
    order (hook input cwd, fleet_root, process cwd), first existing file wins."""
    arg = os.path.expanduser(arg)
    if os.path.isabs(arg):
        return os.path.realpath(arg)
    for base in bases:
        cand = os.path.realpath(os.path.join(base, arg))
        if os.path.isfile(cand):
            return cand
    return os.path.realpath(os.path.join(bases[0], arg))


def script_target(eff: List[str], bases: List[str]) -> Optional[str]:
    """Absolute path of the script this simple command executes, if any."""
    if not eff:
        return None
    head = os.path.basename(eff[0])
    if SCRIPT_RUNNER_RE.match(head):
        args = eff[1:]
        while args and args[0].startswith("-"):
            if args[0] in ("-m", "-c", "-e", "-E", "--eval", "-p"):
                return None  # module or inline code, not a file (inline code is screened elsewhere)
            args = args[1:]
        return _locate(args[0], bases) if args else None
    if "/" in eff[0]:
        path = _locate(eff[0], bases)
        if path.startswith(SYSTEM_PREFIXES) and _is_binary(path):
            return None
        return path
    return None


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return True  # missing or unreadable program in a system location: not a script to inspect
    return b"\0" in head or head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\x7fELF")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def locked(fleet_root: str, path: str) -> bool:
    """True if path is recorded in <fleet_root>/security/extensions.lock.json with this content."""
    lock = os.path.join(fleet_root, "security", "extensions.lock.json")
    if not path.startswith(fleet_root.rstrip("/") + "/") or not os.path.isfile(lock):
        return False
    try:
        with open(lock, encoding="utf-8") as fh:
            entry = (json.load(fh).get("files") or {}).get(os.path.relpath(path, fleet_root))
        return bool(entry) and entry.get("sha256") == sha256_file(path)
    except (OSError, ValueError, AttributeError):
        return False


def _scanner_module():
    global _SCANNER
    if _SCANNER is None:
        spec = importlib.util.spec_from_file_location("scan_extension", os.path.join(TOOLS_DIR, "scan-extension.py"))
        mod = importlib.util.module_from_spec(spec)
        sys.modules["scan_extension"] = mod
        spec.loader.exec_module(mod)
        _SCANNER = mod
    return _SCANNER


def scan_findings(path: str, patterns_dir: str) -> List[Dict[str, object]]:
    """High-severity scanner findings for one file."""
    scanner = _scanner_module().Scanner(patterns_dir)
    scanner.scan_file(path)
    return [f for f in scanner.findings if f["severity"] == "high"]


def run_reviewer(command: str, path: str, timeout: float = 60.0) -> Tuple[bool, str]:
    """Pipe the script to the reviewer command; (ok, message)."""
    try:
        with open(path, "rb") as fh:
            proc = subprocess.run(shlex.split(command), stdin=fh, capture_output=True, timeout=timeout)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"reviewer failed to run: {exc}"
    msg = proc.stderr.decode("utf-8", "replace").strip()[-300:]
    return proc.returncode == 0, msg or f"reviewer exit {proc.returncode}"


def url_hosts(argv: List[str]) -> List[str]:
    hosts = []
    for tok in argv:
        for m in URL_RE.finditer(tok):
            try:
                host = (urlsplit(m.group(0)).hostname or "").rstrip(".").lower()
            except ValueError:
                host = "unparseable"
            if host:
                hosts.append(host)
    return hosts


def download_output(eff: List[str]) -> Optional[str]:
    """Output file of a curl/wget download, or None when it writes to stdout."""
    if not eff:
        return None
    head, args = os.path.basename(eff[0]), eff[1:]
    urls = [a for a in args if URL_RE.match(a)]
    remote_name = os.path.basename(urlsplit(urls[0]).path) if urls else ""
    out, prefix = None, ""
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if head == "curl":
            if a in ("-o", "--output") and nxt:
                out = nxt
                i += 1
            elif a.startswith("-o") and len(a) > 2 and not a.startswith("--"):
                out = a[2:]
            elif a.startswith("--output="):
                out = a.split("=", 1)[1]
            elif a in ("-O", "--remote-name", "--remote-name-all") or (a.startswith("-") and not a.startswith("--") and "O" in a[1:]):
                out = out or remote_name or "index.html"
        elif head == "wget":
            cluster = re.fullmatch(r"-[a-zA-Z]*O(.*)", a) if not a.startswith("--") else None
            if (a == "--output-document" or (cluster and not cluster.group(1))) and nxt:
                out = nxt
                i += 1
            elif cluster:
                out = cluster.group(1)  # -O- / -qO- : stdout
            elif a.startswith("--output-document="):
                out = a.split("=", 1)[1]
            elif a in ("-P", "--directory-prefix") and nxt:
                prefix = nxt
                i += 1
        i += 1
    if head == "wget" and out is None and urls:
        out = remote_name or "index.html"
    if out in (None, "-"):
        return None
    return os.path.join(prefix, out) if prefix else out


def downloads(eff: List[str], redirects: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """(output file name, source URL) for each file this command downloads.
    curl -o/-O/--output/--remote-name*, curl ... > file, wget (saves unless -O-),
    aria2c, gh release download (-p patterns; all assets when none)."""
    if not eff:
        return []
    head, args = os.path.basename(eff[0]), eff[1:]
    urls = [a for a in args if URL_RE.match(a)]
    url = urls[0] if urls else ""
    out: List[Tuple[str, str]] = []
    if head in ("curl", "wget"):
        name = download_output(eff)
        if name:
            out.append((name, url))
        if head == "curl" and not name:
            out += [(t, url) for op, t in redirects if op in (">", ">>", ">|", "&>")]
    elif head == "aria2c":
        named = next((args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-o", "--out")), None)
        named = named or next((a.split("=", 1)[1] for a in args if a.startswith("--out=")), None)
        out += [(named or os.path.basename(urlsplit(u).path) or "index.html", u) for u in urls[:1 if named else None]]
    elif head == "gh" and args[:2] == ["release", "download"]:
        patterns = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-p", "--pattern")]
        named = [args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-O", "--output")]
        out += [(p, "gh-release:" + (args[2] if len(args) > 2 else "")) for p in patterns + named]
        if not patterns and not named and "--archive" not in " ".join(args):
            out.append(("(all release assets)", "gh-release:" + (args[2] if len(args) > 2 else "")))
    return out


def dangerous_extension(name: str, url: str, extensions: List[str]) -> Optional[str]:
    """The listed extension a download's file name or URL path ends with, if any."""
    path = urlsplit(url).path if url.startswith(("http://", "https://")) else ""
    for candidate in (name, path):
        base = os.path.basename(candidate.rstrip("/")).lower()
        if "." in base and base.rsplit(".", 1)[1] in extensions:
            return base.rsplit(".", 1)[1]
    return None
