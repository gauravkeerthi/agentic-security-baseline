#!/usr/bin/env python3
"""strip-links.py: remove images and unknown-host links before posting (C-E4).

stdin -> stdout. Run on anything an agent posts to a channel that unfurls or
renders (Slack, Teams, GitHub, email):
  - markdown images ![..](..), reference images ![..][..] and <img> tags are
    removed entirely, whatever the host (zero-click exfil channel)
  - markdown links, <autolinks> and bare http(s) URLs whose host is not allowed
    become "[link removed: host]"; markdown link text is kept
  - a URL with a query string is removed unless its host is allowed (implied by
    the rule above: only allowed hosts survive at all)

Allowed hosts: --allow host1,host2 (exact, case-insensitive), otherwise the
regexes in patterns/allowed-link-hosts.txt (fullmatch), otherwise none.
Counts go to stderr.

Usage: strip-links.py [--allow h1,h2] [--patterns DIR] < in > out
Exit: 0 ok, 2 usage error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from typing import Callable, Dict, List, Optional  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _policy import DEFAULT_PATTERNS_DIR, PolicyError, load_patterns  # noqa: E402

IMAGE_RES = (
    re.compile(r"!\[[^\]]*\]\([^)]*\)"),  # ![alt](url "title")
    re.compile(r"!\[[^\]]*\]\[[^\]]*\]"),  # ![alt][ref]
    re.compile(r"<img\b[^>]*>", re.I),  # <img src=...>
)
# One pass over markdown links, <autolinks> and bare URLs, so a URL is judged exactly once.
LINK_RE = re.compile(
    r"\[(?P<text>[^\]]*)\]\(\s*<?(?P<md>[^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)"
    r"|<(?P<auto>https?://[^>\s]+)>"
    r"|(?<![\w/])(?P<bare>(?:https?:)?//[^\s<>()\[\]\"'`]+)",
    re.I,
)


def _host(url: str) -> Optional[str]:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return "unparseable"
    return host.rstrip(".").lower() if host else None


def make_checker(allow_arg: Optional[str], patterns_dir: str) -> Callable[[str], bool]:
    if allow_arg is not None:
        exact = {h.strip().lower().rstrip(".") for h in allow_arg.split(",") if h.strip()}
        return lambda host: host in exact
    path = os.path.join(patterns_dir, "allowed-link-hosts.txt")
    pats = load_patterns(path) if os.path.isfile(path) else []
    return lambda host: any(p.fullmatch(host) for p in pats)


def strip_links(text: str, allowed: Callable[[str], bool]) -> str:
    counts: Dict[str, int] = {"images_removed": 0, "links_removed": 0, "links_kept": 0}
    for rx in IMAGE_RES:
        text, n = rx.subn("", text)
        counts["images_removed"] += n

    def verdict(url: str) -> Optional[str]:
        """None to keep the URL, else the replacement marker."""
        host = _host(url)
        if host is None and not url.startswith("//"):
            return None  # relative link: nothing to fetch
        if host and host != "unparseable" and allowed(host):
            counts["links_kept"] += 1
            return None
        counts["links_removed"] += 1
        return f"[link removed: {host or 'unknown'}]"

    def replace(m: "re.Match[str]") -> str:
        if m.group("md") is not None:
            repl = verdict(m.group("md"))
            if repl is None:
                return m.group(0)
            return f"{m.group('text')} {repl}".strip() if m.group("text").strip() else repl
        if m.group("auto") is not None:
            return verdict(m.group("auto")) or m.group(0)
        url = m.group("bare")
        tail = url[len(url.rstrip(".,;:!?")):]  # keep sentence punctuation outside the URL
        url = url[: len(url) - len(tail)]
        repl = verdict(url if not url.startswith("//") else "https:" + url)
        return (repl or url) + tail

    text = LINK_RE.sub(replace, text)
    sys.stderr.write("strip-links: " + ", ".join(f"{k}={v}" for k, v in counts.items()) + "\n")
    return text


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Remove images and unknown-host links from text before posting it (C-E4).")
    ap.add_argument("--allow", metavar="HOSTS", help="comma-separated exact hosts to keep (overrides the pattern file)")
    ap.add_argument("--patterns", default=DEFAULT_PATTERNS_DIR, help="pattern directory (default: %(default)s)")
    args = ap.parse_args(argv)
    try:
        allowed = make_checker(args.allow, os.path.expanduser(args.patterns))
    except PolicyError as exc:
        print(f"strip-links: {exc}", file=sys.stderr)
        return 2
    sys.stdout.write(strip_links(sys.stdin.read(), allowed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
