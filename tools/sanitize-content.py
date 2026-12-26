#!/usr/bin/env python3
"""sanitize-content.py: normalise and taint-wrap fetched content (C-E1, C-E2).

stdin -> stdout. In order:
  1. NFKC-normalise, strip invisible / bidi / Unicode Tag characters
  2. strip HTML comments, <script>/<style>/<noscript>/<template> blocks, and
     elements whose opening tag matches patterns/hidden-css.txt
  3. convert remaining HTML to plain text (--html, or when input looks like HTML)
  4. normalise and strip invisibles again (entities such as &#8203; decode late)
  5. count instruction-shaped phrases (patterns/injection-phrases.txt); they are
     flagged, never removed
  6. neutralise anything that looks like our own taint marker
  7. wrap in <<<UNTRUSTED ... nonce="...">>> ... <<<END-UNTRUSTED nonce="...">>>
     with a fresh random nonce, so the content cannot forge the closing marker

Counts per category go to stderr; --report-json PATH writes them as JSON.

Limitation: outside --html mode, hidden elements are removed by a non-greedy
regex that does not understand nesting of the same tag; in HTML mode the
parser tracks nesting properly. Hidden text set by external stylesheets or
JavaScript is not detected. The sanitiser cannot catch plain visible
injection text; it removes the tricks that make injection invisible.

Usage: sanitize-content.py [--source S] [--html] [--no-wrap] [--report-json PATH] < in > out
Exit: 0 ok, 2 usage or I/O error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import datetime as _dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import secrets  # noqa: E402
import unicodedata  # noqa: E402
from html.parser import HTMLParser  # noqa: E402
from typing import Dict, List, Optional, Pattern, Tuple  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _content import INVISIBLE_RE  # noqa: E402
from _policy import DEFAULT_PATTERNS_DIR, PolicyError, first_hit, load_patterns  # noqa: E402

COMMENT_RE = re.compile(r"<!--.*?(-->|$)", re.S)
BLOCK_RE = re.compile(r"<(script|style|noscript|template)\b[^>]*>.*?(</\1\s*>|$)", re.S | re.I)
OPEN_TAG_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*>")
LOOKS_HTML_RE = re.compile(r"<(!doctype|html|head|body|div|span|p|a|br|table|ul|li|h[1-6])\b", re.I)
# "<" or its entity forms: forged markers are neutralised even when not HTML-decoded.
_LT = r"(?:<|&lt;|&#0*60;|&#x0*3c;)"
MARKER_RE = re.compile(rf"{_LT}\s*{_LT}\s*{_LT}\s*/?\s*(END[\s_-]*)?UNTRUSTED", re.I)
SKIP_TAGS = {"script", "style", "noscript", "template", "head"}
BLOCK_TAGS = {"p", "div", "br", "li", "ul", "ol", "tr", "table", "section", "article", "header", "footer",
              "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "hr", "title"}
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


def _hidden(tag_text: str, rules: List[Pattern[str]]) -> bool:
    return first_hit(rules, tag_text) is not None


class _TextExtractor(HTMLParser):
    """HTML to text; drops script/style/head and hidden elements with nesting."""

    def __init__(self, rules: List[Pattern[str]]) -> None:
        super().__init__(convert_charrefs=True)
        self.rules, self.out, self.skip_depth, self.hidden_dropped = rules, [], 0, 0
        self.stack: List[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag in VOID_TAGS:
            if tag in BLOCK_TAGS and not self.skip_depth:
                self.out.append("\n")
            return
        raw = self.get_starttag_text() or ""
        if self.skip_depth or tag in SKIP_TAGS or _hidden(raw, self.rules):
            if not self.skip_depth and tag not in SKIP_TAGS:
                self.hidden_dropped += 1
            self.skip_depth += 1
            self.stack.append(tag)
            return
        if tag in BLOCK_TAGS:
            self.out.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if self.skip_depth:
            if tag in self.stack:
                while self.stack:
                    self.skip_depth -= 1
                    if self.stack.pop() == tag:
                        break
            return
        if tag in BLOCK_TAGS:
            self.out.append("\n")

    def handle_data(self, data: str) -> None:
        if not self.skip_depth:
            self.out.append(data)

    def text(self) -> str:
        joined = "".join(self.out)
        lines = [" ".join(ln.split()) for ln in joined.splitlines()]
        return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip() + "\n"


def _strip_invisible(text: str, counts: Dict[str, int]) -> str:
    text, n = INVISIBLE_RE.subn("", unicodedata.normalize("NFKC", text))
    counts["invisible_chars"] += n
    return text


def _strip_hidden_regex(text: str, rules: List[Pattern[str]], counts: Dict[str, int]) -> str:
    """Best-effort: drop <tag ...hidden...>...</tag> (no nesting awareness)."""
    out, pos = [], 0
    for m in OPEN_TAG_RE.finditer(text):
        if m.start() < pos or not _hidden(m.group(0), rules):
            continue
        tag = m.group(1)
        if tag.lower() in VOID_TAGS:
            continue
        close = re.compile(r"</%s\s*>" % re.escape(tag), re.I).search(text, m.end())
        end = close.end() if close else m.end()
        out.append(text[pos:m.start()])
        pos = end
        counts["hidden_elements"] += 1
    out.append(text[pos:])
    return "".join(out)


def sanitize(text: str, rules: List[Pattern[str]], phrases: List[Pattern[str]], force_html: bool) -> Tuple[str, Dict[str, int]]:
    counts = {"invisible_chars": 0, "html_comments": 0, "script_style_blocks": 0, "hidden_elements": 0,
              "html_converted": 0, "markers_neutralised": 0, "injection_phrases": 0}
    text = _strip_invisible(text, counts)
    # Neutralise forged markers before and after HTML conversion (entities decode late).
    text, counts["markers_neutralised"] = MARKER_RE.subn("[neutralised marker]", text)
    text, counts["html_comments"] = COMMENT_RE.subn("", text)
    text, counts["script_style_blocks"] = BLOCK_RE.subn("", text)
    if force_html or LOOKS_HTML_RE.search(text):
        parser = _TextExtractor(rules)
        parser.feed(text)
        parser.close()
        text = parser.text()
        counts["hidden_elements"] += parser.hidden_dropped
        counts["html_converted"] = 1
    else:
        text = _strip_hidden_regex(text, rules, counts)
    text = _strip_invisible(text, counts)
    counts["injection_phrases"] = sum(1 for line in text.splitlines() if first_hit(phrases, line))
    text, late = MARKER_RE.subn("[neutralised marker]", text)
    counts["markers_neutralised"] += late
    return text, counts


def wrap(text: str, source: str, raw_sha256: str, nonce: str) -> str:
    safe_source = re.sub(r'["<>\r\n\\]', "_", source)[:200]
    fetched = _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()
    body = text if text.endswith("\n") else text + "\n"
    return (f'<<<UNTRUSTED source="{safe_source}" sha256="{raw_sha256}" fetched="{fetched}" nonce="{nonce}">>>\n'
            f"{body}<<<END-UNTRUSTED nonce=\"{nonce}\">>>\n")


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Strip hidden content from fetched text and wrap it as untrusted (C-E1, C-E2).")
    ap.add_argument("--source", default="unknown", help="source string recorded in the marker (URL, path, sender)")
    ap.add_argument("--html", action="store_true", help="force HTML-to-text conversion")
    ap.add_argument("--no-wrap", action="store_true", help="do not add the UNTRUSTED marker")
    ap.add_argument("--report-json", metavar="PATH", help="write counts as JSON to PATH")
    ap.add_argument("--patterns", default=DEFAULT_PATTERNS_DIR, help="pattern directory (default: %(default)s)")
    args = ap.parse_args(argv)
    pdir = os.path.expanduser(args.patterns)
    try:
        rules = load_patterns(os.path.join(pdir, "hidden-css.txt"))
        phrases = load_patterns(os.path.join(pdir, "injection-phrases.txt"))
    except PolicyError as exc:
        print(f"sanitize-content: {exc}", file=sys.stderr)
        return 2
    raw = sys.stdin.buffer.read()
    digest = hashlib.sha256(raw).hexdigest()
    text, counts = sanitize(raw.decode("utf-8", "replace"), rules, phrases, args.html)
    nonce = secrets.token_hex(16)
    sys.stdout.write(text if args.no_wrap else wrap(text, args.source, digest, nonce))
    summary = ", ".join(f"{k}={v}" for k, v in counts.items())
    print(f"sanitize-content: {summary}", file=sys.stderr)
    if args.report_json:
        report = {"source": args.source, "sha256": digest, "nonce": None if args.no_wrap else nonce, "counts": counts}
        try:
            with open(os.path.expanduser(args.report_json), "w", encoding="utf-8") as fh:
                json.dump(report, fh, indent=2)
        except OSError as exc:
            print(f"sanitize-content: cannot write report: {exc}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
