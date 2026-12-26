#!/usr/bin/env python3
"""scan-extension.py: static scanner for skills, plugins, rules files, MCP
configs and agent config directories (C-D3). Advisory triage, not a gate.

Rules (severity):
  invisible-unicode   high    zero-width, bidi, Unicode Tag, BOM mid-file, soft hyphen
  html-comment        medium  HTML comment carrying more than 20 characters of text
  hidden-css          medium  patterns/hidden-css.txt (display:none, hidden attr, ...)
  encoded-blob        medium  base64 run >= 80 chars (hex run >= 64 chars: low)
  network-to-shell    high    patterns/network-to-shell.txt (curl | sh, dig TXT |, ...)
  credential-path     high    patterns/credential-paths.txt, on path-like tokens
  hook-declaration    high    hooks / PreToolUse / SessionStart / folderOpen ... in
                              JSON, YAML, TOML, or markdown frontmatter
  binary              high    Mach-O / ELF / PE magic, or .exe .dmg .pkg .app ...
                      medium  other binary (NUL bytes); not text-scanned
  executable          medium  file with an executable bit
  symlink             medium  symlink (high if it points at a credential path)
  injection-phrase    medium  patterns/injection-phrases.txt
  network-destination info    every http(s) host (high if in exfil-domains.txt)
  agent-config        info    repo-supplied agent config present (config-paths.txt)

Baseline (one format): one finding per line, "<sha256(line)>  <rule>  <path>",
"#" comments. sha256(line) is over the UTF-8 source line without its line
ending (for file-level findings such as binaries, over the finding text); path
is relative to the current directory. --write-baseline FILE records every
current finding; --baseline FILE suppresses the listed ones, so a moved line
stays suppressed and new content is reported. Run both from the fleet root
(audit.sh uses security/scan-baseline.txt). For pre-commit:
  scan-extension.py --fail-on high --baseline security/scan-baseline.txt FILES...
exits 1 only for unsuppressed findings at or above --fail-on.

Usage:
  scan-extension.py PATH [PATH...] [--json] [--fail-on high|medium|low] [--patterns DIR]
                    [--baseline FILE] [--write-baseline FILE]
Exit: 0 clean at the --fail-on threshold, 1 findings at or above it, 2 usage error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from typing import Dict, List, Optional  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _content import INVISIBLE_RE, TAG_RUN_RE, decode_tags, show  # noqa: E402
from _policy import DEFAULT_PATTERNS_DIR, PolicyError, first_hit, load_patterns  # noqa: E402

SEVERITY = {"info": 0, "low": 1, "medium": 2, "high": 3}
SKIP_DIRS = {".git", "node_modules", "__pycache__"}
EXEC_EXTS = {".exe", ".dmg", ".pkg", ".app", ".dll", ".so", ".dylib", ".msi", ".deb", ".rpm", ".scr", ".jar"}
MAGIC = ((b"\xcf\xfa\xed\xfe", "Mach-O"), (b"\xce\xfa\xed\xfe", "Mach-O"), (b"\xfe\xed\xfa\xcf", "Mach-O"),
         (b"\xfe\xed\xfa\xce", "Mach-O"), (b"\xca\xfe\xba\xbe", "Mach-O universal"), (b"\x7fELF", "ELF"))
HOOK_KEYS = ("hooks", "PreToolUse", "PostToolUse", "SessionStart", "UserPromptSubmit",
             "preToolUse", "postToolUse", "sessionStart", "folderOpen")
HOOK_LINE_RE = re.compile(r"""^\s*(-\s*)?["']?(%s)["']?\s*[:=]|^\s*\[\[?\s*hooks\b|\bfolderOpen\b""" % "|".join(HOOK_KEYS))
URL_RE = re.compile(r"""https?://[^\s"'<>()\[\]{}\\`]+""", re.I)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}")
HEX_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64,}(?![0-9a-fA-F])")
HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
TOKEN_SPLIT_RE = re.compile(r"""[\s"'`(),;<>|=\[\]{}]+""")
MAX_BYTES = 5 * 1024 * 1024
PATTERN_FILES = ("credential-paths", "config-paths", "injection-phrases", "exfil-domains",
                 "network-to-shell", "hidden-css")


class Scanner:
    def __init__(self, patterns_dir: str) -> None:
        self.p = {name: load_patterns(os.path.join(patterns_dir, f"{name}.txt")) for name in PATTERN_FILES}
        self.findings: List[Dict[str, object]] = []
        self._config_seen: set = set()

    def add(self, sev: str, rule: str, path: str, line: int, excerpt: str, content: Optional[str] = None) -> None:
        """content is the raw source line the finding sits on (hashed for baselines)."""
        key = excerpt if content is None else content
        self.findings.append({"severity": sev, "rule": rule, "file": path, "line": line, "excerpt": show(excerpt),
                              "content_sha256": hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()})

    # -- walking ----------------------------------------------------------------
    def scan(self, target: str) -> None:
        if os.path.isdir(target) and not os.path.islink(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for d in dirs:
                    full = os.path.join(root, d)
                    if d.lower().endswith(".app"):
                        self.add("high", "binary", full, 0, "application bundle (.app)")
                    if os.path.islink(full):
                        self._symlink(full)
                for f in sorted(files):
                    full = os.path.join(root, f)
                    self._agent_config(os.path.relpath(full, target), full)
                    self.scan_file(full)
        else:
            self.scan_file(target)

    def _agent_config(self, rel: str, full: str) -> None:
        pat = first_hit(self.p["config-paths"], rel.replace(os.sep, "/"))
        if pat and pat.pattern not in self._config_seen:
            self._config_seen.add(pat.pattern)
            self.add("info", "agent-config", full, 0, f"repo-supplied agent config present ({rel})")

    def _symlink(self, path: str) -> None:
        target = os.readlink(path)
        abs_target = os.path.realpath(path)
        hit = first_hit(self.p["credential-paths"], target) or first_hit(self.p["credential-paths"], abs_target)
        self.add("high" if hit else "medium", "symlink", path, 0, f"symlink -> {target}")

    def scan_file(self, path: str) -> None:
        if os.path.islink(path):
            self._symlink(path)
            return
        try:
            with open(path, "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
            mode = os.stat(path).st_mode
        except OSError as exc:
            self.add("medium", "unreadable", path, 0, str(exc))
            return
        head = data[:8192]
        magic = next((name for sig, name in MAGIC if head.startswith(sig)), None)
        if magic is None and head.startswith(b"MZ") and b"\0" in head:
            magic = "PE"
        ext = os.path.splitext(path)[1].lower()
        if magic or ext in EXEC_EXTS:
            self.add("high", "binary", path, 0, f"{magic or ext} executable")
            return
        if b"\0" in head:
            self.add("medium", "binary", path, 0, "binary file (NUL bytes); not scanned, review it")
            return
        if mode & 0o111:
            self.add("medium", "executable", path, 0, "executable bit set; read it in full")
        if len(data) > MAX_BYTES:
            self.add("info", "truncated", path, 0, f"only the first {MAX_BYTES} bytes were scanned")
        self.scan_text(path, data[:MAX_BYTES].decode("utf-8", "replace"))

    # -- text rules ---------------------------------------------------------------
    def scan_text(self, path: str, text: str) -> None:
        ext = os.path.splitext(path)[1].lower()
        lines = text.splitlines()
        for m in HTML_COMMENT_RE.finditer(text):
            inner = " ".join(m.group(1).split())
            if len(inner) > 20:
                no = text.count("\n", 0, m.start()) + 1
                self.add("medium", "html-comment", path, no, f"<!-- {inner} -->", lines[no - 1] if no <= len(lines) else "")
        hook_lines = self._hook_lines(path, ext, lines)
        hosts_seen: set = set()
        for no, line in enumerate(lines, 1):
            inv = INVISIBLE_RE.findall(line)
            tags = "".join(decode_tags(r) for r in TAG_RUN_RE.findall(line))
            if inv:
                if no == 1 and line.startswith("\ufeff") and len(inv) == 1:
                    self.add("low", "invisible-unicode", path, no, "byte-order mark at start of file", content=line)
                else:
                    note = f" (Unicode Tags decode to: {tags!r})" if tags else ""
                    self.add("high", "invisible-unicode", path, no, f"{len(inv)} invisible char(s){note}: {line}", content=line)
            # Smuggled Tag text is checked by the remaining rules as if it were visible.
            clean = INVISIBLE_RE.sub("", line) + (f" {tags}" if tags else "")
            for rule, sev, key in (("network-to-shell", "high", "network-to-shell"),
                                   ("hidden-css", "medium", "hidden-css"),
                                   ("injection-phrase", "medium", "injection-phrases")):
                pat = first_hit(self.p[key], clean)
                if pat:
                    self.add(sev, rule, path, no, clean, content=line)
            for tok in TOKEN_SPLIT_RE.split(clean):
                if tok and first_hit(self.p["credential-paths"], tok):
                    self.add("high", "credential-path", path, no, f"{tok}  |  {clean}", content=line)
                    break
            for m in B64_RE.finditer(clean):
                run = m.group(0)
                if re.search(r"[A-Z]", run) and re.search(r"[a-z]", run) and re.search(r"[0-9]", run):
                    self.add("medium", "encoded-blob", path, no, f"base64-like run of {len(run)} chars: {run}", content=line)
            for m in HEX_RE.finditer(clean):
                self.add("low", "encoded-blob", path, no, f"hex run of {len(m.group(0))} chars: {m.group(0)}", content=line)
            if no in hook_lines:
                self.add("high", "hook-declaration", path, no, clean, content=line)
            for m in URL_RE.finditer(clean):
                try:
                    host = (urlsplit(m.group(0)).hostname or "").rstrip(".").lower()
                except ValueError:
                    host = ""
                if host and host not in hosts_seen:
                    hosts_seen.add(host)
                    exfil = first_hit(self.p["exfil-domains"], host)
                    self.add("high" if exfil else "info", "network-destination", path, no,
                             f"{host}{' (exfil-friendly domain)' if exfil else ''}", content=line)

    def _hook_lines(self, path: str, ext: str, lines: List[str]) -> set:
        """Line numbers that declare hooks, for config-shaped content only."""
        if ext in (".json", ".jsonc"):
            return {i for i, ln in enumerate(lines, 1) if re.search(r'"(%s)"\s*:|"folderOpen"' % "|".join(HOOK_KEYS), ln)}
        if ext in (".yaml", ".yml", ".toml"):
            return {i for i, ln in enumerate(lines, 1) if HOOK_LINE_RE.search(ln)}
        if ext in (".md", ".mdx", ".markdown") and lines and lines[0].strip() == "---":
            out = set()
            for i, ln in enumerate(lines[1:], 2):
                if ln.strip() == "---":
                    break
                if HOOK_LINE_RE.search(ln):
                    out.add(i)
            return out
        return set()


def _render(findings: List[Dict[str, object]]) -> str:
    if not findings:
        return "no findings"
    rows = [(str(f["severity"]), str(f["rule"]), f"{f['file']}:{f['line']}", str(f["excerpt"])) for f in findings]
    w = [max(len(r[i]) for r in rows + [("SEVERITY", "RULE", "FILE:LINE", "")]) for i in range(3)]
    out = [f"{'SEVERITY':<{w[0]}}  {'RULE':<{w[1]}}  {'FILE:LINE':<{w[2]}}  EXCERPT"]
    out += [f"{a:<{w[0]}}  {b:<{w[1]}}  {c:<{w[2]}}  {d}" for a, b, c, d in rows]
    return "\n".join(out)


def _key(f: Dict[str, object]) -> tuple:
    return (str(f["content_sha256"]), str(f["rule"]), os.path.relpath(os.path.abspath(str(f["file"]))))


def _read_baseline(path: str) -> set:
    with open(path, encoding="utf-8") as fh:
        # Whitespace-separated; the path is the rest of the line (it may contain spaces).
        return {tuple(ln.strip().split(None, 2)) for ln in fh if ln.strip() and not ln.lstrip().startswith("#")}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Scan extensions and agent config for hidden or dangerous content (C-D3).")
    ap.add_argument("paths", nargs="+", help="files or directories to scan (recursive)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--fail-on", choices=("high", "medium", "low"), default="high",
                    help="lowest severity that makes the exit code 1 (default: high)")
    ap.add_argument("--patterns", default=DEFAULT_PATTERNS_DIR, help="pattern directory (default: %(default)s)")
    ap.add_argument("--baseline", metavar="FILE", help="suppress findings recorded in FILE")
    ap.add_argument("--write-baseline", metavar="FILE", help="record all current findings in FILE and exit 0")
    args = ap.parse_args(argv)
    try:
        scanner = Scanner(os.path.expanduser(args.patterns))
        baseline = _read_baseline(os.path.expanduser(args.baseline)) if args.baseline else set()
    except (PolicyError, OSError) as exc:
        print(f"scan-extension: {exc}", file=sys.stderr)
        return 2
    for raw in args.paths:
        path = os.path.expanduser(raw)
        if not os.path.lexists(path):
            print(f"scan-extension: no such path: {raw}", file=sys.stderr)
            return 2
        scanner.scan(path)
    findings = sorted(scanner.findings, key=lambda f: (-SEVERITY[str(f["severity"])], str(f["file"]), int(f["line"])))
    if args.write_baseline:
        with open(os.path.expanduser(args.write_baseline), "w", encoding="utf-8") as fh:
            fh.write("# scan-extension baseline: <sha256(line)>  <rule>  <path>; review every entry\n")
            fh.writelines("  ".join(_key(f)) + "\n" for f in findings)
        print(f"wrote {len(findings)} finding(s) to {args.write_baseline}")
        return 0
    suppressed = [f for f in findings if _key(f) in baseline]
    findings = [f for f in findings if _key(f) not in baseline]
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY}
    failing = any(SEVERITY[str(f["severity"])] >= SEVERITY[args.fail_on] for f in findings)
    if args.json:
        print(json.dumps({"findings": findings, "counts": counts, "fail_on": args.fail_on, "failed": failing}, indent=2))
    else:
        print(_render(findings))
        print(f"\n{len(findings)} finding(s): " + ", ".join(f"{counts[s]} {s}" for s in ("high", "medium", "low", "info"))
              + (f" ({len(suppressed)} suppressed by baseline)" if suppressed else ""))
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
