"""Minimal YAML-subset parser, used only when PyYAML is not installed.

Supported, and nothing else:
  - block mappings and block sequences (indentation with spaces, no tabs)
  - scalars: str, int, bool, null (YAML 1.1 bool words, as PyYAML resolves them)
  - single- and double-quoted strings
  - '#' comments (at line start or after whitespace, outside quotes)
  - one-line flow sequences [a, b] and flow mappings {k: v}, nestable

Anything outside the subset (anchors, aliases, tags, block scalars, multi-line
flow, multiple documents, floats, octal/hex ints, timestamps) raises
MiniYAMLError instead of guessing. Duplicate keys also raise: a second key can
silently hide a setting from a reviewer. The caller treats any error as a
policy error and fails closed.
"""
from __future__ import annotations

import re
from typing import Any, List, Optional, Tuple

__all__ = ["MiniYAMLError", "loads"]


class MiniYAMLError(ValueError):
    """Raised for malformed input or input outside the supported subset."""


_NULLS = {"", "~", "null", "Null", "NULL"}
_TRUE = {"true", "True", "TRUE", "yes", "Yes", "YES", "on", "On", "ON"}
_FALSE = {"false", "False", "FALSE", "no", "No", "NO", "off", "Off", "OFF"}
_INT_RE = re.compile(r"^[-+]?(0|[1-9][0-9]*)$")
# Plain scalars PyYAML would turn into something other than str or a simple
# int. We refuse them rather than diverge silently: quote the value instead.
_UNSUPPORTED_SCALAR_RE = re.compile(
    r"^([-+]?([0-9][0-9_]*)?\.[0-9_]*([eE][-+]?[0-9]+)?"  # float
    r"|[-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN)"  # inf / nan
    r"|[-+]?0[0-7_]+|[-+]?0x[0-9a-fA-F_]+|[-+]?0b[01_]+"  # octal / hex / binary
    r"|[-+]?[1-9][0-9_]*_[0-9_]*"  # int with underscores
    r"|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}.*)$"  # timestamp
)
_FORBIDDEN_START = set("&*!|>%@`")
_ESCAPES = {
    "0": "\0", "a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f",
    "r": "\r", "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\",
}
_HEX_LEN = {"x": 2, "u": 4, "U": 8}


class _Line:
    __slots__ = ("indent", "text", "lineno")

    def __init__(self, indent: int, text: str, lineno: int) -> None:
        self.indent = indent
        self.text = text
        self.lineno = lineno


def _err(lineno: int, msg: str) -> MiniYAMLError:
    return MiniYAMLError(f"line {lineno}: {msg}")


def _strip_comment(raw: str, lineno: int) -> str:
    """Remove a trailing comment, honouring quoted scalars.

    A quote only opens a quoted scalar where a scalar can start (line start,
    or after ':', '-', '[', '{', ','), so apostrophes inside plain text such
    as "don't" are not mistaken for quotes.
    """
    i, n = 0, len(raw)
    prev = ""  # previous non-space character outside quotes
    while i < n:
        c = raw[i]
        if c in "'\"" and prev in ("", ":", "-", "[", "{", ","):
            j = i + 1
            while j < n:
                if c == "'" and raw[j] == "'":
                    if j + 1 < n and raw[j + 1] == "'":
                        j += 2
                        continue
                    break
                if c == '"' and raw[j] == "\\":
                    j += 2
                    continue
                if c == '"' and raw[j] == '"':
                    break
                j += 1
            if j >= n:
                raise _err(lineno, "unterminated quoted string (multi-line scalars are not supported)")
            i = j + 1
            prev = c
            continue
        if c == "#" and (i == 0 or raw[i - 1] in " \t"):
            return raw[:i].rstrip()
        if not c.isspace():
            prev = c
        i += 1
    return raw.rstrip()


def _logical_lines(text: str) -> List[_Line]:
    out: List[_Line] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.lstrip(" ")
        lead = raw[: len(raw) - len(stripped)]
        if stripped.startswith("\t") or "\t" in lead:
            raise _err(lineno, "tab in indentation")
        body = _strip_comment(stripped, lineno)
        if not body:
            continue
        if body in ("---", "...") or body.startswith("--- ") or body.startswith("%"):
            raise _err(lineno, "document markers and directives are not supported")
        out.append(_Line(len(lead), body, lineno))
    return out


def _is_seq_item(text: str) -> bool:
    return text == "-" or text.startswith("- ")


def _parse_quoted(s: str, pos: int, lineno: int) -> Tuple[str, int]:
    """Parse a quoted string starting at s[pos]; return (value, index after)."""
    q = s[pos]
    i = pos + 1
    buf: List[str] = []
    while i < len(s):
        c = s[i]
        if q == "'":
            if c == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                return "".join(buf), i + 1
            buf.append(c)
            i += 1
            continue
        if c == '"':
            return "".join(buf), i + 1
        if c == "\\":
            if i + 1 >= len(s):
                break
            e = s[i + 1]
            if e in _ESCAPES:
                buf.append(_ESCAPES[e])
                i += 2
                continue
            if e in _HEX_LEN:
                digits = s[i + 2 : i + 2 + _HEX_LEN[e]]
                if len(digits) != _HEX_LEN[e] or not re.fullmatch(r"[0-9a-fA-F]+", digits):
                    raise _err(lineno, f"bad \\{e} escape")
                buf.append(chr(int(digits, 16)))
                i += 2 + _HEX_LEN[e]
                continue
            raise _err(lineno, f"unsupported escape \\{e}")
        buf.append(c)
        i += 1
    raise _err(lineno, "unterminated quoted string")


def _resolve_plain(tok: str, lineno: int) -> Any:
    if tok in _NULLS:
        return None
    if tok in _TRUE:
        return True
    if tok in _FALSE:
        return False
    if _INT_RE.match(tok):
        return int(tok)
    if _UNSUPPORTED_SCALAR_RE.match(tok):
        raise _err(lineno, f"unsupported scalar {tok!r}; quote it")
    if tok[0] in _FORBIDDEN_START:
        raise _err(lineno, f"unsupported YAML feature at {tok!r} (anchors, aliases, tags, block scalars)")
    if ": " in tok or tok.endswith(":"):
        raise _err(lineno, f"unexpected ':' in plain scalar {tok!r}")
    return tok


def _parse_flow(s: str, pos: int, lineno: int) -> Tuple[Any, int]:
    """Parse one flow node (sequence, mapping, quoted or plain scalar)."""
    n = len(s)
    while pos < n and s[pos] == " ":
        pos += 1
    if pos >= n:
        raise _err(lineno, "unterminated flow collection (multi-line flow is not supported)")
    c = s[pos]
    if c == "[":
        items: List[Any] = []
        pos += 1
        while True:
            while pos < n and s[pos] == " ":
                pos += 1
            if pos < n and s[pos] == "]":
                return items, pos + 1
            val, pos = _parse_flow(s, pos, lineno)
            items.append(val)
            while pos < n and s[pos] == " ":
                pos += 1
            if pos < n and s[pos] == ",":
                pos += 1
            elif pos < n and s[pos] == "]":
                return items, pos + 1
            else:
                raise _err(lineno, "expected ',' or ']' in flow sequence")
    if c == "{":
        mapping: dict = {}
        pos += 1
        while True:
            while pos < n and s[pos] == " ":
                pos += 1
            if pos < n and s[pos] == "}":
                return mapping, pos + 1
            if pos < n and s[pos] in "'\"":
                key, pos = _parse_quoted(s, pos, lineno)
            else:
                m = re.compile(r"[^,:\[\]{}]*").match(s, pos)
                key = _resolve_plain(m.group(0).strip(), lineno) if m.group(0).strip() else None
                pos = m.end()
            while pos < n and s[pos] == " ":
                pos += 1
            if pos >= n or s[pos] != ":":
                raise _err(lineno, "expected ':' in flow mapping")
            pos += 1
            val, pos = _parse_flow(s, pos, lineno)
            if key in mapping:
                raise _err(lineno, f"duplicate key {key!r}")
            mapping[key] = val
            while pos < n and s[pos] == " ":
                pos += 1
            if pos < n and s[pos] == ",":
                pos += 1
            elif pos < n and s[pos] == "}":
                return mapping, pos + 1
            else:
                raise _err(lineno, "expected ',' or '}' in flow mapping")
    if c in "'\"":
        return _parse_quoted(s, pos, lineno)
    m = re.compile(r"[^,\[\]{}]*").match(s, pos)
    tok = m.group(0).strip()
    if not tok:
        raise _err(lineno, "empty flow item")
    return _resolve_plain(tok, lineno), m.end()


def _parse_inline(rest: str, lineno: int) -> Any:
    rest = rest.strip()
    if rest[0] in "[{'\"":
        val, pos = _parse_flow(rest, 0, lineno) if rest[0] in "[{" else _parse_quoted(rest, 0, lineno)
        if rest[pos:].strip():
            raise _err(lineno, f"trailing content after value: {rest[pos:].strip()!r}")
        return val
    return _resolve_plain(rest, lineno)


def _split_key(text: str, lineno: int) -> Optional[Tuple[Any, str]]:
    """Return (key, rest) for 'key: rest' or 'key:', else None."""
    if text[0] in "'\"":
        key, pos = _parse_quoted(text, 0, lineno)
        if pos < len(text) and text[pos] == ":" and (pos + 1 == len(text) or text[pos + 1] == " "):
            return key, text[pos + 1 :].strip()
        return None
    if text[0] in "[{":
        return None
    m = re.search(r":( |$)", text)
    if not m:
        return None
    return _resolve_plain(text[: m.start()].strip(), lineno), text[m.end() :].strip()


class _Parser:
    def __init__(self, lines: List[_Line]) -> None:
        self.lines = lines
        self.i = 0

    def block(self, indent: int) -> Any:
        if _is_seq_item(self.lines[self.i].text):
            return self.seq(indent)
        return self.mapping(indent)

    def mapping(self, indent: int) -> dict:
        out: dict = {}
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if line.indent < indent:
                break
            if line.indent > indent:
                raise _err(line.lineno, "unexpected indentation")
            if _is_seq_item(line.text):
                raise _err(line.lineno, "sequence item where a mapping key was expected")
            kv = _split_key(line.text, line.lineno)
            if kv is None:
                raise _err(line.lineno, f"expected 'key: value', got {line.text!r}")
            key, rest = kv
            if key in out:
                raise _err(line.lineno, f"duplicate key {key!r}")
            self.i += 1
            if rest:
                out[key] = _parse_inline(rest, line.lineno)
                continue
            nxt = self.lines[self.i] if self.i < len(self.lines) else None
            if nxt is not None and (nxt.indent > indent or (nxt.indent == indent and _is_seq_item(nxt.text))):
                out[key] = self.block(nxt.indent)
            else:
                out[key] = None
        return out

    def seq(self, indent: int) -> list:
        out: list = []
        while self.i < len(self.lines):
            line = self.lines[self.i]
            if line.indent < indent or not _is_seq_item(line.text):
                if line.indent > indent:
                    raise _err(line.lineno, "unexpected indentation")
                break
            if line.indent > indent:
                raise _err(line.lineno, "unexpected indentation")
            rest = line.text[1:].lstrip(" ")
            if not rest:
                self.i += 1
                nxt = self.lines[self.i] if self.i < len(self.lines) else None
                out.append(self.block(nxt.indent) if nxt is not None and nxt.indent > indent else None)
                continue
            col = indent + len(line.text) - len(rest)
            if _is_seq_item(rest) or (rest[0] not in "[{'\"" and _split_key(rest, line.lineno)) or (
                rest[0] in "'\"" and _split_key(rest, line.lineno)
            ):
                # "- key: v" or "- - x": re-read this line as a nested block at its column.
                self.lines[self.i] = _Line(col, rest, line.lineno)
                out.append(self.block(col))
                continue
            out.append(_parse_inline(rest, line.lineno))
            self.i += 1
        return out


def loads(text: str) -> Any:
    """Parse a YAML-subset document; raise MiniYAMLError on anything unsupported."""
    lines = _logical_lines(text)
    if not lines:
        return None
    if len(lines) == 1 and _split_key(lines[0].text, lines[0].lineno) is None and not _is_seq_item(lines[0].text):
        return _parse_inline(lines[0].text, lines[0].lineno)
    parser = _Parser(lines)
    value = parser.block(lines[0].indent)
    if parser.i != len(lines):
        raise _err(lines[parser.i].lineno, "unexpected content (check indentation)")
    return value
