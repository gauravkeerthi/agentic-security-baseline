"""Compound shell command parser for policy-hook.py segment screening.

parse(cmd) splits a command line into simple commands ("segments") on ;, &&,
||, |, |&, &, ( and ) and newlines; strips redirections (keeping their targets
so the hook can check them as paths); and extracts $(...) and backtick
command substitutions so the hook can screen them as compound commands of
their own. inner_commands() returns the strings that bash -c / sh -c / zsh -c,
xargs and eval would execute, for recursive screening.

Anything the parser cannot make sense of raises Unparseable, and the hook
denies: heredocs and here-strings, process substitution <( >(, unbalanced
quotes or parentheses, unknown operator runs.

This is a screening parser, not a shell: it errs towards splitting more and
denying when unsure. Words are not expanded ($VAR, globs, ~ stay literal).
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

SUBST = "__cmdsubst__"
SEPARATORS = {";", "&&", "||", "&", "(", ")"}
PIPES = {"|", "|&"}
REDIRECTS = {">", ">>", "<", ">|", "<>", "&>", "&>>", ">&", "<&"}
OPERATORS = sorted(SEPARATORS | PIPES | REDIRECTS, key=len, reverse=True)
KEYWORDS = {"!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
XARGS_VALUE_OPTS = {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-R", "-S"}
ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


class Unparseable(ValueError):
    """The command uses a construct the screening parser does not handle."""


@dataclass
class Segment:
    argv: List[str]
    redirects: List[Tuple[str, str]] = field(default_factory=list)  # (operator, target)
    pipe_from: Optional[int] = None  # index of the segment whose output is piped in

    @property
    def text(self) -> str:
        return " ".join(shlex.quote(a) for a in self.argv)

    @property
    def regex_text(self) -> str:
        """Text for deny-pattern matching: argv plus redirections."""
        return " ".join([self.text] + [f"{op} {shlex.quote(t)}" for op, t in self.redirects]).strip()


def _find_close(s: str, i: int, opener: str = "(", closer: str = ")") -> int:
    """Index of the closer matching an already-consumed opener at s[i-1]."""
    depth, quote = 1, None
    while i < len(s):
        c = s[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == "\\":
            i += 2
            continue
        elif c in "'\"":
            quote = c
        elif c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise Unparseable("unbalanced command substitution")


def _prepass(cmd: str) -> Tuple[str, List[str]]:
    """Quote-aware pass: extract substitutions, newlines -> ';', drop comments,
    reject heredocs and process substitution."""
    out: List[str] = []
    subs: List[str] = []
    i, quote = 0, None
    while i < len(cmd):
        c = cmd[i]
        nxt = cmd[i + 1] if i + 1 < len(cmd) else ""
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\":
            if nxt == "\n" and quote is None:
                i += 2  # line continuation
                continue
            out.append(cmd[i:i + 2])
            i += 2
            continue
        if c == "$" and nxt == "(":
            end = _find_close(cmd, i + 2)
            subs.append(cmd[i + 2:end])
            out.append(SUBST)
            i = end + 1
            continue
        if c == "`":
            end = i + 1
            while end < len(cmd) and cmd[end] != "`":
                end += 2 if cmd[end] == "\\" else 1
            if end >= len(cmd):
                raise Unparseable("unbalanced backtick")
            subs.append(cmd[i + 1:end].replace("\\`", "`"))
            out.append(SUBST)
            i = end + 1
            continue
        if c == '"':
            quote = None if quote == '"' else '"'
        elif c == "'" and quote is None:
            quote = "'"
        elif quote is None:
            if c in "<>" and nxt == "(":
                raise Unparseable("process substitution")
            if c == "<" and nxt == "<":
                raise Unparseable("heredoc or here-string")
            if c == "\n":
                out.append(" ; ")
                i += 1
                continue
            if c == "#" and (not out or out[-1][-1:] in " \t;&|()"):
                while i < len(cmd) and cmd[i] != "\n":
                    i += 1
                continue
        out.append(c)
        i += 1
    if quote:
        raise Unparseable("unbalanced quotes")
    return "".join(out), subs


def _split_ops(tok: str) -> List[str]:
    ops, rest = [], tok
    while rest:
        op = next((o for o in OPERATORS if rest.startswith(o)), None)
        if op is None:
            raise Unparseable(f"unsupported operator {tok!r}")
        ops.append(op)
        rest = rest[len(op):]
    return ops


def parse(cmd: str) -> Tuple[List[Segment], List[str]]:
    """Return (segments, command-substitution strings)."""
    text, subs = _prepass(cmd)
    lex = shlex.shlex(text, posix=True, punctuation_chars="();<>|&")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        raw = list(lex)
    except ValueError as exc:
        raise Unparseable(str(exc)) from exc
    tokens: List[Tuple[str, bool]] = []  # (token, is_operator)
    for t in raw:
        if t and all(ch in "();<>|&" for ch in t):
            tokens += [(op, True) for op in _split_ops(t)]
        else:
            tokens.append((t, False))
    segments: List[Segment] = []
    cur = Segment([])
    pipe_next: Optional[int] = None
    i = 0

    def close(pipe: bool) -> None:
        nonlocal cur, pipe_next
        if cur.argv or cur.redirects:
            cur.pipe_from = pipe_next
            segments.append(cur)
            pipe_next = len(segments) - 1 if pipe else None
        elif pipe:
            raise Unparseable("pipe without a command")
        else:
            pipe_next = None
        cur = Segment([])

    while i < len(tokens):
        tok, is_op = tokens[i]
        if not is_op:
            cur.argv.append(tok)
        elif tok in REDIRECTS:
            if i + 1 >= len(tokens) or tokens[i + 1][1]:
                raise Unparseable(f"redirection {tok} without a target")
            if cur.argv and cur.argv[-1].isdigit():
                cur.argv.pop()  # fd number such as the 2 in 2>err
            target = tokens[i + 1][0]
            if not (tok in (">&", "<&") and (target.isdigit() or target == "-")):
                cur.redirects.append((tok, target))
            i += 1
        else:
            close(tok in PIPES)
        i += 1
    close(False)
    return segments, subs


def effective(argv: List[str]) -> List[str]:
    """argv with leading assignments, keywords and transparent wrappers removed."""
    args = list(argv)
    while args:
        head = os.path.basename(args[0])
        if ASSIGNMENT_RE.match(args[0]) or args[0] in KEYWORDS or head in ("command", "builtin", "exec", "time"):
            args = args[1:]
        elif head == "env" and len(args) > 1:
            rest = args[1:]
            while rest and (ASSIGNMENT_RE.match(rest[0]) or rest[0].startswith("-")):
                rest = rest[1:]
            return effective(rest) if rest else ["env"]
        elif head == "nice" and len(args) > 1:
            args = args[3:] if args[1] == "-n" else args[1:]
        elif head == "timeout" and len(args) > 2:
            rest = args[1:]
            while rest and rest[0].startswith("-"):
                rest = rest[1:]
            args = rest[1:]  # drop the duration
        elif head == "stdbuf":
            args = [a for a in args[1:] if not a.startswith("-")] if len(args) > 1 else []
        else:
            break
    while args and args[-1] == "}":
        args = args[:-1]
    return args


def inner_commands(eff: List[str]) -> List[str]:
    """Command strings that this simple command will itself execute."""
    if not eff:
        return []
    head = os.path.basename(eff[0])
    if head in SHELLS:
        for j, a in enumerate(eff[1:], 1):
            if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a):
                if j + 1 >= len(eff):
                    raise Unparseable(f"{head} -c without a command")
                return [eff[j + 1]]
        return []
    if head == "eval":
        return [" ".join(eff[1:])]
    if head == "xargs":
        rest = eff[1:]
        while rest and rest[0].startswith("-"):
            rest = rest[2:] if rest[0] in XARGS_VALUE_OPTS else rest[1:]
        return [" ".join(shlex.quote(a) for a in rest) or "echo"]
    return []
