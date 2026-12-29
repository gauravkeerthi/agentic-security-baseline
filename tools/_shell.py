"""Compound shell command parser for policy-hook.py segment screening.

parse(cmd) splits a command line into simple commands ("segments") on ;, &&,
||, |, |&, &, ( and ) and newlines; strips redirections (keeping their targets
so the hook can check them as paths); extracts $(...) and backtick command
substitutions so the hook can screen them as compound commands of their own;
and lifts heredoc bodies (<<WORD, <<-WORD, <<'WORD') and here-string operands
(<<< word) out of the command as data attached to their segment. Bodies of
unquoted-delimiter heredocs still expand $(...), so those substitutions are
extracted too. Process substitution <( ... ) and >( ... ) becomes a /dev/fd
path argument in its segment, and its command list is extracted like a
command substitution so the hook screens it with every normal rule.
inner_commands() returns the strings that bash -c / sh -c / zsh -c, xargs and
eval would execute, for recursive screening.

Anything the parser cannot make sense of raises Unparseable, and the hook
denies: unbalanced quotes or parentheses (including a malformed <( or >(),
unknown operator runs, here-strings whose operand runs a command substitution.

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
ARITH = "__arith__"
FD_PATH = "/dev/fd/63"  # what <( ... ) / >( ... ) leaves in its segment: a file path argument  # what a $(( ... )) arithmetic expansion leaves behind: a value, not a command
_ARITH_TOKEN = re.compile(
    r"\s*(?:(?P<operand>__argsub__|\$\{[^}]*\}|\$[0-9#?@*$!-]|\$?[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?"
    r"|0[xX][0-9a-fA-F]+|[0-9]+(?:#[0-9a-zA-Z]+)?)"
    r"|(?P<op>\*\*=?|<<=?|>>=?|&&|\|\||\+\+|--|[-+*/%<>=!&|^~?:,]=?|[()]))")
HEREDOC_RE = re.compile(r"^__heredoc(\d+)__$")
SEPARATORS = {";", "&&", "||", "&", "(", ")"}
PIPES = {"|", "|&"}
REDIRECTS = {">", ">>", "<", ">|", "<>", "&>", "&>>", ">&", "<&"}
OPERATORS = sorted(SEPARATORS | PIPES | REDIRECTS, key=len, reverse=True)
KEYWORDS = {"!", "{", "}", "if", "then", "else", "elif", "fi", "do", "done", "while", "until"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
XARGS_VALUE_OPTS = {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "-R", "-S"}
ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
WORD_END = " \t\n;&|()<>"


class Unparseable(ValueError):
    """The command uses a construct the screening parser does not handle."""


@dataclass
class Segment:
    argv: List[str]
    redirects: List[Tuple[str, str]] = field(default_factory=list)  # (operator, target)
    pipe_from: Optional[int] = None  # index of the segment whose output is piped in
    stdin_data: List[str] = field(default_factory=list)  # heredoc bodies and here-string operands

    @property
    def text(self) -> str:
        return " ".join(shlex.quote(a) for a in self.argv)

    @property
    def regex_text(self) -> str:
        """Text for deny-pattern matching: argv plus redirections (not stdin data)."""
        return " ".join([self.text] + [f"{op} {shlex.quote(t)}" for op, t in self.redirects]).strip()


@dataclass
class Parsed:
    segments: List[Segment]
    subs: List[str]  # command substitution strings, screened recursively by the hook
    text: str  # the command with substitutions and heredoc bodies lifted out


def _read_word(s: str, j: int) -> Tuple[str, bool, int]:
    """Shell word at s[j:] with quotes removed: (word, was_quoted, end index)."""
    out, quoted = [], False
    while j < len(s) and s[j] not in WORD_END:
        c = s[j]
        if c in "'\"":
            end = s.find(c, j + 1)
            if end < 0:
                raise Unparseable("unbalanced quotes in heredoc delimiter or here-string")
            out.append(s[j + 1:end])
            quoted, j = True, end + 1
        elif c == "\\" and j + 1 < len(s):
            out.append(s[j + 1])
            quoted, j = True, j + 2
        else:
            out.append(c)
            j += 1
    return "".join(out), quoted, j


def _heredoc_start(s: str, i: int) -> Tuple[str, bool, bool, int]:
    """At s[i:] == '<<' (not '<<<'): (delimiter, strip_tabs, quoted, index after it)."""
    j = i + 2
    dash = j < len(s) and s[j] == "-"
    j += dash
    while j < len(s) and s[j] in " \t":
        j += 1
    word, quoted, j = _read_word(s, j)
    if not word:
        raise Unparseable("heredoc without a delimiter")
    return word, dash, quoted, j


def _heredoc_bodies(s: str, pos: int, pending: List[Tuple[str, bool, bool]]) -> Tuple[List[Tuple[str, bool]], int]:
    """Consume heredoc bodies starting at s[pos:]: ([(body, quoted)], index after the last terminator)."""
    bodies = []
    for delim, dash, quoted in pending:
        lines = []
        while pos <= len(s):
            nl = s.find("\n", pos)
            line = s[pos:] if nl < 0 else s[pos:nl]
            pos = len(s) + 1 if nl < 0 else nl + 1
            if (line.lstrip("\t") if dash else line) == delim:
                break
            lines.append(line)
        bodies.append(("\n".join(lines), quoted))
    return bodies, min(pos, len(s))


def _find_close(s: str, i: int, opener: str = "(", closer: str = ")") -> int:
    """Index of the closer matching an already-consumed opener at s[i-1]; heredoc-aware."""
    depth, quote, pending = 1, None, []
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
        elif s.startswith("<<<", i):
            i += 3
            continue
        elif s.startswith("<<", i):
            delim, dash, quoted, i = _heredoc_start(s, i)
            pending.append((delim, dash, quoted))
            continue
        elif c == "\n" and pending:
            _, i = _heredoc_bodies(s, i + 1, pending)
            pending = []
            continue
        elif c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise Unparseable("unbalanced command substitution")


def _is_arithmetic(body: str) -> bool:
    """True if body tokenises as an arithmetic expression: operands and operators only,
    never two operands side by side (which is what a command with arguments looks like)."""
    stripped, _ = _extract_subs(body)
    pos, prev = 0, ""
    while pos < len(stripped):
        if stripped[pos:].strip() == "":
            return True
        m = _ARITH_TOKEN.match(stripped, pos)
        if not m or m.end() == pos:
            return False
        kind = "operand" if m.group("operand") else "op"
        if kind == "operand" and prev == "operand":
            return False
        prev, pos = kind, m.end()
    return True


def _extract_subs(text: str) -> Tuple[str, List[str]]:
    """(text with $(...)/backticks replaced by a placeholder, the substitution strings)."""
    out, subs, i = [], [], 0
    while i < len(text):
        if text.startswith("$(", i):
            end = _find_close(text, i + 2)
            subs.append(text[i + 2:end])
            out.append("__argsub__")
            i = end + 1
        elif text[i] == "`":
            end = text.find("`", i + 1)
            if end < 0:
                raise Unparseable("unbalanced backtick")
            subs.append(text[i + 1:end])
            out.append("__argsub__")
            i = end + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out), subs


def _arithmetic_end(cmd: str, open_at: int) -> int:
    """For "((" starting at open_at, the index after the closing "))" if this is
    arithmetic (both parentheses match and the body is an expression), else -1."""
    try:
        outer = _find_close(cmd, open_at + 1)
        inner = _find_close(cmd, open_at + 2)
    except Unparseable:
        return -1
    if inner != outer - 1 or not _is_arithmetic(cmd[open_at + 2:inner]):
        return -1
    return outer + 1


def _body_substitutions(body: str) -> List[str]:
    """$(...) and backtick substitutions inside an unquoted-delimiter heredoc body."""
    subs, i = [], 0
    while i < len(body):
        if body.startswith("$(", i):
            end = _find_close(body, i + 2)
            subs.append(body[i + 2:end])
            i = end + 1
        elif body[i] == "`":
            end = body.find("`", i + 1)
            if end < 0:
                raise Unparseable("unbalanced backtick in heredoc")
            subs.append(body[i + 1:end])
            i = end + 1
        else:
            i += 2 if body[i] == "\\" else 1
    return subs


def _prepass(cmd: str) -> Tuple[str, List[str], List[str]]:
    """Quote-aware pass: extract substitutions, lift heredoc/here-string data out,
    newlines -> ';', drop comments, turn process substitution into a path."""
    out: List[str] = []
    subs: List[str] = []
    data: List[str] = []
    pending: List[Tuple[str, bool, bool, int]] = []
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
            if quote is None and nxt and nxt in "();<>|&":
                out.append(f"'{nxt}'")  # escaped operator (find \( ... \)) is a literal word
            else:
                out.append(cmd[i:i + 2])
            i += 2
            continue
        if c == "$" and nxt == "(":
            end = _arithmetic_end(cmd, i + 1) if cmd.startswith("((", i + 1) else -1
            if end > 0:  # $(( ... )): arithmetic; only its nested substitutions run commands
                subs += _extract_subs(cmd[i + 3:end - 2])[1]
                out.append(ARITH)
                i = end
                continue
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
            if c in "<>" and nxt == "(":  # process substitution: a path here, its commands screened
                end = _find_close(cmd, i + 2)
                subs.append(cmd[i + 2:end])
                out.append(FD_PATH)
                i = end + 1
                continue
            if cmd.startswith("<<<", i):
                j = i + 3
                while j < len(cmd) and cmd[j] in " \t":
                    j += 1
                raw_start = j
                word, quoted, j = _read_word(cmd, j)
                raw = cmd[raw_start:j]
                if ("$(" in raw or "`" in raw) and not raw.startswith("'"):
                    raise Unparseable("here-string operand runs a command substitution")
                out.append(f" __heredoc{len(data)}__ ")
                data.append(word)
                i = j
                continue
            if c == "<" and nxt == "<":
                delim, dash, quoted, i = _heredoc_start(cmd, i)
                out.append(f" __heredoc{len(data)}__ ")
                pending.append((delim, dash, quoted, len(data)))
                data.append("")
                continue
            if c == "\n":
                out.append(" ; ")
                if pending:
                    bodies, i = _heredoc_bodies(cmd, i + 1, [(d, s, q) for d, s, q, _ in pending])
                    for (body, quoted), (_, _, _, idx) in zip(bodies, pending):
                        data[idx] = body
                        if not quoted:
                            subs += _body_substitutions(body)
                    pending = []
                    continue
                i += 1
                continue
            if c == "(" and nxt == "(" and (not out or out[-1][-1:] in " \t;&|("):
                end = _arithmetic_end(cmd, i)
                if end > 0:  # (( ... )) arithmetic command: no command of its own
                    subs += _extract_subs(cmd[i + 2:end - 2])[1]
                    i = end
                    continue
            if c == "#" and (not out or out[-1][-1:] in " \t;&|()"):
                while i < len(cmd) and cmd[i] != "\n":
                    i += 1
                continue
        out.append(c)
        i += 1
    if quote:
        raise Unparseable("unbalanced quotes")
    if pending:
        raise Unparseable("heredoc without a body")
    return "".join(out), subs, data


def _split_ops(tok: str) -> List[str]:
    ops, rest = [], tok
    while rest:
        op = next((o for o in OPERATORS if rest.startswith(o)), None)
        if op is None:
            raise Unparseable(f"unsupported operator {tok!r}")
        ops.append(op)
        rest = rest[len(op):]
    return ops


def parse(cmd: str) -> Parsed:
    """Split a compound command into segments; see the module docstring."""
    text, subs, data = _prepass(cmd)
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
        if cur.argv or cur.redirects or cur.stdin_data:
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
        m = HEREDOC_RE.match(tok) if not is_op else None
        if m:
            cur.stdin_data.append(data[int(m.group(1))])
        elif not is_op:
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
    return Parsed(segments, subs, text)


def strip_quoted(text: str) -> str:
    """text with the contents of quoted strings removed (quotes kept), for
    whole-command patterns that must not fire on data inside strings."""
    out, quote = [], None
    for c in text:
        if quote:
            if c == quote:
                quote = None
                out.append(c)
        elif c in "'\"":
            quote = c
            out.append(c)
        else:
            out.append(c)
    return "".join(out)


def assignments(argv: List[str]) -> Optional[dict]:
    """{VAR: value} when a segment only assigns variables (optionally via export)."""
    args = argv[1:] if argv[:1] == ["export"] else argv
    if not args or not all(ASSIGNMENT_RE.match(a) for a in args):
        return None
    return dict(a.split("=", 1) for a in args)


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
