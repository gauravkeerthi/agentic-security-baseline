"""Shell-command screening for policy-hook.py (C-F2): the segment-by-segment
checks, stdin data (heredocs, here-strings), pipelines, git rules, the ask list
and inspect-then-allow for scripts. Mixed into the hook's checker, which
provides the policy, agent config, path verdicts and pattern lists.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import _inspect
import _shell
from _policy import first_hit

CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_DEPTH = 4
WRITE_REDIRECTS = {">", ">>", ">|", "<>", "&>", "&>>"}
SAFE_SINKS = {"/dev/null", "/dev/stdout", "/dev/stderr"}
# ponytail: shell-semantics word lists live here, not in patterns/; move them if they start to churn.
WRITERS = {"cp", "mv", "rm", "rmdir", "tee", "touch", "mkdir", "ln", "chmod", "chown", "truncate", "dd", "install",
           "rsync", "patch", "unzip", "tar", "sed", "perl", "awk"}
FETCHERS = {"curl", "wget", "fetch", "http", "https", "xh", "aria2c", "nc", "ncat", "socat", "dig", "nslookup", "host", "ssh"}
DECODERS = {"base64", "xxd", "openssl", "uudecode", "gunzip", "zcat"}
ENV_DUMPERS = {"env", "printenv", "set", "export", "declare", "typeset", "compgen"}
REMOTE_CHANGES = {"add", "set-url", "remove", "rm", "rename"}
VAR_RE = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
TOKEN_SPLIT_RE = re.compile(r"""[\s"'`(),;<>|=]+""")


@dataclass
class Decision:
    decision: str  # "allow" | "deny" | "ask"
    reason: str
    rule: str
    cap_class: Optional[str] = None
    detail: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)  # merged into the audit record

    def hook_json(self) -> Dict[str, Any]:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": self.decision,
                                       "permissionDecisionReason": self.reason}}


def _deny(reason: str, rule: str, detail: str = "") -> Decision:
    return Decision("deny", reason, rule, detail=detail)


def _resolve(value: str, cwd: str) -> str:
    return os.path.realpath(os.path.join(cwd, os.path.expanduser(value)))


class ScreeningMixin:
    """Shell screening; expects the attributes and path helpers of policy-hook's _Checker."""

    def _screen(self, cmd: str, depth: int) -> Decision:
        if depth > MAX_DEPTH:
            return _deny("unparseable: nesting too deep", "unparseable")
        if CONTROL_RE.search(cmd):
            return _deny("control characters in command", "control_chars")
        try:
            parsed = _shell.parse(cmd)
        except _shell.Unparseable as exc:
            return _deny(f"unparseable: {exc}", "unparseable")
        segs, subs = parsed.segments, parsed.subs
        if not segs and not subs:
            return _deny("empty command", "unparseable")
        one = len(segs) == 1 and not subs and not segs[0].redirects and not segs[0].stdin_data
        raw = cmd.strip() if one else None

        def label(i: int) -> str:
            return f"segment {i + 1} `{segs[i].text[:80]}`: " if len(segs) > 1 else ""

        # Pass 1: the dangerous tier, every segment, so the most useful reason wins.
        infos: List[Dict[str, Any]] = []
        for i, seg in enumerate(segs):
            d, info = self._danger(seg, segs, i, depth)
            if d is not None:
                return _deny(label(i) + d.reason, d.rule, d.detail)
            infos.append(info)
        results: List[Decision] = []
        for sub in subs:
            d = self._screen(sub, depth + 1)
            if d.decision == "deny":
                return _deny(f"command substitution `{sub[:60]}`: {d.reason}", d.rule, d.detail)
            results.append(d)
        for key, pats in (("dangerous_commands", self.pol.patterns["dangerous_commands"]),
                          ("network-to-shell", self.extra["network-to-shell"]), ("bypass-flags", self.extra["bypass-flags"])):
            pat = first_hit(pats, parsed.text)  # backstop for patterns spanning segments (heredoc data excluded)
            if pat:
                return _deny(f"whole command matches {key}", "dangerous_command", pat.pattern)
        # Pass 2: ask list, mode (exact allow list or deny-list), script inspection.
        assigned: Dict[str, str] = {}
        for i, seg in enumerate(segs):
            assigned.update(_shell.assignments(seg.argv) or {})
            d = self._mode(seg, infos[i], raw, dict(assigned))
            if d.decision == "deny":
                return _deny(label(i) + d.reason, d.rule, d.detail)
            results.append(d)
        pushes = "pushes" if any(r.cap_class == "pushes" for r in results) else None
        asks = [r for r in results if r.decision == "ask"]
        if asks:
            return Decision("ask", asks[0].reason, asks[0].rule, detail=asks[0].detail)
        notes = [r.reason for r in results if r.reason]
        return Decision("allow", "; ".join(notes) or "allowed", results[-1].rule if len(segs) == 1 else "segments",
                        cap_class=pushes, detail=" | ".join(r.detail for r in results if r.detail))

    def _consumer(self, segs: List[_shell.Segment], idx: int, name: str) -> str:
        """Interpreter that executes this segment's stdin data, if any (itself or downstream in a pipe)."""
        if _inspect.INTERPRETER_RE.match(name):
            return name
        for j in range(idx + 1, len(segs)):
            if segs[j].pipe_from is None:
                break
            down = _shell.effective(segs[j].argv)
            if down and _inspect.INTERPRETER_RE.match(os.path.basename(down[0])):
                return os.path.basename(down[0])
        return ""

    def _stdin_data(self, seg: _shell.Segment, segs: List[_shell.Segment], idx: int, name: str, depth: int,
                    info: Dict[str, Any]) -> Optional[Decision]:
        """Heredoc bodies and here-strings: code when an interpreter consumes them, else data."""
        consumer = self._consumer(segs, idx, name)
        for body in seg.stdin_data:
            flat = " ".join(body.split())
            if consumer in _shell.SHELLS:
                d = self._screen(body, depth + 1)
                if d.decision == "deny":
                    return _deny(f"heredoc run by {consumer}: {d.reason}", d.rule, d.detail)
                if d.decision == "ask":
                    info["asks"].append(d)
            elif consumer:
                pat = first_hit(self.pol.patterns["dangerous_commands"], f"{consumer} -c {shlex.quote(flat)}")
                if pat:
                    return _deny(f"heredoc code for {consumer} matches dangerous_commands", "dangerous_command", pat.pattern)
            pat = first_hit(self.extra["network-to-shell"], flat)
            if pat:
                return _deny("heredoc or here-string contains network-to-shell", "dangerous_command", pat.pattern)
            for tok in TOKEN_SPLIT_RE.split(body):
                verdict = self._cred_verdict(tok, "heredoc mentions") if tok else None
                if verdict and verdict.decision == "deny":
                    return verdict
                if verdict:
                    info["asks"].append(verdict)
        return None

    def _danger(self, seg: _shell.Segment, segs: List[_shell.Segment], idx: int, depth: int):
        """Dangerous-tier checks for one segment: (deny or None, info for pass 2)."""
        eff = _shell.effective(seg.argv)
        name = os.path.basename(eff[0]) if eff else ""
        info: Dict[str, Any] = {"eff": eff, "name": name, "notes": [], "inner": [], "asks": [], "writes": []}
        if eff and ("$" in eff[0] or "`" in eff[0] or _shell.SUBST in eff[0]):
            return _deny(f"unparseable: command name built at run time ({eff[0][:40]}) cannot be screened", "unparseable"), info
        for key, pats in (("dangerous_commands", self.pol.patterns["dangerous_commands"]),
                          ("network-to-shell", self.extra["network-to-shell"]), ("bypass-flags", self.extra["bypass-flags"])):
            pat = first_hit(pats, seg.regex_text)
            if pat:
                return _deny(f"matches {key}", "dangerous_command", pat.pattern), info
        cands = [t for tok in seg.argv for t in [tok] + ([tok.split("=", 1)[1]] if tok.startswith("-") and "=" in tok else [])]
        for cand in cands + [t for _, t in seg.redirects]:
            verdict = self._cred_verdict(cand, "names")
            if verdict and verdict.decision == "deny":
                return verdict, info
            if verdict:
                info["asks"].append(verdict)
        writes = [t for op, t in seg.redirects if op in WRITE_REDIRECTS and t not in SAFE_SINKS]
        modifying = name in WRITERS and (name not in ("sed", "perl", "awk") or any(a.startswith("-i") for a in eff[1:]))
        for target in writes + (eff[1:] if modifying else []):
            hit = self._protected_hit(target, cred=False)
            if hit:
                return _deny(f"writes a protected path: {target}", "protected_path", hit), info
        try:
            inners = _shell.inner_commands(eff)
        except _shell.Unparseable as exc:
            return _deny(f"unparseable: {exc}", "unparseable"), info
        for inner in inners:
            d = self._screen(inner, depth + 1)
            if d.decision == "deny":
                return _deny(f"inner command `{inner[:60]}`: {d.reason}", d.rule, d.detail), info
            info["inner"].append(d)
        d = self._stdin_data(seg, segs, idx, name, depth, info)
        if d is not None:
            return d, info
        reason = self._pipeline(seg, segs, eff, name, writes)
        if reason:
            return _deny(reason, "pipeline"), info
        if self.deny_list and name == "git":
            reason = self._git_rules(eff)
            if reason:
                return _deny(reason, "git"), info
        for host in _inspect.url_hosts(seg.argv):
            if self._exfil(host):
                return _deny(f"URL host {host} is an exfil-friendly service", "exfil_domain"), info
        out = _inspect.download_output(eff) if name in ("curl", "wget") else None
        if out:
            if self.ac.inspect_downloads and _inspect.executable_download(out):
                return _deny(f"download of an executable file type: {out}", "download"), info
            hit = self._protected_hit(out, cred=False)
            if hit:
                return _deny(f"download writes a protected path: {out}", "protected_path", hit), info
            writes.append(out)
            info["notes"].append(f"download to {out}")
        info["writes"] = writes
        return None, info

    def _mode(self, seg: _shell.Segment, info: Dict[str, Any], raw: Optional[str], assigned: Dict[str, str]) -> Decision:
        """Ask list, then the agent's mode, then script inspection."""
        ac, eff, name, notes = self.ac, info["eff"], info["name"], list(info["notes"])
        pushes = "pushes" if name == "git" and "push" in eff[1:] else None
        if info["asks"]:
            return info["asks"][0]
        for entry in ac.ask:
            if self._ask_hit(eff or seg.argv, entry):
                return Decision("ask", f"'{entry}' always routes to a human", "ask", cap_class=pushes)
        rule = "deny_list"
        if not self.deny_list:
            wrapper_ok = bool(info["inner"]) and name in _shell.SHELLS | {"eval"} and all(
                r.decision == "allow" for r in info["inner"])
            cands = [seg.text] + ([raw] if raw else [])
            match = next((p for p in ac.shell_allow for c in cands if p.fullmatch(c)), None)
            if not wrapper_ok and not match:
                return _deny("no shell.allow rule matches exactly", "shell_allow")
            for target in info["writes"]:
                if not self._under(_resolve(target, self.cwd), self.roots):
                    return _deny(f"writes outside write_roots: {target}", "write_roots")
            rule = "shell_allow"
        expand = lambda t: VAR_RE.sub(lambda m: assigned.get(m.group(1), os.environ.get(m.group(1), m.group(0))), t)
        target = _inspect.script_target([expand(t) for t in eff], [self.cwd, self.pol.fleet_root, os.getcwd()])
        if target and ac.inspect_scripts and name != "eval":
            if self._under(target, self.roots):
                notes.append(f"not inspected (under write roots): {target}")
            elif "$" in target:
                return _deny(f"script path {target} has an unresolved variable; cannot inspect", "inspect")
            else:
                d = self._inspect_script(target, pushes)
                if d.decision != "allow":
                    return d
                notes.append(d.reason)
        notes = notes or ["allowed (deny-list mode)" if self.deny_list else "matches shell.allow"]
        return Decision("allow", "; ".join(notes), rule, cap_class=pushes)

    def _pipeline(self, seg: _shell.Segment, segs: List[_shell.Segment], eff: List[str], name: str,
                  writes: List[str]) -> Optional[str]:
        is_dump = name in ENV_DUMPERS and (name != "env" or len(eff) == 1) and (name != "export" or "-p" in eff)
        if is_dump and writes:
            return f"environment dump redirected to {writes[0]}"
        if seg.pipe_from is None:
            return None
        receiver = name
        if name == "xargs":
            inner = _shell.inner_commands(eff)
            receiver = os.path.basename(inner[0].split()[0]) if inner and inner[0].split() else ""
        j: Optional[int] = seg.pipe_from
        while j is not None:
            up = _shell.effective(segs[j].argv)
            up_name = os.path.basename(up[0]) if up else ""
            if _inspect.INTERPRETER_RE.match(receiver) and (up_name in FETCHERS or up_name in DECODERS):
                return f"pipes the output of `{segs[j].text[:60]}` into an interpreter ({receiver})"
            if up_name in ENV_DUMPERS and (up_name != "env" or len(up) == 1):
                return f"receives an environment dump from `{segs[j].text[:60]}`"
            j = segs[j].pipe_from
        return None

    @staticmethod
    def _git_rules(eff: List[str]) -> Optional[str]:
        args, i = eff[1:], 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree") else 1
        sub, rest = (args[i], args[i + 1:]) if i < len(args) else ("", [])
        if sub == "remote" and rest[:1] and rest[0] in ("add", "set-url", "rename"):
            return f"git remote {rest[0]} (new git remotes are in the dangerous tier)"
        if sub == "push":
            targets = [a for a in rest if not a.startswith("-")]
            if targets not in (["origin", "main"], ["origin", "master"]):
                return "git push to anything but origin main|master"
        return None

    @staticmethod
    def _ask_hit(tokens: List[str], entry: str) -> bool:
        """Whole-word match of an ask entry; "git remote" means changing remotes only."""
        words = entry.split()
        names = [os.path.basename(t) for t in tokens]
        if len(words) == 1:
            return words[0] in names
        for i, n in enumerate(names):
            if n != words[0]:
                continue
            j = i + 1
            for w in words[1:]:
                while j < len(names) and names[j] != w:
                    j += 1
                if j >= len(names):
                    break
                j += 1
            else:
                return words[-1] != "remote" or (j < len(names) and names[j] in REMOTE_CHANGES)
        return False

    def _inspect_script(self, path: str, pushes: Optional[str]) -> Decision:
        if not os.path.isfile(path):
            return _deny(f"script {path} not found; cannot inspect", "inspect")
        root = self.pol.fleet_root
        if _inspect.locked(root, path):
            return Decision("allow", f"locked: {path}", "inspect", cap_class=pushes)
        findings = _inspect.scan_findings(path, self.scanner_dir)
        if findings:
            listing = "; ".join(f"{f['rule']} line {f['line']}: {str(f['excerpt'])[:60]}" for f in findings[:3])
            return Decision("ask", f"inspection of {path} found {len(findings)} high finding(s): {listing}", "inspect")
        if self.ac.reviewer_command and not path.startswith(root.rstrip("/") + "/"):
            ok, msg = _inspect.run_reviewer(self.ac.reviewer_command, path)
            if not ok:
                return _deny(f"reviewer rejected {path}: {msg}", "inspect")
        return Decision("allow", f"inspected: {path}", "inspect", cap_class=pushes)
