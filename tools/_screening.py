"""Shell-command screening for policy-hook.py (C-F2): the segment-by-segment
checks, stdin data (heredocs, here-strings), pipelines, git rules, the ask list
and inspect-then-allow for scripts. Mixed into the hook's checker, which
provides the policy, agent config, path verdicts and pattern lists.
"""
from __future__ import annotations

import os
import re
import shlex
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional

import _gates
import _inspect
import _send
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


# Every rule belongs to exactly one switchboard feature (see features: in the policy).
# "core" is not switchable: the agent's own tool lists, malformed input, policy and
# audit-log errors. Pattern-based rules take their feature from the pattern's @tag.
RULE_FEATURE = {
    "stop_file": "kill_switch", "cap": "caps", "credential_path": "credential_reads",
    "protected_path": "self_protection", "write_roots": "write_scope", "inbox_create_only": "write_scope",
    "inline_code": "run_safety", "pipeline": "run_safety", "inspect": "run_safety", "unparseable": "run_safety",
    "control_chars": "run_safety", "dangerous_command": "run_safety",
    "git": "send_guard", "exfil_domain": "send_guard", "network": "send_guard", "send": "send_guard",
    "download": "downloads", "secret": "secret_scan", "audience": "recipients", "mcp_action": "recipients",
    "browser_script": "browser_scripts", "browser_origin": "browser_scripts", "browser_send": "browser_scripts",
}


@dataclass
class Decision:
    decision: str  # "allow" | "deny" | "ask"
    reason: str
    rule: str
    cap_class: Optional[str] = None
    detail: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)  # merged into the audit record
    feature: str = ""  # switchboard feature; derived from the rule when not given

    def __post_init__(self) -> None:
        if not self.feature:
            self.feature = "none" if self.decision == "allow" else RULE_FEATURE.get(self.rule, "core")

    def relabel(self, reason: Optional[str] = None, decision: Optional[str] = None) -> "Decision":
        """Copy with a new reason/decision, keeping rule, feature and detail."""
        return replace(self, reason=self.reason if reason is None else reason,
                       decision=self.decision if decision is None else decision, extra=dict(self.extra))

    def hook_json(self) -> Dict[str, Any]:
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": self.decision,
                                       "permissionDecisionReason": self.reason}}


def join_reasons(reasons) -> str:
    """Join reasons with "; ", collapsing identical consecutive phrases (a 15-segment
    pipeline says "allowed (deny-list mode)" once, not 15 times)."""
    out: List[str] = []
    for reason in reasons:
        for phrase in (reason or "").split("; "):
            if phrase and (not out or out[-1] != phrase):
                out.append(phrase)
    return "; ".join(out)


def _deny(reason: str, rule: str, detail: str = "", feature: str = "") -> Decision:
    return Decision("deny", reason, rule, detail=detail, feature=feature)


def _resolve(value: str, cwd: str) -> str:
    return os.path.realpath(os.path.join(cwd, os.path.expanduser(value)))


class ScreeningMixin:
    """Shell screening; expects the attributes and path helpers of policy-hook's _Checker."""

    # -- helpers -----------------------------------------------------------------
    def _g(self, d: Optional[Decision]) -> Optional[Decision]:
        """Gate: drop a deny/ask whose feature is switched off or being monitored."""
        if d is None or d.decision == "allow" or d.feature not in self.suppressed:
            return d
        return None

    def _soft(self, d: Decision) -> Decision:
        """Attended deny-list sessions ask a human instead of denying (for marked cases)."""
        if d.decision == "deny" and self.attended_dl:
            return d.relabel(f"{d.reason} (a human must approve)", "ask")
        return d

    def _send_verdict(self, reason: str) -> Decision:
        """A send to a host not in send_to: ask a human when attended, deny when unattended."""
        d = _deny(f"{reason}; the host is not in network.send_to", "send")
        return d if self.unattended else d.relabel(f"{d.reason} (a human must approve)", "ask")

    def _secret(self, text: str, where: str) -> Optional[Decision]:
        """A secret in an outbound payload denies in every mode; the reason names the family only."""
        family = _send.secret_family(text, self.secrets)
        return _deny(f"{where} contains a secret ({family}); secrets are never sent", "secret") if family else None

    def _download_verdict(self, out: str, ext: str) -> Decision:
        d = _deny(f"download of an executable type ({ext}): {out}; needs human approval "
                  "(or a prefix in the approved-downloads file)", "download")
        return d if self.unattended else d.relabel(d.reason, "ask")

    def _approved_download(self, url: str) -> bool:
        path = self.ac.approved_downloads
        try:
            return any(url.startswith(p) for p in _gates.read_list(path)) if url and os.path.isfile(path) else False
        except OSError:
            return False

    def _url_send(self, url: str, has_body: bool, what: str) -> Optional[Decision]:
        """Send verdict for data carried by a URL: smuggled in a read, or any query/body to an exfil host."""
        host = _send.host_of(url)
        if _send.host_allowed(host, self.ac.send_to):
            return None
        issue = _send.url_data_issue(url)
        if issue:
            return self._send_verdict(f"{what} URL to {host} carries data ({issue})")
        if self._exfil(host) and (has_body or _send.has_query(url)):
            return self._send_verdict(f"{what} sends a query or body to the exfil-service host {host}")
        return None

    def _unparseable(self, why: str) -> Decision:
        return self._soft(_deny(f"unparseable: {why}", "unparseable"))

    @staticmethod
    def _cmd_text(eff: List[str]) -> str:
        """The segment from its command position: program name without its directory."""
        return " ".join([os.path.basename(eff[0])] + [shlex.quote(a) for a in eff[1:]]) if eff else ""

    @staticmethod
    def _expand(token: str, assigned: Dict[str, str]) -> str:
        return VAR_RE.sub(lambda m: assigned.get(m.group(1), os.environ.get(m.group(1), m.group(0))), token)

    def _rule_hit(self, seg: _shell.Segment, eff: List[str]):
        """First (pattern, markers, source, match) that fires for this segment, honouring anchoring."""
        cmd = self._cmd_text(eff)
        alt = self._cmd_text(eff[1:]) if eff[:1] == ["sudo"] else ""
        for pat, marks, source, feature in self.rules:
            if "whole" in marks or feature in self.suppressed:
                continue
            if "anywhere" in marks:
                hit = pat.search(seg.regex_text)
            else:
                hit = pat.match(cmd) or (alt and pat.match(alt))
            if hit:
                return pat, marks, source, feature, hit
        return None

    def _rule_deny(self, pat, marks, source: str, feature: str, prefix: str = "", match=None) -> Decision:
        if "inline" in marks and match is not None and match.lastindex:
            d = _deny(f"{prefix}inline code uses '{match.group(match.lastindex)}'", "inline_code", pat.pattern, feature)
        else:
            d = _deny(f"{prefix}matches {source}: {pat.pattern[:60]}", "dangerous_command", pat.pattern, feature)
        return self._soft(d) if "ask" in marks else d

    # -- shell -------------------------------------------------------------------
    def _screen(self, cmd: str, depth: int) -> Decision:
        if depth > MAX_DEPTH:
            return self._g(self._unparseable("nesting too deep")) or Decision("allow", "nesting not screened", "unparseable")
        if CONTROL_RE.search(cmd):
            d = self._g(_deny("control characters in command", "control_chars"))
            if d:
                return d
        try:
            parsed = _shell.parse(cmd)
        except _shell.Unparseable as exc:
            return self._g(self._unparseable(str(exc))) or Decision("allow", f"not screened ({exc})", "unparseable")
        segs, subs = parsed.segments, parsed.subs
        if not segs and not subs:
            return _deny("empty command", "bash_input")
        one = len(segs) == 1 and not subs and not segs[0].redirects and not segs[0].stdin_data
        raw = cmd.strip() if one else None
        # Per-segment context: variables assigned and directory established by earlier segments.
        ctx: List[Any] = []
        assigned: Dict[str, str] = {}
        cwd = self.cwd
        for seg in segs:
            ctx.append((dict(assigned), cwd))
            assigned.update(_shell.assignments(seg.argv) or {})
            eff = [self._expand(t, assigned) for t in _shell.effective(seg.argv)]
            if eff and eff[0] in ("cd", "pushd") and seg.pipe_from is None:
                target = next((a for a in eff[1:] if not a.startswith("-")), "~")
                cwd = _resolve(target, cwd)

        def label(i: int) -> str:
            return f"segment {i + 1} `{segs[i].text[:80]}`: " if len(segs) > 1 else ""

        def in_ctx(i: int, fn, *args):
            saved, self.cwd = self.cwd, ctx[i][1]
            try:
                return fn(*args)
            finally:
                self.cwd = saved

        # Pass 1: the dangerous tier, every segment, so the most useful reason wins.
        infos: List[Dict[str, Any]] = []
        results: List[Decision] = []
        for i, seg in enumerate(segs):
            d, info = in_ctx(i, self._danger, seg, segs, i, depth, ctx[i][0])
            if d is not None and d.decision == "deny":
                return d.relabel(label(i) + d.reason)
            if d is not None:
                info["asks"].insert(0, d.relabel(label(i) + d.reason))
            infos.append(info)
        for sub in subs:
            d = self._screen(sub, depth + 1)
            if d.decision == "deny":
                return d.relabel(f"command substitution `{sub[:60]}`: {d.reason}")
            results.append(d)
        unquoted = _shell.strip_quoted(parsed.text)
        for pat, marks, source, feature in self.rules:  # backstop: pipe-spanning families only
            if ("whole" in marks or source == "network-to-shell") and pat.search(unquoted):
                d = self._g(self._rule_deny(pat, marks, source, feature, "whole command "))
                if d and d.decision == "deny":
                    return d
                if d:
                    results.append(d)
        # Pass 2: ask list, mode (exact allow list or deny-list), script inspection.
        for i, seg in enumerate(segs):
            d = in_ctx(i, self._mode, seg, infos[i], raw, ctx[i][0])
            if d.decision == "deny":
                return d.relabel(label(i) + d.reason)
            results.append(d)
        pushes = "pushes" if any(r.cap_class == "pushes" for r in results) else None
        asks = [r for r in results if r.decision == "ask"]
        if asks:
            return asks[0].relabel()
        return Decision("allow", join_reasons(r.reason for r in results) or "allowed",
                        results[-1].rule if len(segs) == 1 else "segments",
                        cap_class=pushes, detail=" | ".join(r.detail for r in results if r.detail))

    def _consumer(self, segs: List[_shell.Segment], idx: int, name: str) -> str:
        """Interpreter that executes this segment's stdin data, if any (itself or downstream in a pipe)."""
        if _inspect.INTERPRETER_RE.match(name):
            return name
        for j in range(idx + 1, len(segs)):
            if segs[j].pipe_from is None:
                break
            down = _shell.effective(segs[j].argv)
            if down and _inspect.INTERPRETER_RE.match(os.path.basename(down[0])) and self._executes_stdin(down):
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
                    return d.relabel(f"heredoc run by {consumer}: {d.reason}")
                if d.decision == "ask":
                    info["asks"].append(d)
            elif consumer:
                # Code for a non-shell interpreter: only the inline-code rule applies, never shell patterns.
                code = self._cmd_text([consumer, "-c", flat])
                for pat, marks, source, feature in self.rules:
                    m = pat.match(code) if "inline" in marks else None
                    d = self._g(self._rule_deny(pat, marks, source, feature, f"heredoc for {consumer}: ", m)) if m else None
                    if d and d.decision == "deny":
                        return d
                    if d:
                        info["asks"].append(d)
                        break
            else:
                pat = first_hit(self.extra["network-to-shell"], flat)
                d = self._g(_deny(f"heredoc or here-string contains network-to-shell: {pat.pattern[:60]}",
                                  "dangerous_command", pat.pattern)) if pat else None
                if d:
                    return d
            for tok in TOKEN_SPLIT_RE.split(body):
                verdict = self._g(self._cred_verdict(tok, "heredoc mentions")) if tok else None
                if verdict and verdict.decision == "deny":
                    return verdict
                if verdict:
                    info["asks"].append(verdict)
        return None

    def _danger(self, seg: _shell.Segment, segs: List[_shell.Segment], idx: int, depth: int, assigned: Dict[str, str]):
        """Dangerous-tier checks for one segment: (deny/ask or None, info for pass 2)."""
        eff = [self._expand(t, assigned) for t in _shell.effective(seg.argv)]
        name = os.path.basename(eff[0]) if eff else ""
        info: Dict[str, Any] = {"eff": eff, "name": name, "notes": [], "inner": [], "asks": [], "writes": []}

        def found(d: Optional[Decision]) -> bool:
            """Record an ask, or report a deny to return. Gated decisions are dropped."""
            d = self._g(d)
            if d is not None and d.decision == "ask":
                info["asks"].append(d)
            return d is not None and d.decision == "deny"

        if eff and ("$" in eff[0] or "`" in eff[0] or _shell.SUBST in eff[0]):
            d = self._unparseable(f"command name built at run time ({eff[0][:40]}) cannot be screened")
            if found(d):
                return d, info
        hit = self._rule_hit(seg, eff)
        if hit:
            pat, marks, source, feature, match = hit
            d = self._rule_deny(pat, marks, source, feature, match=match)
            if found(d):
                return d, info
        argv = [self._expand(t, assigned) for t in seg.argv]
        cands = [t for tok in argv for t in [tok] + ([tok.split("=", 1)[1]] if tok.startswith("-") and "=" in tok else [])]
        for cand in cands + [t for _, t in seg.redirects]:
            d = self._cred_verdict(cand, "names")
            if found(d):
                return d, info
        writes = [t for op, t in seg.redirects if op in WRITE_REDIRECTS and t not in SAFE_SINKS]
        modifying = name in WRITERS and (name not in ("sed", "perl", "awk") or any(a.startswith("-i") for a in eff[1:]))
        for target in writes + (eff[1:] if modifying else []):
            hit = self._protected_hit(target, cred=False)
            d = _deny(f"writes a protected path: {target}", "protected_path", hit) if hit else None
            if found(d):
                return d, info
        try:
            inners = _shell.inner_commands(eff)
        except _shell.Unparseable as exc:
            inners = []
            d = self._unparseable(str(exc))
            if found(d):
                return d, info
        for inner in inners:
            d = self._screen(inner, depth + 1)
            if d.decision == "deny":
                return d.relabel(f"inner command `{inner[:60]}`: {d.reason}"), info
            info["inner"].append(d)
        d = self._stdin_data(seg, segs, idx, name, depth, info)
        if d is not None:
            return d, info
        d = self._pipeline(seg, segs, eff, name, writes)
        if found(d):
            return d, info
        if self.deny_list and name == "git":
            reason = self._git_rules(eff)
            if reason and found(_deny(reason, "git")):
                return _deny(reason, "git"), info
        # secret_scan: what an HTTP client sends (URLs, bodies, headers), auth to send_to hosts exempt.
        dests = _send.urls(argv)
        if name in ("curl", "wget") or name in _send.HTTPIE:
            exempt = bool(dests) and all(_send.host_allowed(_send.host_of(u), self.ac.send_to) for u in dests)
            d = self._secret(_send.http_payload(eff, exempt), f"{name} request")
            if found(d):
                return d, info
        # send_guard: reading is free; bodies, non-read methods, data in URLs and raw channels need send_to.
        http_reason = _send.http_send(eff)
        if http_reason:
            outside = [u for u in dests if not _send.host_allowed(_send.host_of(u), self.ac.send_to)]
            if outside or not dests:
                host = _send.host_of(outside[0]) if outside else "an unknown host"
                d = self._send_verdict(f"{http_reason} to {host}")
                if found(d):
                    return d, info
        for url in dests if _send.is_network_client(eff) else []:
            d = self._url_send(url, bool(http_reason), name or "command")
            if found(d):
                return d, info
        channel = _send.channel_send(eff)
        if channel and not _send.host_allowed(channel[1], self.ac.send_to):
            d = self._send_verdict(f"{channel[0]} to {channel[1] or 'an unknown host'}")
            if found(d):
                return d, info
        for out, url in _inspect.downloads(eff, seg.redirects):
            everything = out == "(all release assets)"
            ext = "unknown types" if everything else _inspect.dangerous_extension(out, url, self.dangerous_exts)
            if ext and not self._approved_download(url):
                d = self._download_verdict(out, ext)
                if found(d):
                    return d, info
            if everything:
                continue
            hit = self._protected_hit(out, cred=False)
            d = _deny(f"download writes a protected path: {out}", "protected_path", hit) if hit else None
            if found(d):
                return d, info
            if out not in writes:
                writes.append(out)
            info["notes"].append(f"download to {out}")
        info["writes"] = writes
        return None, info

    def _mode(self, seg: _shell.Segment, info: Dict[str, Any], raw: Optional[str], assigned: Dict[str, str]) -> Decision:
        """Ask list, then the agent's mode, then script inspection."""
        ac, eff, name, notes = self.ac, info["eff"], info["name"], list(info["notes"])
        pushes = "pushes" if name == "git" and "push" in eff[1:] else None
        entry = next((e for e in ac.ask if self._ask_hit(eff or seg.argv, e)), None)
        if not self.deny_list and not entry:
            # Allow-list first: a derived ask (send, credential) must never let an unlisted command
            # through. Entries in the policy's ask list are explicit and still route to a human.
            wrapper_ok = bool(info["inner"]) and name in _shell.SHELLS | {"eval"} and all(
                r.decision == "allow" for r in info["inner"])
            cands = [seg.text] + ([raw] if raw else [])
            if not wrapper_ok and not any(p.fullmatch(c) for p in ac.shell_allow for c in cands):
                return _deny("no shell.allow rule matches exactly", "shell_allow")
        if info["asks"]:
            return info["asks"][0]
        if entry:
            feature = "send_guard" if entry.split()[0] == "git" else "run_safety"
            d = self._g(Decision("ask", f"'{entry}' always routes to a human", "ask", cap_class=pushes, feature=feature))
            if d:
                return d
            if not self.deny_list and not any(p.fullmatch(c) for p in ac.shell_allow for c in [seg.text] + ([raw] if raw else [])):
                return _deny("no shell.allow rule matches exactly", "shell_allow")
        rule = "deny_list"
        if not self.deny_list:
            for target in info["writes"]:
                if not self._under(_resolve(target, self.cwd), self.roots):
                    d = self._g(_deny(f"writes outside write_roots: {target}", "write_roots"))
                    if d:
                        return d
            rule = "shell_allow"
        target = _inspect.script_target(eff, [self.cwd, self.pol.fleet_root, os.getcwd()])
        if target and ac.inspect_scripts and name != "eval" and "run_safety" not in self.suppressed:
            if self._under(target, self.roots):
                notes.append(f"not inspected (under write roots): {target}")
            elif "$" in target:
                return self._soft(_deny(f"script path {target} has an unresolved variable; cannot inspect", "inspect"))
            else:
                d = self._inspect_script(target, pushes)
                if d.decision != "allow":
                    return d
                notes.append(d.reason)
        notes = notes or ["allowed (deny-list mode)" if self.deny_list else "matches shell.allow"]
        return Decision("allow", "; ".join(notes), rule, cap_class=pushes)

    @staticmethod
    def _executes_stdin(eff: List[str]) -> bool:
        """True when an interpreter will run its stdin (no -c/-e program and no script file)."""
        for a in eff[1:]:
            if a in ("-", "-s"):
                return True
            if a in ("-c", "-e", "-E", "-m", "-p", "--eval", "--command") or re.fullmatch(r"-[a-zA-Z]*c", a):
                return False
            if not a.startswith("-"):
                return False
        return True

    def _pipeline(self, seg: _shell.Segment, segs: List[_shell.Segment], eff: List[str], name: str,
                  writes: List[str]) -> Optional[Decision]:
        is_dump = name in ENV_DUMPERS and (name != "env" or len(eff) == 1) and (name != "export" or "-p" in eff)
        if is_dump and writes:
            return self._soft(_deny(f"environment dump redirected to {writes[0]}", "pipeline", feature="credential_reads"))
        if seg.pipe_from is None:
            return None
        if _inspect.INTERPRETER_RE.match(name) and self._executes_stdin(eff):
            up = segs[seg.pipe_from]
            return _deny(f"pipes the output of `{up.text[:60]}` into {name}, which executes its input", "pipeline")
        j: Optional[int] = seg.pipe_from
        while j is not None:
            up = _shell.effective(segs[j].argv)
            up_name = os.path.basename(up[0]) if up else ""
            if up_name in ENV_DUMPERS and (up_name != "env" or len(up) == 1):
                return self._soft(_deny(f"receives an environment dump from `{segs[j].text[:60]}`", "pipeline",
                                        feature="credential_reads"))
            j = segs[j].pipe_from
        return None

    @staticmethod
    def _git_rules(eff: List[str]) -> Optional[str]:
        """Deny-list git tier: new remotes, and pushes to any remote other than origin.
        Force, mirror and delete pushes are denied by dangerous-commands.txt."""
        args, i = eff[1:], 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in ("-C", "-c", "--git-dir", "--work-tree") else 1
        sub, rest = (args[i], args[i + 1:]) if i < len(args) else ("", [])
        if sub == "remote" and rest[:1] and rest[0] in ("add", "set-url", "rename"):
            return f"git remote {rest[0]} (new git remotes are in the dangerous tier)"
        if sub == "push":
            targets = [a for a in rest if not a.startswith("-")]
            if targets and targets[0] != "origin":
                return f"git push to {targets[0]} (only origin is allowed)"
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
            return self._soft(_deny(f"script {path} not found; cannot inspect", "inspect"))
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
