#!/usr/bin/env python3
"""Checks used by audit.sh that need JSON, TOML or policy parsing.

Each subcommand prints exactly one line, "PASS|FAIL|SKIP<TAB>note", and exits 0.
Unexpected errors print FAIL (fail closed). Not meant to be run by hand.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import fnmatch  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
from typing import Any, Dict, Iterator, List, Tuple  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _policy import PolicyError, first_hit, load_patterns, load_policy  # noqa: E402

Result = Tuple[str, str]
SECRET_KEY_RE = re.compile(r"token|secret|password|passwd|api[_-]?key|private[_-]?key|credential|auth", re.I)
SECRET_VALUE_RE = re.compile(
    r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|authorization\s*[:=]|(?:token|api[_-]?key|secret|password)=[^&\s\"']{6,}"
    r"|--(?:token|api-key|apikey|password|secret)(?:[= ]\S+)")
UNPROTECTED_WILDCARD_RE = re.compile(r"(?<!\\)\.[*+]|\\S[*+]")
SETTINGS_REF_RE = re.compile(r"""--settings[= ]+["']?([^"'\s]+)""")
AGENT_REF_RE = re.compile(r"""(?:--agent[= ]+|AGENT_NAME=)["']?([A-Za-z0-9][A-Za-z0-9_.-]*)""")
# ponytail: harness binaries by name; process-tree attribution stops at these.
AGENT_RUNTIMES = {"claude", "codex", "gemini", "copilot", "openclaw", "goose", "cursor-agent", "aider"}
MANAGED_HINTS = {
    "claude-code": "install adapters/claude-code/managed-settings.fragment.json as root-owned "
                   "/Library/Application Support/ClaudeCode/managed-settings.json (Linux: /etc/claude-code/managed-settings.json)",
    "openai-codex": "install adapters/openai-codex/requirements.toml.fragment as a root-owned managed requirements.toml "
                    "(system path per current Codex docs)",
    "gemini-cli": "install the gen-policy.py output in the root-owned Gemini admin policy directory",
    "copilot-cli": "set disableBypassPermissionsMode and allowedMcpServers in Copilot managed (MDM/server) settings",
}


def _load_json(path: str) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _settings(files: List[str]) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for f in files:
        data = _load_json(f)
        if isinstance(data, dict):
            yield f, data


def _short(path: str) -> str:
    home = os.path.expanduser("~")
    return "~" + path[len(home):] if path.startswith(home + "/") else path


# ------------------------------------------------------------------ policy


def policy_exact(policy: str) -> Result:
    pol = load_policy(policy)
    bad = []
    for name in pol.agent_names:
        # The hook matches each segment with fullmatch, so a missing ^...$ is fine;
        # an unbounded wildcard is what turns an exact rule into a prefix rule.
        for p in pol.agent(name).shell_allow:
            if UNPROTECTED_WILDCARD_RE.search(p.pattern):
                bad.append(f"{name}: prefix-equivalent wildcard: {p.pattern}")
    if bad:
        return "FAIL", "; ".join(bad[:3]) + (f" (+{len(bad) - 3} more)" if len(bad) > 3 else "")
    return "PASS", "shell.allow regexes are matched whole and contain no unbounded wildcards"


def policy_config_coverage(policy: str, target: str) -> Result:
    pol = load_policy(policy)
    home = os.path.expanduser("~")
    samples = [f"{target}/.claude/settings.json", f"{target}/.claude/hooks/x.sh", f"{target}/.mcp.json",
               f"{target}/CLAUDE.md", f"{target}/AGENTS.md", f"{target}/.git/config", f"{target}/.git/hooks/pre-commit",
               f"{home}/.zshrc", f"{home}/.bashrc", f"{home}/Library/LaunchAgents/x.plist", "/etc/crontab",
               f"{home}/.ssh/authorized_keys", pol.path]
    missing = [s for s in samples if not first_hit(pol.patterns["config_paths"] + pol.patterns["credential_paths"], s)]
    if missing:
        return "FAIL", "config-paths does not cover: " + ", ".join(_short(m) for m in missing)
    return "PASS", f"{_short(pol.pattern_paths['config_paths'])} covers {len(samples)} sample config paths"


def policy_cred_coverage(policy: str, target: str, harness: str, *settings: str) -> Result:
    pol = load_policy(policy)
    home = os.path.expanduser("~")
    samples = [f"{home}/.ssh/id_rsa", f"{home}/.aws/credentials", f"{target}/.env", f"{home}/.claude/.credentials.json",
               f"{home}/.config/gcloud/credentials.db", f"{home}/.kube/config", f"{home}/.npmrc"]
    missing = [s for s in samples if not first_hit(pol.patterns["credential_paths"], s)]
    if missing:
        return "FAIL", "credential-paths does not cover: " + ", ".join(_short(m) for m in missing)
    if harness != "claude-code":
        return "PASS", "hook denies every file tool on credential paths (no harness Read rules to check)"
    denies = [d for _, s in _settings(list(settings)) for d in (s.get("permissions") or {}).get("deny") or []]
    need = [k for k in (".ssh", ".aws", ".env") if not any(d.startswith("Read(") and k in d for d in denies)]
    if need:
        return "FAIL", f"Claude Code settings lack Read(...) deny rules for: {', '.join(need)}"
    return "PASS", "hook plus Claude Code Read(...) deny rules cover credential paths"


def policy_domains(policy: str) -> Result:
    """send_to may not name exfil-service hosts (directly or as a *.suffix) unless excepted."""
    pol = load_policy(policy)
    bad = []
    for name in pol.agent_names:
        ac = pol.agent(name)
        for d in ac.send_to:
            host = d[2:] if d.startswith("*.") else d
            if d != "*" and host not in ac.exfil_exceptions and first_hit(pol.patterns["exfil_domains"], host):
                bad.append(f"{name}: exfil-service host in send_to: {d}")
    return ("FAIL", "; ".join(bad)) if bad else ("PASS", "no exfil-service hosts in any send_to list")


def policy_legs(policy: str) -> Result:
    pol = load_policy(policy)
    send_anywhere = [n for n in pol.agent_names if "*" in pol.agent(n).send_to]
    return "PASS", f"{len(pol.agent_names)} agent(s) declare all three legs; none holds all three ungated" + (
        f"; send_to ['*']: {', '.join(send_anywhere)}" if send_anywhere else "")


def policy_ask(policy: str) -> Result:
    pol = load_policy(policy)
    empty = [n for n in pol.agent_names if not pol.agent(n).ask]
    return ("FAIL", f"empty ask list: {', '.join(empty)}") if empty else ("PASS", "every agent routes its ask list to a human via the hook")


def policy_git(policy: str) -> Result:
    pol = load_policy(policy)
    missing = []
    for n in pol.agent_names:
        ac = pol.agent(n)
        for cmd in ("git push", "git remote add"):
            sample = f"{cmd} origin x"
            allowed = any(p.fullmatch(sample) for p in ac.shell_allow)
            structural = ac.mode == "deny-list"  # the hook denies new remotes and non-main pushes itself
            if not structural and cmd not in ac.ask and allowed and not first_hit(pol.patterns["dangerous_commands"], sample):
                missing.append(f"{n}: {cmd} is allowed without asking")
    return ("FAIL", "; ".join(missing)) if missing else ("PASS", "git push and git remote add ask or deny for every agent")


def audit_log(policy: str) -> Result:
    pol = load_policy(policy)
    problems, ok = [], []
    for d in sorted({pol.agent(n).audit_dir for n in pol.agent_names}):
        if not os.path.isdir(d):
            problems.append(f"{_short(d)} missing (the hook would create it owned by the agent)")
        elif os.access(d, os.W_OK) and not _append_only_logs(d):
            problems.append(f"{_short(d)} writable by the current user")
        else:
            ok.append(_short(d))
    if problems:
        return "FAIL", "; ".join(problems) + " (ship logs off-box, or chown to another user / chflags sappnd / chattr +a)"
    return "PASS", "audit log dir(s) not writable or append-only: " + ", ".join(ok)


def _append_only_logs(d: str) -> bool:
    logs = [os.path.join(d, f) for f in os.listdir(d) if f.endswith(".jsonl")]
    if not logs:
        return False
    for f in logs:
        st = os.stat(f)
        if hasattr(st, "st_flags"):
            if not st.st_flags & getattr(stat, "SF_APPEND", 0x40000):  # user-settable uappnd does not count
                return False
        else:
            try:
                out = subprocess.run(["lsattr", f], capture_output=True, text=True, timeout=5).stdout
            except (OSError, subprocess.SubprocessError):
                return False
            if "a" not in out.split(" ")[0]:
                return False
    return True


def ownership(harness: str, managed: str, *files: str) -> Result:
    if os.geteuid() == 0:
        return "SKIP", "running as root; run audit.sh as the agent's user"
    if managed == "1":
        return "PASS", "managed settings tier present"
    mine = [f for f in files if os.path.exists(f) and os.stat(f).st_uid == os.geteuid() and os.access(f, os.W_OK)]
    present = [f for f in files if os.path.exists(f)]
    if not present:
        return "SKIP", "no settings or hook files found to check"
    if mine:
        fix = MANAGED_HINTS.get(harness, "chown the settings and hook files to another user, or make them read-only")
        return "FAIL", (f"writable by {os.environ.get('USER', 'current user')}: " + ", ".join(_short(f) for f in mine[:4])
                        + f"; no managed tier: {fix}")
    return "PASS", "settings and hook files are not writable by the current user"


# ------------------------------------------------------------- Claude Code


def _hook_cmds(data: Dict[str, Any], event: str) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for group in (data.get("hooks") or {}).get(event) or []:
        for h in (group or {}).get("hooks") or []:
            yield str((group or {}).get("matcher", "*")), h


def claude_hook(*files: str) -> Result:
    for f, data in _settings(list(files)):
        for matcher, h in _hook_cmds(data, "PreToolUse"):
            cmd = str(h.get("command", ""))
            if "policy-hook.py" in cmd and matcher in ("*", "", ".*"):
                if "|| exit 2" in cmd or h.get("onFailure") == "block":
                    return "PASS", f"PreToolUse * -> policy-hook.py, fail closed ({_short(f)})"
                return "FAIL", f"policy hook in {_short(f)} is not fail-closed (add '|| exit 2')"
    return "FAIL", "no PreToolUse hook on '*' calling policy-hook.py in any Claude Code settings file"


def claude_autoupdate(*files: str) -> Result:
    on = []
    for f, data in _settings(list(files)):
        for name, mp in (data.get("extraKnownMarketplaces") or {}).items():
            if isinstance(mp, dict) and mp.get("autoUpdate") is True:
                on.append(f"{name} ({_short(f)})")
        if isinstance(data, dict) and any(isinstance(v, dict) and v.get("autoUpdate") is True for v in data.values()):
            on += [f"{k} ({_short(f)})" for k, v in data.items() if isinstance(v, dict) and v.get("autoUpdate") is True]
    return ("FAIL", "autoUpdate on: " + ", ".join(sorted(set(on)))) if on else ("PASS", "no marketplace has autoUpdate enabled")


def claude_sandbox(*files: str) -> Result:
    for f, data in _settings(list(files)):
        sb = data.get("sandbox") or {}
        if sb.get("enabled") is True and sb.get("failIfUnavailable") is True and sb.get("allowUnsandboxedCommands") is False:
            deny_write = " ".join((sb.get("filesystem") or {}).get("denyWrite") or [])
            note = "" if ".git" in deny_write else " (but .git is not in denyWrite)"
            return ("PASS" if not note else "FAIL"), f"sandbox enabled and required in {_short(f)}{note}"
    return "FAIL", "no settings file enables the sandbox with failIfUnavailable and allowUnsandboxedCommands: false"


def claude_managed(*files: str) -> Result:
    for f, data in _settings(list(files)):
        if data.get("allowManagedHooksOnly") is True:
            return "PASS", f"managed settings with allowManagedHooksOnly ({_short(f)})"
        return "FAIL", f"{_short(f)} present but allowManagedHooksOnly is not true"
    return "FAIL", "no managed-settings.json; " + MANAGED_HINTS["claude-code"]


# ----------------------------------------------------------------- secrets


def mcp_secrets(*files: str) -> Result:
    hits = []
    for f in files:
        if not os.path.isfile(f):
            continue
        data = _load_json(f) if f.endswith(".json") else None
        if data is None:
            try:
                with open(f, encoding="utf-8", errors="replace") as fh:
                    for no, line in enumerate(fh, 1):
                        if SECRET_VALUE_RE.search(line) or (SECRET_KEY_RE.search(line.split("=", 1)[0])
                                                           and re.search(r"=\s*[\"'][^\"'$]{12,}[\"']", line)):
                            hits.append(f"{_short(f)}:{no}")
            except OSError:
                continue
            continue
        for path, server in _servers(data):
            for key, val in (server.get("env") or {}).items():
                if SECRET_KEY_RE.search(str(key)) and str(val) and not str(val).startswith("${"):
                    hits.append(f"{_short(f)}:{path}.env.{key}")
            blob = " ".join(map(str, server.get("args") or [])) + " " + str(server.get("url") or "")
            blob += " " + " ".join(f"{k}: {v}" for k, v in (server.get("headers") or {}).items())
            if SECRET_VALUE_RE.search(blob):
                hits.append(f"{_short(f)}:{path} (args/url/headers)")
    if hits:
        return "FAIL", "secret-looking values: " + ", ".join(hits[:5]) + (f" (+{len(hits) - 5} more)" if len(hits) > 5 else "")
    return "PASS", "no secret-looking values in MCP configs"


def _servers(data: Any) -> Iterator[Tuple[str, Dict[str, Any]]]:
    if not isinstance(data, dict):
        return
    for key in ("mcpServers", "servers"):
        for name, s in (data.get(key) or {}).items() if isinstance(data.get(key), dict) else []:
            if isinstance(s, dict):
                yield name, s
    for proj, pdata in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
        for name, s in _servers(pdata):
            yield f"projects[{proj}].{name}", s


def argv_secrets() -> Result:
    hits = []
    for line in sys.stdin:
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and SECRET_VALUE_RE.search(parts[1]):
            hits.append(f"pid {parts[0]} ({os.path.basename(parts[1].split()[0])})")
    return ("FAIL", "secret-looking argv: " + ", ".join(hits[:5])) if hits else ("PASS", "no secret-looking process arguments")


# ---------------------------------------------------------------- launchers


def _read(path: str) -> str:
    try:
        with open(path, "rb") as fh:
            data = fh.read(2_000_000)
    except OSError:
        return ""
    return "" if b"\0" in data[:8192] else data.decode("utf-8", "replace")


def _settings_refs(text: str, launcher: str, target: str) -> List[str]:
    """Existing files named by --settings in a launcher, resolved like a shell would roughly."""
    out = []
    for raw in SETTINGS_REF_RE.findall(text):
        p = os.path.expanduser(os.path.expandvars(raw.replace("${TARGET}", target).replace("$TARGET", target)))
        for cand in ([p] if os.path.isabs(p) else [os.path.join(target, p), os.path.join(os.path.dirname(launcher), p)]):
            if os.path.isfile(cand):
                out.append(os.path.realpath(cand))
                break
    return out


def settings_refs(target: str, listfile: str) -> None:
    """Print settings files referenced by --settings in launchers (not a PASS/FAIL check)."""
    with open(listfile, encoding="utf-8") as fh:
        for f in (ln.strip() for ln in fh if ln.strip()):
            for ref in _settings_refs(_read(f), f, target):
                print(ref)


def _fail_closed_star_hook(settings_text: str) -> bool:
    """True if a settings file wires a PreToolUse hook on '*' that blocks when it fails
    (any command: the policy hook or an existing guard such as a legacy guard.py)."""
    try:
        data = json.loads(settings_text)
    except ValueError:
        return False
    if not isinstance(data, dict):
        return False
    for matcher, h in _hook_cmds(data, "PreToolUse"):
        if matcher in ("*", "", ".*") and ("exit 2" in str(h.get("command", "")) or h.get("onFailure") == "block"):
            return True
    return False


def _ignore_globs(target: str) -> List[str]:
    # Globs relative to the target, matched with fnmatch: "*" and "**" both cross "/",
    # so "tests/fixtures/*" and "tests/**" cover any depth below.
    path = os.path.join(target, "security", "audit-ignore.txt")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as fh:
        lines = [re.sub(r"\s+#.*$", "", ln).strip() for ln in fh if not ln.lstrip().startswith("#")]
    return [ln for ln in lines if ln]


def bypass(target: str, policy: str, pattern_file: str, listfile: str) -> Result:
    pats = load_patterns(pattern_file)
    globs = _ignore_globs(target)
    with open(listfile, encoding="utf-8") as fh:
        files = [ln.strip() for ln in fh if ln.strip()]
    try:
        pol = load_policy(policy)
    except PolicyError:
        pol = None
    ignored, failing, exempt = 0, [], []
    for f in files:
        rel = os.path.relpath(f, target) if f.startswith(target.rstrip("/") + "/") else f
        if any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(f, g) for g in globs):
            ignored += 1
            continue
        text = _read(f)
        hit = next(((no, ln) for no, ln in enumerate(text.splitlines(), 1) if first_hit(pats, ln)), None)
        if not hit:
            continue
        ref_paths = _settings_refs(text, f, target)
        refs = [_read(r) for r in ref_paths]
        guard = next((r for r, t in zip(ref_paths, refs) if _fail_closed_star_hook(t)), None)
        names = AGENT_REF_RE.findall(text) or [n for r in refs for n in AGENT_REF_RE.findall(r)]
        wired = "policy-hook.py" in text or any("policy-hook.py" in r for r in refs)
        mode = None
        if pol and names:
            try:
                mode = pol.agent(names[0]).mode
            except PolicyError:
                mode = None
        if guard:
            exempt.append(f"{_short(rel)} (fail-closed PreToolUse '*' hook in {_short(guard)})")
        elif wired and mode == "deny-list":
            exempt.append(f"{_short(rel)} ({names[0]}: deny-list mode with the policy hook)")
        else:
            failing.append(f"{_short(rel)}:{hit[0]}")
    note = f"{len(files) - ignored} files" + (f", {ignored} ignored via security/audit-ignore.txt" if ignored else "")
    if failing:
        return "FAIL", "bypass flags in: " + ", ".join(failing[:4]) + (f" (+{len(failing) - 4} more)" if len(failing) > 4 else "")
    if exempt:
        note += "; exempt, bypass flag behind a fail-closed hook (D5 compromise): " + ", ".join(exempt)
    return "PASS", note


# ---------------------------------------------------------------- listeners


def _ps(pid: str, field: str) -> str:
    try:
        return subprocess.run(["ps", "-o", f"{field}=", "-p", pid], capture_output=True, text=True, timeout=5).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def _agent_ancestor(pid: str) -> str:
    seen = 0
    while pid and pid not in ("0", "1") and seen < 20:
        args = _ps(pid, "args").split()
        names = {os.path.basename(a) for a in args[:2]}
        if names & AGENT_RUNTIMES:
            return next(iter(names & AGENT_RUNTIMES))
        pid, seen = _ps(pid, "ppid"), seen + 1
    return ""


def listeners(target: str) -> Result:
    try:
        out = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return "SKIP", "lsof not available"
    fail, warn = [], []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        name = parts[-2] if parts[-1] == "(LISTEN)" else parts[-1]
        if not re.match(r"^(\*|0\.0\.0\.0|\[::\]):", name):
            continue
        cmd, pid = parts[0], parts[1]
        label = f"{cmd} pid {pid} {name}"
        cwd = ""
        try:
            cwd = next((ln[1:] for ln in subprocess.run(["lsof", "-a", "-p", pid, "-d", "cwd", "-Fn"], capture_output=True,
                                                         text=True, timeout=5).stdout.splitlines() if ln.startswith("n")), "")
        except (OSError, subprocess.SubprocessError):
            pass
        runtime = _agent_ancestor(pid)
        if runtime or cwd.startswith(target.rstrip("/") + "/") or cwd == target or target in _ps(pid, "args"):
            fail.append(label + (f" (child of {runtime})" if runtime else " (under target)"))
        elif label not in warn:
            warn.append(label)
    if fail:
        return "FAIL", "; ".join(sorted(set(fail))[:4])
    if warn:
        return "WARN", f"{len(warn)} non-agent wildcard listener(s): " + "; ".join(warn[:3]) + " (review with lsof)"
    return "PASS", "no wildcard listeners"


CHECKS = {
    "policy-exact": policy_exact, "policy-config-coverage": policy_config_coverage,
    "policy-cred-coverage": policy_cred_coverage, "policy-domains": policy_domains, "policy-legs": policy_legs,
    "policy-ask": policy_ask, "policy-git": policy_git, "audit-log": audit_log, "ownership": ownership,
    "claude-hook": claude_hook, "claude-autoupdate": claude_autoupdate, "claude-sandbox": claude_sandbox,
    "claude-managed": claude_managed, "mcp-secrets": mcp_secrets, "argv-secrets": argv_secrets,
    "bypass": bypass, "listeners": listeners,
}


def main(argv: List[str]) -> int:
    if argv and argv[0] == "settings-refs":
        settings_refs(*argv[1:])
        return 0
    if not argv or argv[0] not in CHECKS:
        print("FAIL\tunknown check")
        return 0
    try:
        status, note = CHECKS[argv[0]](*argv[1:])
    except PolicyError as exc:
        status, note = "FAIL", f"policy error: {exc}"
    except Exception as exc:  # fail closed
        status, note = "FAIL", f"check error: {type(exc).__name__}: {exc}"
    print(f"{status}\t{note}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
