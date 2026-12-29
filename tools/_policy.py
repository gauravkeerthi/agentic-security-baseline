#!/usr/bin/env python3
"""Shared policy and pattern-file loader for the agentic security baseline.

Loads agent-policy.yaml (PyYAML if importable, else the bundled subset parser
in _miniyaml.py), validates it, resolves per-agent configuration (defaults
deep-merged with the agent block: lists in the agent block REPLACE defaults,
mappings merge) and compiles the pattern files.

Every problem raises PolicyError. Callers treat that as deny.

Also usable as a small CLI for audit.sh:
  _policy.py validate POLICY             exit 0 valid, 2 invalid
  _policy.py dump POLICY [--agent NAME]  resolved config as JSON
  _policy.py grep PATTERNFILE [--files-from -] [PATH...]
                                         print path:line:regex per hit; exit 1 on any hit
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import copy  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from typing import Any, Dict, List, Optional, Pattern, Tuple  # noqa: E402

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
BASELINE_DIR = os.path.dirname(TOOLS_DIR)
DEFAULT_PATTERNS_DIR = os.path.join(BASELINE_DIR, "patterns")

PATTERN_KEYS = ("credential_paths", "config_paths", "dangerous_commands", "injection_phrases", "exfil_domains")
REQUIRED_NONEMPTY = ("credential_paths", "config_paths", "dangerous_commands")
LEGS = ("untrusted_input", "sensitive_access", "external_actions")
CAP_CLASSES = ("writes", "sends", "pushes", "web_fetches")
AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

MODES = ("allow-list", "deny-list")
# Feature switchboard. Hook features gate rules in policy-hook.py; ops features
# are read by fleet scripts (audit.sh, pre-commit, proxy launchers) via feature.py.
FEATURES = ("send_guard", "secret_scan", "downloads", "credential_reads", "self_protection", "write_scope",
            "run_safety", "recipients", "browser_scripts", "caps", "kill_switch")
OPS_FEATURES = ("lockfile", "scanner_gate", "commit_guard", "egress_proxy")
FEATURE_STATES = ("on", "off", "monitor")
FEATURE_DEFAULTS = dict({f: "on" for f in FEATURES + OPS_FEATURES}, egress_proxy="off")
FALLBACK_PROFILE = "paired"  # profile used for agent names not listed under agents:
_TOP_KEYS = {"version", "fleet_root", "stop_file", "stop_files_extra", "audit_log", "patterns", "defaults", "agents"}
_PROFILE_KEYS = {"mode", "tools_allow", "tools_deny", "write_roots", "write_deny_extra", "inbox_create_only", "shell",
                 "network", "mcp", "ask", "caps", "inspect", "browser", "audience_file", "attendee_domains", "features",
                 "downloads"}
_AGENT_KEYS = _PROFILE_KEYS | set(LEGS) | {"description", "human_gate_for_actions", "approval_dir"}
_SUB_KEYS = {
    "shell": {"allow", "block_metacharacters"},  # block_metacharacters: deprecated no-op (segment screening)
    "network": {"send_to", "allowed_domains", "exfil_exceptions"},  # allowed_domains: deprecated alias of send_to
    "mcp": {"allow", "deny"},
    "caps": set(CAP_CLASSES),
    "inspect": {"scripts", "downloads", "reviewer_command"},
    "browser": {"profile", "origins_file", "first_use", "script_deny_origins"},
    "features": set(FEATURES + OPS_FEATURES),
    "downloads": {"approved_file"},
}


def feature_states(block: Any, where: str) -> Dict[str, str]:
    """Normalise a features block: YAML on/off arrive as booleans; unknown names were
    already rejected by the key check; anything but on/off/monitor is an error."""
    out: Dict[str, str] = {}
    for name, value in (block or {}).items():
        state = {True: "on", False: "off"}.get(value, value) if isinstance(value, bool) else value
        if state not in FEATURE_STATES:
            raise PolicyError(f"{where}.features.{name} must be on, off or monitor")
        out[str(name)] = state
    return out


class PolicyError(Exception):
    """The policy or a pattern file is missing, unparseable or invalid."""


# --------------------------------------------------------------------------- YAML


def load_yaml_text(text: str, source: str = "<policy>") -> Any:
    """Parse YAML with PyYAML (duplicate keys rejected) or the bundled subset parser."""
    try:
        import yaml  # type: ignore
    except ImportError:
        yaml = None
    if yaml is not None:

        class _StrictLoader(yaml.SafeLoader):  # type: ignore[misc,name-defined]
            pass

        def _mapping(loader: Any, node: Any) -> dict:
            out: dict = {}
            for key, value in loader.construct_pairs(node, deep=True):
                if key in out:
                    raise PolicyError(f"{source}: duplicate key {key!r}")
                out[key] = value
            return out

        _StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)
        try:
            return yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - SafeLoader subclass
        except yaml.YAMLError as exc:
            raise PolicyError(f"{source}: YAML error: {exc}") from exc
    import _miniyaml

    try:
        return _miniyaml.loads(text)
    except _miniyaml.MiniYAMLError as exc:
        raise PolicyError(f"{source}: {exc}") from exc


# ------------------------------------------------------------------- pattern files


_INLINE_COMMENT_RE = re.compile(r"\s+#.*$")


def read_pattern_lines(path: str) -> List[Tuple[int, str]]:
    """(lineno, line) for every non-blank, non-comment line. "#" at line start or
    after whitespace starts a comment (write \\x23 for a literal # after a space);
    surrounding whitespace is stripped."""
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read().splitlines()
    except OSError as exc:
        raise PolicyError(f"cannot read pattern file {path}: {exc}") from exc
    out = []
    for i, ln in enumerate(raw, 1):
        if ln.lstrip().startswith("#"):
            continue
        ln = _INLINE_COMMENT_RE.sub("", ln).strip()
        if ln:
            out.append((i, ln))
    return out


MARKERS = {"anywhere", "whole", "ask", "inline"}


def pattern_markers(path: str) -> Dict[str, set]:
    """{pattern: markers} from inline comments such as `# anywhere ask`.
    anywhere: search the whole segment text instead of anchoring at the command;
    whole: also (only) check the whole command line, for pipe-spanning families;
    ask: an attended deny-list session asks instead of denying."""
    out: Dict[str, set] = {}
    with open(path, encoding="utf-8") as fh:
        for ln in fh:
            if ln.lstrip().startswith("#") or not ln.strip():
                continue
            m = _INLINE_COMMENT_RE.search(ln.rstrip("\n"))
            pat = _INLINE_COMMENT_RE.sub("", ln.rstrip("\n")).strip()
            words = set(m.group(0).replace("#", " ").lower().split()) if m else set()
            tags = {w for w in words if w.startswith("@")}
            unknown = {t[1:] for t in tags} - set(FEATURES)
            if unknown:
                raise PolicyError(f"{path}: unknown feature tag(s) {sorted(unknown)} on {pat[:40]}")
            out[pat] = (words & MARKERS) | tags
    return out


def load_named_patterns(path: str) -> List[Tuple[Pattern[str], str]]:
    """Case-sensitive (pattern, name) pairs from "regex   # name" lines (secret-patterns.txt)."""
    out = []
    for lineno, raw in enumerate(open(path, encoding="utf-8").read().splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        m = _INLINE_COMMENT_RE.search(raw)
        name = m.group(0).replace("#", " ").strip() if m else "secret"
        try:
            out.append((re.compile(_INLINE_COMMENT_RE.sub("", raw).strip()), name or "secret"))
        except re.error as exc:
            raise PolicyError(f"{path}:{lineno}: bad regex: {exc}") from exc
    return out


def load_patterns(path: str, flags: int = re.IGNORECASE) -> List[Pattern[str]]:
    """Compile a pattern file. Case-insensitive by default: over-matching a
    deny pattern is safe, and macOS file systems are case-insensitive."""
    out = []
    for lineno, line in read_pattern_lines(path):
        try:
            out.append(re.compile(line, flags))
        except re.error as exc:
            raise PolicyError(f"{path}:{lineno}: bad regex: {exc}") from exc
    return out


def load_glob_hints(path: str) -> List[str]:
    """Return the '#glob: ...' adapter hints from a pattern file."""
    try:
        with open(path, encoding="utf-8") as fh:
            return [ln.split(":", 1)[1].strip() for ln in fh if ln.startswith("#glob:")]
    except OSError as exc:
        raise PolicyError(f"cannot read pattern file {path}: {exc}") from exc


def first_hit(patterns: List[Pattern[str]], text: str) -> Optional[Pattern[str]]:
    for pat in patterns:
        if pat.search(text):
            return pat
    return None


# ---------------------------------------------------------------------- helpers


def expand(value: str, agent: Optional[str] = None, base: Optional[str] = None) -> str:
    """Expand {agent} and ~, make absolute against base, normalise."""
    if agent is not None:
        value = value.replace("{agent}", agent)
    value = os.path.expanduser(value)
    if not os.path.isabs(value) and base:
        value = os.path.join(base, value)
    return os.path.normpath(value)


def deep_merge(base: Any, override: Any) -> Any:
    """Mappings merge recursively; lists and scalars in override replace."""
    if isinstance(base, dict) and isinstance(override, dict):
        out = copy.deepcopy(base)
        for key, value in override.items():
            out[key] = deep_merge(out[key], value) if key in out else copy.deepcopy(value)
        return out
    return copy.deepcopy(override)


def _str_list(value: Any, where: str) -> List[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise PolicyError(f"{where}: must be a list of non-empty strings")
    return list(value)


def _check_keys(block: Any, allowed: set, where: str) -> None:
    if not isinstance(block, dict):
        raise PolicyError(f"{where}: must be a mapping")
    unknown = set(block) - allowed
    if unknown:
        # Unknown keys are refused: a typo such as "tool_deny" would otherwise
        # silently drop a control.
        raise PolicyError(f"{where}: unknown key(s) {sorted(map(str, unknown))}")
    for sub, keys in _SUB_KEYS.items():
        if block.get(sub) is not None:
            _check_keys_flat(block[sub], keys, f"{where}.{sub}")


def _check_keys_flat(block: Any, allowed: set, where: str) -> None:
    if not isinstance(block, dict):
        raise PolicyError(f"{where}: must be a mapping")
    unknown = set(block) - allowed
    if unknown:
        raise PolicyError(f"{where}: unknown key(s) {sorted(map(str, unknown))}")


# ----------------------------------------------------------------- agent config


@dataclass
class AgentConfig:
    """Resolved, validated configuration for one agent."""

    name: str
    legs: Dict[str, bool]
    human_gate: bool
    tools_allow: List[str]
    tools_deny: List[str]
    write_roots: List[str]  # absolute; may contain glob characters per component
    write_deny_extra: List[Pattern[str]]
    shell_allow: List[Pattern[str]]  # use with fullmatch (implicitly anchored ^...$)
    send_to: List[str]  # hosts allowed to receive data: exact, "*.domain", or "*"
    exfil_exceptions: List[str]
    mcp_allow: Dict[str, List[str]]
    mcp_deny: Dict[str, List[str]]
    ask: List[str]
    caps: Dict[str, int]
    stop_files: List[str]  # stop_file first, then stop_files_extra
    audit_log: str
    audit_dir: str
    mode: str
    inspect_scripts: bool
    inspect_downloads: bool
    reviewer_command: str
    origins_file: str
    first_use: str
    script_deny_origins: List[str]
    audience_file: Optional[str]
    attendee_domains: List[str]
    inbox_create_only: List[str]
    features: Dict[str, str]
    approved_downloads: str  # human-maintained URL prefixes allowed for dangerous-extension downloads
    raw: Dict[str, Any]

    @property
    def stop_file(self) -> str:
        return self.stop_files[0]

    @property
    def allowed_domains(self) -> List[str]:
        """Deprecated name for send_to."""
        return self.send_to

    def to_json(self) -> Dict[str, Any]:
        return {
            "name": self.name, **self.legs, "human_gate_for_actions": self.human_gate,
            "tools_allow": self.tools_allow, "tools_deny": self.tools_deny,
            "write_roots": self.write_roots, "write_deny_extra": [p.pattern for p in self.write_deny_extra],
            "shell_allow": [p.pattern for p in self.shell_allow], "send_to": self.send_to,
            "exfil_exceptions": self.exfil_exceptions,
            "mcp_allow": self.mcp_allow, "mcp_deny": self.mcp_deny, "ask": self.ask, "caps": self.caps,
            "stop_files": self.stop_files, "audit_log": self.audit_log, "audit_dir": self.audit_dir,
            "mode": self.mode, "inspect": {"scripts": self.inspect_scripts, "downloads": self.inspect_downloads,
                                           "reviewer_command": self.reviewer_command},
            "browser": {"origins_file": self.origins_file, "first_use": self.first_use,
                        "script_deny_origins": self.script_deny_origins},
            "audience_file": self.audience_file, "attendee_domains": self.attendee_domains,
            "inbox_create_only": self.inbox_create_only, "features": self.features,
        }


class Policy:
    """A loaded and fully validated policy file."""

    def __init__(self, path: str) -> None:
        self.path = os.path.realpath(os.path.expanduser(path))
        self.dir = os.path.dirname(self.path)
        try:
            with open(self.path, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            raise PolicyError(f"cannot read policy {path}: {exc}") from exc
        raw = load_yaml_text(text, self.path)
        _check_keys_flat(raw, _TOP_KEYS, "policy")
        if raw.get("version") != 1 or isinstance(raw.get("version"), bool):
            raise PolicyError("policy: version must be 1")
        for key in ("stop_file", "audit_log"):
            if not isinstance(raw.get(key), str) or not raw[key]:
                raise PolicyError(f"policy: {key} is required")
        if raw.get("fleet_root") is not None and (not isinstance(raw["fleet_root"], str) or not raw["fleet_root"]):
            raise PolicyError("policy: fleet_root must be a path")
        self.stop_files_extra = _str_list(raw.get("stop_files_extra"), "policy.stop_files_extra")
        self.warnings: List[str] = []  # deprecations; shown by validate, --explain and audit.sh
        self.raw = raw
        self.fleet_root = self._infer_fleet_root(raw.get("fleet_root"))
        self.pattern_paths: Dict[str, str] = {}
        self.patterns: Dict[str, List[Pattern[str]]] = {}
        pats = raw.get("patterns")
        _check_keys_flat(pats, set(PATTERN_KEYS), "policy.patterns")
        for key in PATTERN_KEYS:
            if not isinstance(pats.get(key), str):
                raise PolicyError(f"policy.patterns.{key} is required")
            self.pattern_paths[key] = self._find_pattern_file(pats[key])
            self.patterns[key] = load_patterns(self.pattern_paths[key])
            if key in REQUIRED_NONEMPTY and not self.patterns[key]:
                raise PolicyError(f"pattern file {self.pattern_paths[key]} has no patterns")
        defaults = raw.get("defaults") or {}
        _check_keys(defaults, _PROFILE_KEYS, "policy.defaults")
        self.defaults = self._aliases(defaults, "policy.defaults")
        agents = raw.get("agents")
        if not isinstance(agents, dict) or not agents:
            raise PolicyError("policy.agents must be a non-empty mapping")
        self._blocks = {str(k): v for k, v in agents.items()}
        self._agents: Dict[str, AgentConfig] = {}
        for name, block in self._blocks.items():
            self._agents[name] = self._resolve(name, block)

    def _aliases(self, block: Dict[str, Any], where: str) -> Dict[str, Any]:
        """Rename deprecated keys in one source block (defaults or an agent), with a warning."""
        block = copy.deepcopy(block)
        network = block.get("network")
        if isinstance(network, dict) and "allowed_domains" in network:
            if "send_to" in network:
                raise PolicyError(f"{where}.network: use send_to (allowed_domains is its deprecated alias), not both")
            network["send_to"] = network.pop("allowed_domains")
            star = network["send_to"] == ["*"] if isinstance(network["send_to"], list) else False
            self.warnings.append(f"{where}.network.allowed_domains is deprecated: rename it to send_to "
                                 "(reads are no longer host-gated; the list now names hosts that may receive data)"
                                 + ("; ['*'] now means SEND ANYWHERE: set send_to: [] unless this agent must" if star else ""))
        if isinstance(block.get("browser"), dict) and "first_use" in block["browser"]:
            self.warnings.append(f"{where}.browser.first_use is ignored: navigation is a read and is always allowed; "
                                 "browser scripts that send data need the tab origin in send_to")
        return block

    def _infer_fleet_root(self, configured: Optional[str]) -> str:
        """AGENT_FLEET_ROOT if set; else the checkout containing the policy's
        security/ dir, so worktrees and second checkouts resolve into their own
        tree; else the yaml fleet_root (policy loaded from outside security/)."""
        env = os.environ.get("AGENT_FLEET_ROOT")
        if env:
            return os.path.realpath(os.path.expanduser(env))
        if os.path.basename(self.dir) == "security":
            return os.path.dirname(self.dir)
        if configured:
            return os.path.realpath(expand(configured, base=self.dir))
        raise PolicyError("policy: fleet_root is required when the policy is not inside a security/ directory "
                          "(or set AGENT_FLEET_ROOT)")

    def _find_pattern_file(self, rel: str) -> str:
        """Absolute as given. Relative: the policy dir, fleet_root, the checkout
        the policy lives in (its parent dir, so worktrees work), this baseline's
        directory, and last the patterns shipped next to these tools."""
        rel = os.path.expanduser(rel)
        candidates = [rel] if os.path.isabs(rel) else [
            os.path.join(base, rel) for base in (self.dir, self.fleet_root, os.path.dirname(self.dir), BASELINE_DIR)
        ] + [os.path.join(DEFAULT_PATTERNS_DIR, os.path.basename(rel))]
        for cand in candidates:
            if os.path.isfile(cand):
                return os.path.realpath(cand)
        raise PolicyError(f"pattern file not found: {rel} (tried {', '.join(candidates)})")

    def _resolve(self, name: str, block: Any) -> AgentConfig:
        where = f"agents.{name}"
        if not AGENT_NAME_RE.match(name):
            raise PolicyError(f"{where}: agent names must match {AGENT_NAME_RE.pattern}")
        _check_keys(block, _AGENT_KEYS, where)
        legs = {}
        for leg in LEGS:
            if not isinstance(block.get(leg), bool):
                raise PolicyError(f"{where}.{leg} must be true or false (all three legs are required)")
            legs[leg] = block[leg]
        gate = block.get("human_gate_for_actions", False)
        if not isinstance(gate, bool):
            raise PolicyError(f"{where}.human_gate_for_actions must be true or false")
        if all(legs.values()) and not gate:
            raise PolicyError(f"{where}: holds all three legs (Rule of Two) without human_gate_for_actions: true")
        cfg = deep_merge(self.defaults, {k: v for k, v in self._aliases(block, where).items() if k in _PROFILE_KEYS})
        shell = cfg.get("shell") or {}
        network = cfg.get("network") or {}
        mcp = cfg.get("mcp") or {}
        domains = [d.lower().rstrip(".") for d in _str_list(network.get("send_to"), f"{where}.network.send_to")]
        bad = [d for d in domains if "*" in d and d != "*" and not re.fullmatch(r"\*\.[^*]+", d)]
        if bad:
            raise PolicyError(f"{where}.network.send_to: wildcards must be '*' or '*.domain', not {bad}")
        if "*" in domains and (legs["sensitive_access"] or legs["external_actions"]) and not gate:
            raise PolicyError(f"{where}: send_to ['*'] needs sensitive_access and external_actions both false, "
                              "or human_gate_for_actions: true")
        mcp_allow_raw = mcp.get("allow") or {}
        if not isinstance(mcp_allow_raw, dict):
            raise PolicyError(f"{where}.mcp.allow must be a mapping of server -> [tool names]")
        mcp_allow = {str(s): _str_list(t, f"{where}.mcp.allow.{s}") for s, t in mcp_allow_raw.items()}
        mcp_deny_raw = mcp.get("deny") or {}
        if not isinstance(mcp_deny_raw, dict):
            raise PolicyError(f"{where}.mcp.deny must be a mapping of server -> [tool names]")
        mcp_deny = {str(s): _str_list(t, f"{where}.mcp.deny.{s}") for s, t in mcp_deny_raw.items()}
        mode = cfg.get("mode", "allow-list")
        if mode not in MODES:
            raise PolicyError(f"{where}.mode must be one of {list(MODES)}")
        inspect = cfg.get("inspect") or {}
        browser = cfg.get("browser") or {}
        for key, val, typ in (("inspect.scripts", inspect.get("scripts", True), bool),
                              ("inspect.downloads", inspect.get("downloads", True), bool),
                              ("inspect.reviewer_command", inspect.get("reviewer_command") or "", str),
                              ("browser.origins_file", browser.get("origins_file", "security/browser-origins-{agent}.txt"), str),
                              ("audience_file", cfg.get("audience_file") or "", str)):
            if not isinstance(val, typ):
                raise PolicyError(f"{where}.{key} must be a {typ.__name__}")
        first_use = browser.get("first_use", "ask")
        if first_use not in ("ask", "deny"):
            raise PolicyError(f"{where}.browser.first_use must be ask or deny")
        caps = {}
        for cls, val in (cfg.get("caps") or {}).items():
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise PolicyError(f"{where}.caps.{cls} must be a non-negative integer")
            caps[cls] = val
        shell_allow = []
        for pat in _str_list(shell.get("allow"), f"{where}.shell.allow"):
            try:
                shell_allow.append(re.compile(pat))
            except re.error as exc:
                raise PolicyError(f"{where}.shell.allow {pat!r}: {exc}") from exc
        deny_extra = []
        for pat in _str_list(cfg.get("write_deny_extra"), f"{where}.write_deny_extra"):
            try:
                deny_extra.append(re.compile(pat, re.IGNORECASE))
            except re.error as exc:
                raise PolicyError(f"{where}.write_deny_extra {pat!r}: {exc}") from exc
        home = os.path.realpath(os.path.expanduser("~"))

        def _roots(key: str) -> List[str]:
            out = []
            for root in _str_list(cfg.get(key), f"{where}.{key}"):
                absolute = expand(root, name, self.fleet_root)
                if "*" not in absolute and "?" not in absolute and "[" not in absolute:
                    absolute = os.path.realpath(absolute)
                if absolute in ("/", home, os.path.dirname(self.fleet_root)):
                    raise PolicyError(f"{where}.{key}: {root!r} is far too broad")
                out.append(absolute)
            return out

        audit_log = expand(self.raw["audit_log"], name, self.fleet_root)
        return AgentConfig(
            name=name, legs=legs, human_gate=gate,
            tools_allow=_str_list(cfg.get("tools_allow"), f"{where}.tools_allow"),
            tools_deny=_str_list(cfg.get("tools_deny"), f"{where}.tools_deny"),
            write_roots=_roots("write_roots"), write_deny_extra=deny_extra, shell_allow=shell_allow,
            send_to=domains, mcp_allow=mcp_allow, mcp_deny=mcp_deny,
            exfil_exceptions=[d.lower().rstrip(".") for d in _str_list(network.get("exfil_exceptions"),
                                                                        f"{where}.network.exfil_exceptions")],
            ask=_str_list(cfg.get("ask"), f"{where}.ask"), caps=caps,
            stop_files=[expand(p, name, self.fleet_root) for p in [self.raw["stop_file"]] + self.stop_files_extra],
            audit_log=audit_log, audit_dir=os.path.dirname(audit_log), mode=mode,
            inspect_scripts=inspect.get("scripts", True), inspect_downloads=inspect.get("downloads", True),
            reviewer_command=inspect.get("reviewer_command") or "",
            origins_file=expand(browser.get("origins_file", "security/browser-origins-{agent}.txt"), name, self.fleet_root),
            first_use=first_use,
            script_deny_origins=[d.lower() for d in _str_list(browser.get("script_deny_origins"), f"{where}.browser.script_deny_origins")],
            audience_file=expand(cfg["audience_file"], name, self.fleet_root) if cfg.get("audience_file") else None,
            attendee_domains=[d.lower().lstrip("@") for d in _str_list(cfg.get("attendee_domains"), f"{where}.attendee_domains")],
            inbox_create_only=_roots("inbox_create_only"),
            features=dict(FEATURE_DEFAULTS, **feature_states(cfg.get("features"), where)),
            approved_downloads=expand((cfg.get("downloads") or {}).get("approved_file") or "security/approved-downloads.txt",
                                      name, self.fleet_root),
            raw=cfg,
        )

    def feature_state(self, name: str, agent: Optional[str] = None) -> str:
        """State of a feature for an agent, or fleet-wide (defaults) when agent is None."""
        if name not in FEATURE_DEFAULTS:
            raise PolicyError(f"unknown feature {name!r}")
        if agent:
            return self.agent(agent).features[name]
        return dict(FEATURE_DEFAULTS, **feature_states(self.defaults.get("features"), "policy.defaults"))[name]

    @property
    def defined_agents(self) -> List[str]:
        """Names listed under agents: (agent_names also includes resolved fallbacks)."""
        return list(self._blocks)

    @property
    def agent_names(self) -> List[str]:
        return list(self._agents)

    def agent(self, name: str, profile: Optional[str] = None) -> AgentConfig:
        """Resolved config; unlisted names fall back to the 'paired' profile,
        resolved with the runtime name so {agent} expands to it.

        profile: resolve this listed block instead of the agent's own (or the
        fallback), still under the runtime name, so the audit log and {agent}
        paths stay the agent's. Used when one agent runs in two modes, e.g. an
        interactive session of an agent whose own block is its unattended
        allow-list profile."""
        if profile is not None and profile != name:
            if profile not in self._blocks:
                raise PolicyError(f"profile {profile!r} is not defined under agents: in {self.path}")
            key = f"{name}\x00{profile}"
            if key not in self._agents:
                self._agents[key] = self._resolve(name, self._blocks[profile])
            return self._agents[key]
        if name not in self._agents:
            if FALLBACK_PROFILE not in self._blocks:
                raise PolicyError(f"agent {name!r} is not defined in {self.path} (and there is no '{FALLBACK_PROFILE}' profile)")
            self._agents[name] = self._resolve(name, self._blocks[FALLBACK_PROFILE])
        return self._agents[name]


def load_policy(path: str) -> Policy:
    return Policy(path)


# --------------------------------------------------------------------------- CLI


def _iter_files(paths: List[str]):
    skip = {".git", "node_modules", "__pycache__"}
    for p in paths:
        p = os.path.expanduser(p)
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in skip]
                for f in files:
                    yield os.path.join(root, f)
        elif os.path.isfile(p):
            yield p


def _cmd_grep(pattern_file: str, paths: List[str]) -> int:
    pats = load_patterns(pattern_file)
    hits = 0
    for path in _iter_files(paths):
        try:
            with open(path, "rb") as fh:
                data = fh.read(2_000_000)
        except OSError:
            continue
        if b"\0" in data[:8192]:
            continue
        for lineno, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            pat = first_hit(pats, line)
            if pat:
                hits += 1
                print(f"{path}:{lineno}:{pat.pattern}")
    return 1 if hits else 0


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Policy loader helper (used by audit.sh).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="validate a policy file").add_argument("policy")
    dp = sub.add_parser("dump", help="print resolved agent config as JSON")
    dp.add_argument("policy")
    dp.add_argument("--agent")
    gp = sub.add_parser("grep", help="search files with a pattern file")
    gp.add_argument("pattern_file")
    gp.add_argument("paths", nargs="*")
    gp.add_argument("--files-from", help="read paths from this file, '-' for stdin")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "grep":
            paths = list(args.paths)
            if args.files_from:
                src = sys.stdin if args.files_from == "-" else open(os.path.expanduser(args.files_from), encoding="utf-8")
                paths += [ln.rstrip("\n") for ln in src if ln.strip()]
            return _cmd_grep(os.path.expanduser(args.pattern_file), paths)
        pol = load_policy(args.policy)
        if args.cmd == "validate":
            print(f"ok: {pol.path}: {len(pol.agent_names)} agent(s): {', '.join(pol.agent_names)}")
            for w in sorted(set(pol.warnings)):
                print(f"warning: {w}")
            return 0
        names = [args.agent] if args.agent else pol.agent_names
        print(json.dumps({
            "policy": pol.path, "fleet_root": pol.fleet_root, "pattern_paths": pol.pattern_paths,
            "agents": {n: pol.agent(n).to_json() for n in names},
        }, indent=2))
        return 0
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
