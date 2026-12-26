#!/usr/bin/env python3
"""lockfile.py: content-hash lockfile for extensions and MCP configs (C-D2).

  lockfile.py generate [--root DIR] [--lock PATH] [--mcp-config PATH] [--allow-unpinned] [--exclude GLOB]... [PATH...]
  lockfile.py verify   [--root DIR] [--lock PATH] [--mcp-config PATH] [--allow-unpinned]
  lockfile.py check-pins [--root DIR] --mcp-config PATH

generate walks PATHs (default: the common extension locations that exist,
skipping any directory named "private" under a skills dir: per-user
extensions are usually left unlocked, shared ones locked) minus --exclude
globs (matched against paths relative to --root), and
writes security/extensions.lock.json: per-file sha256 and size, an aggregate
hash per top-level extension (each child of a directory path, or the file
itself), generated_at and tool_version. Symlinks are recorded, never followed.

verify re-walks the recorded paths (including defaults that did not exist at
generate time, so a newly appeared .cursor/ is "added") and reports added,
removed and modified files. Exit 1 on any difference.

MCP: with --mcp-config (or ./.mcp.json if present) each server's command,
args, url, type and env KEY NAMES (never values) are hashed and recorded.
Entries that look unpinned (@latest, npx package without an exact version,
git+ URL without a commit SHA, uvx/pipx run without a version, container image
without a digest) are findings: exit 1 unless --allow-unpinned.

Exit: 0 ok, 1 difference or unpinned entry, 2 usage error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import fnmatch  # noqa: E402
import datetime as _dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from typing import Any, Dict, List, Optional, Tuple  # noqa: E402

TOOL_VERSION = "0.1.0"
DEFAULT_PATHS = [".claude/skills", ".claude/agents", ".claude/plugins", ".codex", ".gemini", ".cursor",
                 ".github/copilot", "skills", ".mcp.json", "CLAUDE.md", "AGENTS.md"]
DEFAULT_LOCK = os.path.join("security", "extensions.lock.json")
SKIP_NAMES = {".git", "__pycache__", ".DS_Store"}
NPM_RUNNERS = {"npx", "pnpx", "bunx"}
EXACT_NPM_RE = re.compile(r"^(@[^/@\s]+/)?[^/@\s]+@\d+\.\d+\.\d+([-+][\w.-]+)?$")
SHA_PIN_RE = re.compile(r"[@#][0-9a-f]{40}$")


def _sha256_file(path: str) -> Tuple[str, int]:
    h, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def _record(full: str) -> Dict[str, Any]:
    if os.path.islink(full):
        return {"symlink": os.readlink(full)}
    digest, size = _sha256_file(full)
    return {"sha256": digest, "size": size}


def _excluded(rel: str, excludes: List[str], skip_private: bool) -> bool:
    parts = rel.split(os.sep)
    if skip_private and "skills" in parts and "private" in parts[parts.index("skills") + 1:]:
        return True
    return any(fnmatch.fnmatch(rel, g) for g in excludes)


def _walk_tree(root: str, rel: str, files: Dict[str, Any], excludes: List[str] = (), skip_private: bool = False) -> List[str]:
    """Record every file under root/rel; return the relative paths recorded."""
    if _excluded(rel, list(excludes), skip_private):
        return []
    full = os.path.join(root, rel)
    if os.path.islink(full) or os.path.isfile(full):
        files[rel] = _record(full)
        return [rel]
    out: List[str] = []
    if os.path.isdir(full):
        for name in sorted(os.listdir(full)):
            if name not in SKIP_NAMES:
                out += _walk_tree(root, os.path.join(rel, name), files, excludes, skip_private)
    return out


def _aggregate(paths: List[str], files: Dict[str, Any]) -> str:
    h = hashlib.sha256()
    for p in sorted(paths):
        rec = files[p]
        h.update(f"{p}\0{rec.get('sha256') or 'symlink:' + rec['symlink']}\n".encode("utf-8"))
    return h.hexdigest()


def collect(root: str, rels: List[str], excludes: List[str] = (), skip_private: bool = False
            ) -> Tuple[Dict[str, Any], Dict[str, str]]:
    files: Dict[str, Any] = {}
    extensions: Dict[str, str] = {}
    for rel in rels:
        full = os.path.join(root, rel)
        if os.path.isdir(full) and not os.path.islink(full):
            for name in sorted(os.listdir(full)):
                if name not in SKIP_NAMES:
                    key = os.path.join(rel, name)
                    recorded = _walk_tree(root, key, files, excludes, skip_private)
                    if recorded:
                        extensions[key] = _aggregate(recorded, files)
        elif os.path.lexists(full) and not _excluded(rel, list(excludes), skip_private):
            extensions[rel] = _aggregate(_walk_tree(root, rel, files, excludes, skip_private), files)
    return files, extensions


# ----------------------------------------------------------------------- MCP


def load_mcp_servers(path: str) -> Dict[str, Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    servers = data.get("mcpServers", data.get("servers", {})) if isinstance(data, dict) else {}
    if not isinstance(servers, dict):
        raise ValueError(f"{path}: mcpServers must be an object")
    return servers


def server_record(entry: Dict[str, Any]) -> Dict[str, Any]:
    rec = {"command": entry.get("command"), "args": [str(a) for a in entry.get("args") or []],
           "url": entry.get("url") or entry.get("httpUrl"), "type": entry.get("type"),
           "env_keys": sorted((entry.get("env") or {}).keys())}
    canon = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    rec["sha256"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
    return rec


def unpinned_reasons(entry: Dict[str, Any]) -> List[str]:
    """Heuristics for floating references. Over-flagging is the safe direction."""
    argv = [str(entry.get("command") or "")] + [str(a) for a in entry.get("args") or []]
    names = [os.path.basename(a) for a in argv]
    reasons = []
    if any("@latest" in a for a in argv):
        reasons.append("uses @latest")
    for a in argv:
        if "git+" in a and not SHA_PIN_RE.search(a):
            reasons.append(f"git URL without a commit SHA: {a}")
    for i, name in enumerate(names):
        runner = name in NPM_RUNNERS or (name in ("pnpm", "yarn") and i + 1 < len(names) and names[i + 1] == "dlx")
        if runner:
            rest = argv[i + (2 if name in ("pnpm", "yarn") else 1):]
            pkg = next((a for a in rest if not a.startswith("-")), None)
            if "-p" in rest or "--package" in rest:
                flag = "-p" if "-p" in rest else "--package"
                pkg = rest[rest.index(flag) + 1] if rest.index(flag) + 1 < len(rest) else None
            if pkg and not EXACT_NPM_RE.match(pkg):
                reasons.append(f"npm package without an exact version: {pkg}")
            break
        if name == "uvx" or (name in ("pipx", "uv") and i + 1 < len(names) and names[i + 1] in ("run", "tool")):
            rest = [a for a in argv[i + 1:] if a not in ("run", "tool")]
            if "--from" in rest and rest.index("--from") + 1 < len(rest):
                pkg = rest[rest.index("--from") + 1]
            else:
                pkg = next((a for a in rest if not a.startswith("-")), None)
            if pkg and "git+" not in pkg and not re.search(r"(==|@)\d", pkg):
                reasons.append(f"python package without a version: {pkg}")
            break
    if names[0] in ("docker", "podman") and not any("@sha256:" in a for a in argv):
        reasons.append("container image not pinned by digest")
    return sorted(set(reasons))


def mcp_section(path: Optional[str]) -> Tuple[Dict[str, Any], List[str]]:
    if not path:
        return {}, []
    servers = load_mcp_servers(path)
    records, findings = {}, []
    for name, entry in sorted(servers.items()):
        if not isinstance(entry, dict):
            findings.append(f"{name}: entry is not an object")
            continue
        records[name] = server_record(entry)
        findings += [f"{name}: {r}" for r in unpinned_reasons(entry)]
    return records, findings


# ----------------------------------------------------------------------- CLI


def _rel(root: str, path: str) -> str:
    path = os.path.expanduser(path)
    absolute = os.path.abspath(os.path.join(root, path))
    return os.path.relpath(absolute, root) if absolute.startswith(root + os.sep) else absolute


def _write_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def _report_pins(findings: List[str], allow: bool) -> bool:
    for f in findings:
        print(f"unpinned: {f}")
    if findings and allow:
        print(f"{len(findings)} unpinned MCP entr{'y' if len(findings) == 1 else 'ies'} accepted (--allow-unpinned)")
    return bool(findings) and not allow


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Generate or verify the extension lockfile (C-D2).")
    ap.add_argument("action", choices=("generate", "verify", "check-pins"))
    ap.add_argument("paths", nargs="*", help="generate only: paths relative to --root (default: common extension dirs)")
    ap.add_argument("--root", default=".", help="fleet root (default: current directory)")
    ap.add_argument("--lock", help=f"lockfile path (default: <root>/{DEFAULT_LOCK})")
    ap.add_argument("--mcp-config", help="MCP config JSON to record and pin-check (default: <root>/.mcp.json if present)")
    ap.add_argument("--allow-unpinned", action="store_true", help="report unpinned MCP entries without failing")
    ap.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                    help="generate only: skip paths matching GLOB (relative to --root; repeatable)")
    args = ap.parse_args(argv)
    root = os.path.realpath(os.path.expanduser(args.root))
    if not os.path.isdir(root):
        print(f"lockfile: root is not a directory: {args.root}", file=sys.stderr)
        return 2
    lock_path = os.path.abspath(os.path.expanduser(args.lock)) if args.lock else os.path.join(root, DEFAULT_LOCK)
    mcp_rel = _rel(root, args.mcp_config) if args.mcp_config else (".mcp.json" if os.path.isfile(os.path.join(root, ".mcp.json")) else None)
    if args.action == "verify" and not args.mcp_config and os.path.isfile(lock_path):
        with open(lock_path, encoding="utf-8") as fh:
            mcp_rel = json.load(fh).get("mcp_config") or mcp_rel
    mcp_path = os.path.join(root, mcp_rel) if mcp_rel else None
    try:
        if args.action == "check-pins":
            if not mcp_path:
                print("lockfile: check-pins needs --mcp-config (or ./.mcp.json)", file=sys.stderr)
                return 2
            _, findings = mcp_section(mcp_path)
            failed = _report_pins(findings, args.allow_unpinned)
            print("pins: OK" if not findings else "pins: unpinned entries found")
            return 1 if failed else 0
        if args.action == "generate":
            rels = [_rel(root, p) for p in args.paths] or DEFAULT_PATHS
            skip_private = not args.paths
            files, extensions = collect(root, rels, args.exclude, skip_private)
            servers, findings = mcp_section(mcp_path)
            _write_json(lock_path, {
                "tool_version": TOOL_VERSION,
                "generated_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
                "paths": rels, "exclude": args.exclude, "skip_private_skills": skip_private,
                "files": files, "extensions": extensions,
                "mcp_config": mcp_rel, "mcp_servers": servers,
            })
            print(f"wrote {lock_path}: {len(files)} file(s), {len(extensions)} extension(s), {len(servers)} MCP server(s)")
            if not files and not servers:
                print("warning: no extension files found under the given paths")
            return 1 if _report_pins(findings, args.allow_unpinned) else 0
        # verify
        if not os.path.isfile(lock_path):
            print(f"verify: FAILED: no lockfile at {lock_path} (run: lockfile.py generate)")
            return 1
        with open(lock_path, encoding="utf-8") as fh:
            lock = json.load(fh)
        files, _ = collect(root, lock.get("paths") or DEFAULT_PATHS, lock.get("exclude") or [],
                           bool(lock.get("skip_private_skills")))
        old = lock.get("files") or {}
        diffs = [f"added:    {p}" for p in sorted(set(files) - set(old))]
        diffs += [f"removed:  {p}" for p in sorted(set(old) - set(files))]
        diffs += [f"modified: {p}" for p in sorted(set(files) & set(old)) if files[p] != old[p]]
        servers, findings = mcp_section(mcp_path) if mcp_path and os.path.isfile(mcp_path) else ({}, [])
        if mcp_rel and not os.path.isfile(os.path.join(root, mcp_rel)) and lock.get("mcp_servers"):
            diffs.append(f"removed:  {mcp_rel} (MCP config)")
        old_srv = lock.get("mcp_servers") or {}
        diffs += [f"mcp added:    {n}" for n in sorted(set(servers) - set(old_srv))]
        if mcp_path and os.path.isfile(mcp_path):  # a vanished config is reported once, above
            diffs += [f"mcp removed:  {n}" for n in sorted(set(old_srv) - set(servers))]
        diffs += [f"mcp changed:  {n} (command/args/url/env keys)" for n in sorted(set(servers) & set(old_srv))
                  if servers[n]["sha256"] != old_srv[n].get("sha256")]
        for d in diffs:
            print(d)
        pins_failed = _report_pins(findings, args.allow_unpinned)
        if diffs or pins_failed:
            print(f"verify: FAILED ({len(diffs)} difference(s){', unpinned MCP entries' if pins_failed else ''})")
            return 1
        print(f"verify: OK ({len(files)} file(s), {len(servers)} MCP server(s))")
        return 0
    except (OSError, ValueError) as exc:
        print(f"lockfile: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
