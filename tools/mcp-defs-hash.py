#!/usr/bin/env python3
"""mcp-defs-hash.py: hash MCP tool definitions to detect rug pulls (C-D4).

Spawns each stdio MCP server from a Claude-style config ({"mcpServers": {...}})
or a single --command, speaks minimal JSON-RPC 2.0 over stdio (initialize with
protocolVersion 2025-06-18, notifications/initialized, tools/list with
pagination), canonicalises the tools (sorted by name; name, description,
inputSchema) and hashes them.

  mcp-defs-hash.py record [--config|--mcp-config .mcp.json | --command "..."] [--lock PATH] [--print]
  mcp-defs-hash.py verify [--config .mcp.json | --command "..."] [--lock PATH] [--print]
  mcp-defs-hash.py print  [--config .mcp.json | --command "..."]

record writes security/mcp-defs.lock.json (only if every stdio server answered).
verify exits 1 on any change and names the tools whose name, description or
schema changed. HTTP/SSE servers are reported as "not supported, review
manually" and do not fail. Each server gets a hard 30 s deadline and is killed
(whole process group) on exit. Note that starting a server runs its code, and
"npx -y" or "uvx" launchers may download packages: vendor and pin first (C-D2).

Exit: 0 ok, 1 changed / server failed, 2 usage error.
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
import select  # noqa: E402
import shlex  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import time  # noqa: E402
from typing import Any, Dict, List, Optional  # noqa: E402

PROTOCOL_VERSION = "2025-06-18"
TOOL_VERSION = "0.1.0"
TIMEOUT_S = 30.0
DEFAULT_LOCK = os.path.join("security", "mcp-defs.lock.json")
MAX_BUFFER = 32 * 1024 * 1024
ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


class ServerError(Exception):
    pass


class StdioClient:
    """Newline-delimited JSON-RPC over a child process's stdin/stdout."""

    def __init__(self, argv: List[str], env: Dict[str, str], cwd: str, timeout: float) -> None:
        self.timeout = timeout
        self.deadline = time.monotonic() + timeout
        self.buf = b""
        self.next_id = 1
        try:
            self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                         stderr=subprocess.DEVNULL, env=env, cwd=cwd, start_new_session=True)
        except OSError as exc:
            raise ServerError(f"cannot start {argv[0]}: {exc}") from exc

    def _send(self, obj: Dict[str, Any]) -> None:
        try:
            self.proc.stdin.write((json.dumps(obj) + "\n").encode("utf-8"))
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise ServerError(f"server closed stdin: {exc}") from exc

    def _readline(self) -> bytes:
        fd = self.proc.stdout.fileno()
        while b"\n" not in self.buf:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise ServerError(f"timed out after {self.timeout:.0f}s")
            chunk = os.read(fd, 65536)
            if not chunk:
                raise ServerError(f"server exited (code {self.proc.poll()})")
            self.buf += chunk
            if len(self.buf) > MAX_BUFFER:
                raise ServerError("response too large")
        line, self.buf = self.buf.split(b"\n", 1)
        return line

    def notify(self, method: str) -> None:
        self._send({"jsonrpc": "2.0", "method": method})

    def request(self, method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        rid = self.next_id
        self.next_id += 1
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        while True:
            line = self._readline().strip()
            try:
                msg = json.loads(line) if line else None
            except ValueError:
                msg = None  # ponytail: non-JSON noise on stdout is skipped; strict mode would fail here
            if not isinstance(msg, dict):
                continue
            if msg.get("id") == rid and ("result" in msg or "error" in msg):
                if "error" in msg:
                    raise ServerError(f"{method} failed: {msg['error']}")
                return msg["result"] if isinstance(msg["result"], dict) else {}
            if "method" in msg and "id" in msg:  # server-to-client request: answer so it cannot stall
                reply = {"result": {}} if msg["method"] == "ping" else {"error": {"code": -32601, "message": "not supported"}}
                self._send({"jsonrpc": "2.0", "id": msg["id"], **reply})

    def close(self) -> None:
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        for sig, wait in ((signal.SIGTERM, 2.0), (signal.SIGKILL, 2.0)):
            if self.proc.poll() is not None:
                break
            try:
                os.killpg(self.proc.pid, sig)
                self.proc.wait(timeout=wait)
            except (ProcessLookupError, PermissionError):
                break
            except subprocess.TimeoutExpired:
                continue


def fetch_tools(argv: List[str], env: Dict[str, str], cwd: str, timeout: float = TIMEOUT_S) -> List[Dict[str, Any]]:
    client = StdioClient(argv, env, cwd, timeout)
    try:
        client.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                      "clientInfo": {"name": "mcp-defs-hash", "version": TOOL_VERSION}})
        client.notify("notifications/initialized")
        tools: List[Dict[str, Any]] = []
        cursor = None
        while True:
            res = client.request("tools/list", {"cursor": cursor} if cursor else {})
            tools += [t for t in res.get("tools") or [] if isinstance(t, dict)]
            cursor = res.get("nextCursor")
            if not cursor or len(tools) > 10000:
                return tools
    finally:
        client.close()


def canonical(tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(({"name": t.get("name"), "description": t.get("description"), "inputSchema": t.get("inputSchema")}
                   for t in tools), key=lambda t: str(t["name"]))


def _h(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()


def summarise(tools: List[Dict[str, Any]]) -> Dict[str, Any]:
    canon = canonical(tools)
    return {"sha256": _h(canon), "tools": {str(t["name"]): {
        "description_sha256": _h(t["description"]), "schema_sha256": _h(t["inputSchema"])} for t in canon}}


def diff_server(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    ot, nt = old.get("tools") or {}, new["tools"]
    out = [f"tool added: {n}" for n in sorted(set(nt) - set(ot))]
    out += [f"tool removed: {n}" for n in sorted(set(ot) - set(nt))]
    for n in sorted(set(nt) & set(ot)):
        for key, label in (("description_sha256", "description"), ("schema_sha256", "inputSchema")):
            if nt[n][key] != ot[n].get(key):
                out.append(f"tool {n}: {label} changed")
    return out or (["definitions changed"] if old.get("sha256") != new["sha256"] else [])


def _expand_env(value: str) -> str:
    return ENV_REF_RE.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), value)


def load_servers(args: argparse.Namespace) -> Dict[str, Dict[str, Any]]:
    if args.command:
        return {args.name: {"command": args.command, "_argv": shlex.split(args.command), "_cwd": os.getcwd()}}
    path = os.path.abspath(os.path.expanduser(args.config))
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    servers = data.get("mcpServers", data.get("servers", {})) if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        raise ValueError(f"{path}: no mcpServers object")
    for entry in servers.values():
        if isinstance(entry, dict):
            entry["_cwd"] = os.path.dirname(path)
    return servers


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Record or verify a hash of each MCP server's tool definitions (C-D4).")
    ap.add_argument("action", choices=("record", "verify", "print"))
    ap.add_argument("--config", "--mcp-config", dest="config", default=".mcp.json",
                    help="MCP config JSON (default: %(default)s); --mcp-config is an alias")
    ap.add_argument("--command", help="a single stdio server command line instead of --config")
    ap.add_argument("--name", default="command", help="server name for --command (default: %(default)s)")
    ap.add_argument("--lock", default=DEFAULT_LOCK, help="lock file (default: %(default)s)")
    ap.add_argument("--print", dest="dump", action="store_true", help="also print the canonical tool list")
    ap.add_argument("--timeout", type=float, default=TIMEOUT_S, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    try:
        servers = load_servers(args)
    except (OSError, ValueError) as exc:
        print(f"mcp-defs-hash: {exc}", file=sys.stderr)
        return 2
    lock_path = os.path.abspath(os.path.expanduser(args.lock))
    lock: Dict[str, Any] = {}
    if args.action == "verify":
        try:
            with open(lock_path, encoding="utf-8") as fh:
                lock = json.load(fh).get("servers") or {}
        except (OSError, ValueError) as exc:
            print(f"verify: FAILED: cannot read lock {lock_path}: {exc}")
            return 1
    results: Dict[str, Any] = {}
    failed = False
    dumps: Dict[str, Any] = {}
    for name, entry in sorted(servers.items()):
        if not isinstance(entry, dict):
            print(f"FAIL  {name}: entry is not an object")
            failed = True
            continue
        if entry.get("url") or entry.get("httpUrl") or entry.get("type") in ("http", "sse", "streamable-http"):
            print(f"SKIP  {name}: HTTP/SSE server not supported, review manually")
            continue
        cmd_argv = entry.get("_argv") or [_expand_env(str(entry.get("command") or ""))] + [
            _expand_env(str(a)) for a in entry.get("args") or []]
        env = dict(os.environ, **{k: _expand_env(str(v)) for k, v in (entry.get("env") or {}).items()})
        try:
            tools = fetch_tools(cmd_argv, env, entry.get("cwd") or entry["_cwd"], args.timeout)
        except ServerError as exc:
            print(f"FAIL  {name}: {exc}")
            failed = True
            continue
        results[name] = summarise(tools)
        dumps[name] = canonical(tools)
        if args.action == "verify":
            if name not in lock:
                print(f"FAIL  {name}: not recorded in {lock_path} (review it, then record)")
                failed = True
                continue
            changes = diff_server(lock[name], results[name])
            for c in changes:
                print(f"FAIL  {name}: {c}")
            failed |= bool(changes)
            if not changes:
                print(f"OK    {name}: {len(tools)} tool(s), definitions unchanged")
        elif args.action == "record":
            print(f"OK    {name}: {len(tools)} tool(s) {results[name]['sha256'][:16]}")
    if args.action == "verify":
        for name in sorted(set(lock) - set(servers)):
            print(f"INFO  {name}: in lock but no longer configured")
    if args.dump or args.action == "print":
        print(json.dumps(dumps, indent=2, ensure_ascii=False))
    if args.action == "record":
        if failed:
            print(f"record: not written ({lock_path}); every stdio server must answer")
            return 1
        os.makedirs(os.path.dirname(lock_path), exist_ok=True)
        with open(lock_path, "w", encoding="utf-8") as fh:
            json.dump({"tool_version": TOOL_VERSION, "protocol_version": PROTOCOL_VERSION,
                       "generated_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
                       "servers": results}, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(f"record: wrote {lock_path}")
    elif args.action == "verify":
        print("verify: FAILED" if failed else "verify: OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
