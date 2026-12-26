"""Shared helpers for the test suite (stdlib only)."""
from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Optional, Sequence

sys.dont_write_bytecode = True

# Test fleets live under the system temp dir, which the hook treats as an
# implicit write root ($TMPDIR). Pin tempfile's dir first, then point TMPDIR
# elsewhere for in-process hook calls so write-root tests mean something;
# subprocesses get the real TMPDIR back (see run()).
REAL_TMPDIR = tempfile.gettempdir()
os.environ["TMPDIR"] = os.path.join(os.path.sep, "nonexistent", "asb-tests-tmpdir")

REPO = Path(__file__).resolve().parent.parent
TOOLS = REPO / "tools"
PATTERNS = REPO / "patterns"
FIXTURES = REPO / "tests" / "fixtures"
ADAPTERS = REPO / "adapters"
sys.path.insert(0, str(TOOLS))


def load_module(path: Path, name: str) -> ModuleType:
    """Import a script with a hyphenated file name."""
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def make_fleet(tmp: str) -> Path:
    """Create a fleet root under tmp with the fixture policy; return the policy path."""
    root = Path(os.path.realpath(tmp)) / "fleet"
    for d in ("agents/researcher/workspace", "agents/analyst/workspace", "agents/analyst/tasks/inbox",
              "agents/scheduler/state", "shared/staging", "shared/drafts", "security"):
        (root / d).mkdir(parents=True, exist_ok=True)
    text = (FIXTURES / "policy.yaml").read_text(encoding="utf-8")
    policy = root / "security" / "agent-policy.yaml"
    policy.write_text(text.replace("@ROOT@", str(root)).replace("@PATTERNS@", str(PATTERNS)), encoding="utf-8")
    return policy


def run(cmd: Sequence[str], stdin: Optional[str] = None, cwd: Optional[str] = None,
        env: Optional[dict] = None, timeout: float = 120) -> subprocess.CompletedProcess:
    full_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", TMPDIR=REAL_TMPDIR, **(env or {}))
    return subprocess.run(list(cmd), input=stdin, capture_output=True, text=True, cwd=cwd, env=full_env, timeout=timeout)
