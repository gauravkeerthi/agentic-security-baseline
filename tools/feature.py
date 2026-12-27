#!/usr/bin/env python3
"""feature.py: print a switchboard feature's state from agent-policy.yaml.

  feature.py NAME [--policy PATH] [--agent NAME]

Prints on, off or monitor. Exit: 0 on, 1 off, 3 monitor, 2 usage or policy
error. Without --agent the fleet-wide value (defaults:) is used, which is what
ops scripts (audit.sh, pre-commit, proxy launchers) read for the ops features
lockfile, scanner_gate, commit_guard and egress_proxy.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import os  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _policy import FEATURE_DEFAULTS, PolicyError, load_policy  # noqa: E402

EXIT = {"on": 0, "off": 1, "monitor": 3}


def main() -> int:
    ap = argparse.ArgumentParser(description="Print a switchboard feature state (exit 0 on, 1 off, 3 monitor).")
    ap.add_argument("name", help="feature name: " + ", ".join(FEATURE_DEFAULTS))
    ap.add_argument("--policy", default=os.environ.get("AGENT_POLICY") or os.path.join("security", "agent-policy.yaml"))
    ap.add_argument("--agent", help="agent name (default: fleet-wide defaults)")
    args = ap.parse_args()
    if args.name not in FEATURE_DEFAULTS:
        print(f"feature.py: unknown feature {args.name!r}", file=sys.stderr)
        return 2
    try:
        state = load_policy(os.path.expanduser(args.policy)).feature_state(args.name, args.agent)
    except PolicyError as exc:
        print(f"feature.py: policy error: {exc}", file=sys.stderr)
        return 2
    print(state)
    return EXIT[state]


if __name__ == "__main__":
    sys.exit(main())
