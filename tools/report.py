#!/usr/bin/env python3
"""report.py: summarise policy-hook audit logs by feature and reason.

  report.py [--since 7d] [--policy PATH] [LOG...]

Counts denies, asks and monitor would-denies/asks per switchboard feature, with
the most common reasons, so you can tune before switching a feature from
monitor to on. Without LOG arguments, reads every agent's log named by the
policy's audit_log template ({agent} matched as a wildcard).
Exit: 0 ok, 2 usage or policy error.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import collections  # noqa: E402
import datetime as _dt  # noqa: E402
import glob  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
from typing import Dict, List  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _policy import PolicyError, expand, load_policy  # noqa: E402


def _since(spec: str) -> _dt.datetime:
    m = re.fullmatch(r"(\d+)([dh])", spec)
    if not m:
        raise ValueError("--since takes Nd or Nh, e.g. 7d")
    delta = _dt.timedelta(days=int(m.group(1))) if m.group(2) == "d" else _dt.timedelta(hours=int(m.group(1)))
    return _dt.datetime.now(_dt.timezone.utc) - delta


def _logs_from_policy(path: str) -> List[str]:
    pol = load_policy(path)
    return sorted(glob.glob(expand(pol.raw["audit_log"].replace("{agent}", "*"), base=pol.fleet_root)))


def summarise(paths: List[str], since: _dt.datetime) -> Dict[str, collections.Counter]:
    """{outcome: Counter((feature, reason))} for deny, ask, would-deny and would-ask."""
    out: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for path in paths:
        try:
            fh = open(path, encoding="utf-8")
        except OSError:
            continue
        with fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    ts = _dt.datetime.fromisoformat(rec["ts"])
                except (ValueError, KeyError, TypeError):
                    continue
                if ts < since:
                    continue
                if rec.get("would"):
                    out[f"would-{rec['would']}"][(rec.get("feature", "?"), rec.get("would_reason", ""))] += 1
                elif rec.get("decision") in ("deny", "ask"):
                    out[rec["decision"]][(rec.get("feature", "?"), rec.get("reason", ""))] += 1
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Summarise policy-hook audit logs by feature and reason.")
    ap.add_argument("logs", nargs="*", help="audit JSONL files (default: every agent's log from the policy)")
    ap.add_argument("--since", default="7d", help="window, Nd or Nh (default: %(default)s)")
    ap.add_argument("--policy", default=os.environ.get("AGENT_POLICY") or os.path.join("security", "agent-policy.yaml"))
    args = ap.parse_args()
    try:
        since = _since(args.since)
        paths = args.logs or _logs_from_policy(os.path.expanduser(args.policy))
    except (ValueError, PolicyError) as exc:
        print(f"report.py: {exc}", file=sys.stderr)
        return 2
    summary = summarise(paths, since)
    print(f"{len(paths)} log(s), since {since:%Y-%m-%d %H:%M}Z")
    for outcome in ("deny", "ask", "would-deny", "would-ask"):
        counts = summary.get(outcome, collections.Counter())
        by_feature = collections.Counter()
        for (feature, _), n in counts.items():
            by_feature[feature] += n
        print(f"\n{outcome}: {sum(counts.values())}")
        for feature, n in by_feature.most_common():
            print(f"  {feature:<18} {n}")
            top = [(r, c) for (f, r), c in counts.most_common() if f == feature][:3]
            for reason, c in top:
                print(f"      {c:>5}  {reason[:100]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
