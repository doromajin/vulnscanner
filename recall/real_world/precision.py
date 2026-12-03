#!/usr/bin/env python3
"""
precision.py -- the single definition of real-OSS precision.

Reads oss_labels.json (the committed ground truth) and prints counts per verdict and
precision with a 95% Wilson interval.  Nothing else in the repository computes a
real-OSS precision; quote the numbers from here.

Verdicts:
  TP            a real weakness
  FP            not a problem
  HARDENING     low risk by design; a triager would not report it as a vulnerability
  DEP_ADVISORY  known-vulnerable dependency; a different kind of finding, left out of every
                denominator below
  UNTRIAGED     not looked at yet; left out of every denominator and reported on its own

Precision is TP / (TP + FP + HARDENING): of the findings that were judged, how many are real
weaknesses.  The two looser variants are printed only so a reader can see how much the
choice of denominator moves the number.

Usage:
    python recall/real_world/precision.py            # all repos
    python recall/real_world/precision.py --json     # machine-readable
"""
from __future__ import annotations

import argparse
import json
import math
from collections import Counter
from pathlib import Path

LABELS = Path(__file__).resolve().parent / "oss_labels.json"
VERDICTS = ("TP", "FP", "HARDENING", "DEP_ADVISORY", "UNTRIAGED")


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials."""
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, centre - half), min(1.0, centre + half))


def count(findings: list[dict]) -> Counter:
    c = Counter(x["verdict"] for x in findings)
    unknown = set(c) - set(VERDICTS)
    if unknown:
        raise ValueError(f"unknown verdicts: {sorted(unknown)}")
    return c


def precision(c: Counter) -> dict:
    tp = c["TP"]
    out = {}
    for name, den in (
        ("strict", tp + c["FP"] + c["HARDENING"]),
        ("tp_over_tp_fp", tp + c["FP"]),
        ("tp_over_all_judged_and_untriaged", tp + c["FP"] + c["HARDENING"] + c["UNTRIAGED"]),
    ):
        lo, hi = wilson(tp, den)
        out[name] = {"tp": tp, "n": den, "value": tp / den if den else None, "ci95": [lo, hi]}
    return out


def load(path: Path = LABELS) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def summarise(data: dict) -> dict:
    per_repo = {name: count(r["findings"]) for name, r in data["repos"].items()}
    total = Counter()
    for c in per_repo.values():
        total.update(c)
    return {
        "labelled_on": data.get("labelled_on"),
        "per_repo": {k: dict(v) for k, v in per_repo.items()},
        "total": dict(total),
        "precision": precision(total),
    }


def _fmt(p: dict) -> str:
    if p["n"] == 0:
        return "n/a"
    lo, hi = p["ci95"]
    return f"{p['tp']}/{p['n']} = {p['value']:.1%}  (95% CI {lo:.1%} - {hi:.1%})"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    s = summarise(load())
    if args.json:
        print(json.dumps(s, indent=2))
        return 0
    print(f"labels: {LABELS.name}, labelled on {s['labelled_on']}")
    for name, c in s["per_repo"].items():
        print(f"  {name:14s}" + "  ".join(f"{v}={c.get(v, 0)}" for v in VERDICTS))
    t = s["total"]
    print(f"  {'TOTAL':14s}" + "  ".join(f"{v}={t.get(v, 0)}" for v in VERDICTS))
    print()
    print("precision, TP / (TP + FP + HARDENING)   [the number to quote]")
    print("  " + _fmt(s["precision"]["strict"]))
    print("looser denominators, for comparison only")
    print("  TP / (TP + FP):           " + _fmt(s["precision"]["tp_over_tp_fp"]))
    print("  TP / (judged + UNTRIAGED): " + _fmt(s["precision"]["tp_over_all_judged_and_untriaged"]))
    if t.get("UNTRIAGED"):
        print(f"\nwarning: {t['UNTRIAGED']} findings are UNTRIAGED; the strict value does not count them")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
