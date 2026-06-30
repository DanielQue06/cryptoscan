#!/usr/bin/env python3
"""Labeled benchmark for cryptoscan: measures precision and recall.

Each case file under cases/positive and cases/negative declares its ground truth
in a header comment:

    # CRYPTOSCAN_EXPECT: RSA        -> must produce a finding; family should be RSA
    # CRYPTOSCAN_EXPECT: ANY        -> must produce a finding; family not asserted
    # CRYPTOSCAN_EXPECT: NONE       -> must produce no findings

Metrics:
  * Detection recall   = positives correctly flagged / all positives
  * Precision          = positives flagged / (positives + negatives flagged)
  * Family accuracy    = correct algorithm among flagged positives w/ a named family
  * Per-family recall  = breakdown by expected family

Run:  python benchmark/run_benchmark.py
Exit code is non-zero if any negative is flagged (a false positive) so it can
gate CI.
"""

import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from cryptoscan.cli import run_scan  # noqa: E402

EXPECT_RE = re.compile(r"#\s*CRYPTOSCAN_EXPECT:\s*(\S+)")
CASES = Path(__file__).parent / "cases"

# JWT findings carry algorithm "JWT-asymmetric"; map expected label accordingly.
def _expected(path: Path) -> str:
    m = EXPECT_RE.search(path.read_text())
    return m.group(1) if m else "NONE"


def _scan_dir(d: Path) -> dict[str, set[str]]:
    """Scan a directory once; return {filename: {algorithms}}."""
    out: dict[str, set[str]] = defaultdict(set)
    for a in run_scan(d):
        if a.detection == "source":
            out[Path(a.file).name].add(a.algorithm)
    return out


def main() -> int:
    pos = sorted((CASES / "positive").glob("*.py"))
    neg = sorted((CASES / "negative").glob("*.py"))
    pos_hits = _scan_dir(CASES / "positive")
    neg_hits = _scan_dir(CASES / "negative")

    tp = fn = 0
    fam_ok = fam_total = 0
    per_family = defaultdict(lambda: [0, 0])  # family -> [hit, total]
    missed = []
    for f in pos:
        exp = _expected(f)
        algos = pos_hits.get(f.name, set())
        per_family[exp][1] += 1
        if algos:
            tp += 1
            per_family[exp][0] += 1
            if exp not in ("ANY",):
                fam_total += 1
                if exp in algos:
                    fam_ok += 1
        else:
            fn += 1
            missed.append(f.name)

    fp = 0
    fp_files = []
    for f in neg:
        if neg_hits.get(f.name):
            fp += 1
            fp_files.append(f.name)

    recall = tp / (tp + fn) if (tp + fn) else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    fam_acc = fam_ok / fam_total if fam_total else 0

    print("=" * 60)
    print("cryptoscan benchmark")
    print("=" * 60)
    print(f"positives: {len(pos)}   negatives: {len(neg)}")
    print(f"detection recall : {recall:6.1%}  ({tp}/{tp+fn})")
    print(f"precision        : {precision:6.1%}  ({tp}/{tp+fp})")
    print(f"F1               : {f1:6.1%}")
    print(f"family accuracy  : {fam_acc:6.1%}  ({fam_ok}/{fam_total})")
    print("-" * 60)
    print("per-expected-label recall:")
    for fam in sorted(per_family):
        hit, total = per_family[fam]
        print(f"  {fam:<16} {hit}/{total}")
    if missed:
        print("-" * 60)
        print("MISSED positives:", ", ".join(missed))
    if fp_files:
        print("-" * 60)
        print("FALSE POSITIVES:", ", ".join(fp_files))
    print("=" * 60)
    return 1 if fp_files else 0


if __name__ == "__main__":
    raise SystemExit(main())
