"""Regression gate over the labeled benchmark.

Asserts the published numbers hold: zero false positives on the negative cases,
and detection recall at/above the documented threshold on the positives.
"""

import importlib.util
import shutil
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "benchmark" / "run_benchmark.py"


def _load_runner():
    spec = importlib.util.spec_from_file_location("bench_runner", BENCH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.skipif(not BENCH.exists(), reason="benchmark not present")
def test_benchmark_precision_and_recall():
    mod = _load_runner()
    pos = sorted((mod.CASES / "positive").glob("*.py"))
    neg = sorted((mod.CASES / "negative").glob("*.py"))
    pos_hits = mod._scan_dir(mod.CASES / "positive")
    neg_hits = mod._scan_dir(mod.CASES / "negative")

    # No false positives on negatives.
    fp = [f.name for f in neg if neg_hits.get(f.name)]
    assert fp == [], f"false positives: {fp}"

    # Detection recall threshold.
    hit = sum(1 for f in pos if pos_hits.get(f.name))
    recall = hit / len(pos)
    assert recall >= 0.95, f"recall regressed to {recall:.1%}"
