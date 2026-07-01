"""CLI behavior: flags, output artifacts, exit codes."""

import json
import shutil
from pathlib import Path

import pytest

from cryptoscan.cli import main

FIXTURE = Path(__file__).parent / "fixtures" / "sample_repo"

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)


def test_nonexistent_path_returns_2(tmp_path, capsys):
    assert main([str(tmp_path / "nope")]) == 2


def test_format_json_only(tmp_path):
    rc = main([str(FIXTURE), "-o", str(tmp_path), "-f", "json", "-q"])
    assert rc == 0
    assert (tmp_path / "cbom.json").exists()
    assert not (tmp_path / "report.md").exists()


def test_format_md_only(tmp_path):
    main([str(FIXTURE), "-o", str(tmp_path), "-f", "md", "-q"])
    assert (tmp_path / "report.md").exists()
    assert not (tmp_path / "cbom.json").exists()


def test_format_both(tmp_path):
    main([str(FIXTURE), "-o", str(tmp_path), "-f", "both", "-q"])
    assert (tmp_path / "cbom.json").exists()
    assert (tmp_path / "report.md").exists()


def test_cbom_is_well_formed(tmp_path):
    main([str(FIXTURE), "-o", str(tmp_path), "-f", "json", "-q"])
    data = json.loads((tmp_path / "cbom.json").read_text())
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.6"


def test_fail_on_severity_trips_on_critical(tmp_path):
    # Fixture contains a critical (DH key-agree); should exit 1.
    rc = main([str(FIXTURE), "-o", str(tmp_path), "-q", "--fail-on-severity", "high"])
    assert rc == 1


def test_fail_on_severity_passes_when_threshold_high(tmp_path):
    # Nothing is above 'critical'+1; using an impossible bar -> no trip is not
    # possible, so instead point at a clean subdir (safe.py only) -> exit 0.
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    (safe_dir / "s.py").write_text(
        "import hashlib\nhashlib.sha256(b'x')\n"
    )
    rc = main([str(safe_dir), "-o", str(tmp_path), "-q", "--fail-on-severity", "low"])
    assert rc == 0


def test_include_deps_adds_dependency_rows(tmp_path):
    main([str(FIXTURE), "-o", str(tmp_path), "-f", "json", "-q", "--include-deps"])
    data = json.loads((tmp_path / "cbom.json").read_text())
    names = [c["name"] for c in data.get("components", [])]
    assert any(n in ("cryptography", "pyjwt", "pycryptodome", "ecdsa") for n in names)


def test_deps_off_by_default(tmp_path):
    main([str(FIXTURE), "-o", str(tmp_path), "-f", "json", "-q"])
    data = json.loads((tmp_path / "cbom.json").read_text())
    props_have_dep = any(
        p.get("value") == "dependency"
        for c in data.get("components", [])
        for p in c.get("properties", [])
        if p["name"] == "cryptohound:detection"
    )
    assert not props_have_dep
