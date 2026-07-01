"""Tests that the generated CBOM is valid CycloneDX 1.6 and carries our metadata."""

import json
import shutil
from pathlib import Path

import pytest

from cryptoscan.cbom import build_bom, to_json, write_cbom
from cryptoscan.cli import run_scan

FIXTURE = Path(__file__).parent / "fixtures" / "sample_repo"

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)


@pytest.fixture(scope="module")
def assets():
    return run_scan(FIXTURE)


def test_cbom_is_valid_cyclonedx_1_6(assets):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    bom = build_bom(assets, str(FIXTURE))
    payload = to_json(bom)
    validator = JsonStrictValidator(SchemaVersion.V1_6)
    errors = validator.validate_str(payload)
    assert errors is None, f"CycloneDX validation failed: {errors}"


def test_cbom_components_are_crypto_assets(assets):
    bom = build_bom(assets, str(FIXTURE))
    data = json.loads(to_json(bom))
    comps = data["components"]
    assert len(comps) == len(assets)
    assert all(c["type"] == "cryptographic-asset" for c in comps)


def test_cbom_carries_quantum_flag_and_severity(assets):
    bom = build_bom(assets, str(FIXTURE))
    data = json.loads(to_json(bom))
    for c in data["components"]:
        names = {p["name"]: p.get("value") for p in c.get("properties", [])}
        assert names.get("cryptohound:quantum_vulnerable") == "true"
        assert "cryptohound:severity" in names
        assert names.get("cryptohound:quantum_reason")


def test_write_cbom_roundtrips(tmp_path, assets):
    out = write_cbom(assets, str(FIXTURE), tmp_path / "cbom.json")
    data = json.loads(out.read_text())
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.6"
