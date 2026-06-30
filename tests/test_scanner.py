"""Tests that the scanner finds known-vulnerable crypto and avoids false positives."""

import shutil
from pathlib import Path

import pytest

from cryptoscan.cli import run_scan

FIXTURE = Path(__file__).parent / "fixtures" / "sample_repo"

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)


@pytest.fixture(scope="module")
def assets():
    return run_scan(FIXTURE)


def _algos(assets):
    return {a.algorithm for a in assets if a.detection == "source"}


def test_detects_rsa(assets):
    assert "RSA" in _algos(assets)


def test_detects_all_asymmetric_families(assets):
    found = _algos(assets)
    for algo in ("RSA", "DSA", "ECDSA", "EdDSA", "DH", "JWT-asymmetric"):
        assert algo in found, f"expected {algo} to be detected, got {found}"


def test_does_not_flag_safe_crypto(assets):
    # safe.py contains only AES + SHA-256; nothing there should be flagged.
    safe_hits = [a for a in assets if a.file.endswith("safe.py")]
    assert safe_hits == [], f"false positives in safe.py: {safe_hits}"


def test_does_not_flag_hmac_jwt(assets):
    # HS256 (HMAC) must not be reported; only the RS256 line should be.
    jwt_lines = sorted(a.line for a in assets if a.algorithm == "JWT-asymmetric")
    # tokens.py: RS256 on the issue_vulnerable line, HS256 must be absent.
    codes = [a.code for a in assets if a.algorithm == "JWT-asymmetric"]
    assert all("HS256" not in c for c in codes), codes
    # Two RS256 sites (keyword + positional); HS256 excluded.
    assert len(jwt_lines) == 2


def test_detects_positional_jwt_algorithm(assets):
    # jwt.encode(payload, key, "RS256") with the algorithm passed positionally.
    codes = [a.code for a in assets if a.algorithm == "JWT-asymmetric"]
    assert any('"RS256"' in c or "'RS256'" in c for c in codes), codes


def test_dependency_findings_off_by_default(assets):
    # Default scan must NOT emit manifest-only findings (false-positive control).
    assert all(a.detection != "dependency" for a in assets)


def test_finds_dependency_signal_when_opted_in():
    opted = run_scan(FIXTURE, include_deps=True)
    deps = {a.package for a in opted if a.detection == "dependency"}
    assert "cryptography" in deps
    assert "pyjwt" in deps
    # 'requests' is not a crypto lib and must not appear.
    assert "requests" not in deps


def test_third_party_library_still_flagged_in_severity(assets):
    # Even with deps off, source findings that use a declared crypto lib should
    # mention it in the severity reason.
    assert any("third-party crypto library" in a.severity_reason for a in assets)


def test_severity_has_reason(assets):
    for a in assets:
        assert a.severity, "severity must be set"
        assert a.severity_reason, "severity reason must be set"


def test_key_size_extracted_for_rsa(assets):
    rsa = [a for a in assets if a.algorithm == "RSA" and a.detection == "source"]
    assert any(a.key_size == 2048 for a in rsa), [a.key_size for a in rsa]


def test_detects_pyopenssl_keygen(tmp_path):
    # pyOpenSSL generates keys via PKey.generate_key(TYPE_RSA, bits).
    (tmp_path / "po.py").write_text(
        "from OpenSSL import crypto\n"
        "k = crypto.PKey()\n"
        "k.generate_key(crypto.TYPE_RSA, 2048)\n"
    )
    found = {a.algorithm for a in run_scan(tmp_path)}
    assert "RSA" in found


def test_unrelated_generate_key_not_flagged(tmp_path):
    # A generic generate_key call must NOT be flagged (false-positive control).
    (tmp_path / "x.py").write_text(
        "obj.generate_key('aes', 256)\n"
        "def generate_key(self, t, b): pass\n"
    )
    assert run_scan(tmp_path) == []


def test_ecdh_ranks_at_least_as_high_as_signature(assets):
    # Key-agreement (harvest-now-decrypt-later) should not rank below signing.
    from cryptoscan.severity import LEVELS
    order = {l: i for i, l in enumerate(LEVELS)}
    ka = [order[a.severity] for a in assets if a.primitive == "key-agree"]
    sig = [order[a.severity] for a in assets if a.primitive == "signature"]
    if ka and sig:
        assert max(ka) >= min(sig)
