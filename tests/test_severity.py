"""Severity heuristic (pure Python, no semgrep needed)."""

from cryptoscan.classify import CryptoAsset
from cryptoscan.severity import LEVELS, score_all, score_asset

ORDER = {l: i for i, l in enumerate(LEVELS)}


def _asset(**kw):
    base = dict(algorithm="RSA", primitive="pke", family="rsa",
                quantum_vulnerable=True, reason="r", library="cryptography",
                detection="source")
    base.update(kw)
    return CryptoAsset(**base)


def test_every_asset_gets_level_and_reason():
    a = score_asset(_asset())
    assert a.severity in LEVELS
    assert a.severity_reason


def test_key_agreement_outranks_signature():
    ka = score_asset(_asset(primitive="key-agree", family="ecdh"))
    sig = score_asset(_asset(primitive="signature", family="ecdsa"))
    assert ORDER[ka.severity] >= ORDER[sig.severity]


def test_small_key_raises_severity():
    big = score_asset(_asset(key_size=4096))
    small = score_asset(_asset(key_size=1024))
    assert small.severity_score > big.severity_score


def test_source_outranks_dependency_only():
    src = score_asset(_asset(detection="source"))
    dep = score_asset(_asset(detection="dependency", primitive="library"))
    assert src.severity_score > dep.severity_score


def test_third_party_touch_adds_score():
    without = score_asset(_asset())
    with_tp = score_asset(_asset(), third_party_libs={"cryptography"})
    assert with_tp.severity_score > without.severity_score


def test_score_all_sorts_desc():
    assets = [
        _asset(primitive="library", detection="dependency"),
        _asset(primitive="key-agree", family="ecdh", key_size=1024),
    ]
    out = score_all(assets)
    assert ORDER[out[0].severity] >= ORDER[out[1].severity]
