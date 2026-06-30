"""Classification helpers: key-size extraction (pure Python, no semgrep)."""

import pytest

from cryptoscan.classify import _extract_key_size


@pytest.mark.parametrize("code,expected", [
    ("rsa.generate_private_key(public_exponent=65537, key_size=2048)", 2048),
    ("dsa.generate_private_key(key_size=3072)", 3072),
    ("RSA.generate(4096)", 4096),
    ("rsa.newkeys(512)", 512),
    ("ec.generate_private_key(ec.SECP256R1())", 256),
    ("ec.generate_private_key(ec.SECP384R1())", 384),
    ("ed25519.Ed25519PrivateKey.generate()", 256),
    ("x448.X448PrivateKey.generate()", 448),
    ("padding.PSS(mgf=None, salt_length=0)", None),
    ("ec.ECDSA(None)", None),
])
def test_key_size_extraction(code, expected):
    assert _extract_key_size(code) == expected


def test_empty_code():
    assert _extract_key_size("") is None
