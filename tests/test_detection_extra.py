"""Detection cases for the expanded library coverage (paramiko, pycryptodome
signatures, python-jose, Authlib, key loaders)."""

import shutil
from pathlib import Path

import pytest

from cryptoscan.cli import run_scan

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)

CASES = [
    ("paramiko-rsa",
     "import paramiko\nparamiko.RSAKey.generate(2048)\n", "RSA"),
    ("paramiko-ecdsa",
     "import paramiko\nparamiko.ECDSAKey.generate()\n", "ECDSA"),
    ("paramiko-dss",
     "import paramiko\nparamiko.DSSKey.generate()\n", "DSA"),
    ("paramiko-ed25519",
     "import paramiko\nparamiko.Ed25519Key.from_private_key_file('k')\n", "EdDSA"),
    ("pycryptodome-pkcs1_15",
     "from Crypto.Signature import pkcs1_15\npkcs1_15.new(key)\n", "RSA"),
    ("pycryptodome-pss",
     "from Crypto.Signature import pss\npss.new(key)\n", "RSA"),
    ("pycryptodome-dss",
     "from Crypto.Signature import DSS\nDSS.new(key, 'fips-186-3')\n", "ECDSA"),
    ("jose-jwt",
     "from jose import jwt\njwt.encode({}, key, algorithm='RS256')\n", "JWT-asymmetric"),
    ("authlib-jwt",
     "from authlib.jose import jwt\njwt.encode({'alg': 'ES256'}, p, key)\n", "JWT-asymmetric"),
    ("load-pem-private-key",
     "from cryptography.hazmat.primitives import serialization\n"
     "serialization.load_pem_private_key(data, password=None)\n", "asymmetric-key"),
    ("load-ssh-private-key",
     "from cryptography.hazmat.primitives import serialization\n"
     "serialization.load_ssh_private_key(data, password=None)\n", "asymmetric-key"),
]


@pytest.mark.parametrize("name,src,expected", CASES, ids=[c[0] for c in CASES])
def test_detects_extra(tmp_path, name, src, expected):
    (tmp_path / "m.py").write_text(src)
    algos = {a.algorithm for a in run_scan(tmp_path) if a.detection == "source"}
    assert expected in algos, f"{name}: expected {expected}, got {algos}"


def test_jose_hs256_not_flagged(tmp_path):
    (tmp_path / "m.py").write_text(
        "from jose import jwt\njwt.encode({}, key, algorithm='HS256')\n"
    )
    assert run_scan(tmp_path) == []
