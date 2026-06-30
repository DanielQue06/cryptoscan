"""Per-library / per-algorithm detection cases (synthetic snippets).

Each case is a tiny module exercising one real crypto API. Semgrep's import
resolution must map the qualified rule patterns onto these imports.
"""

import shutil
from pathlib import Path

import pytest

from cryptoscan.cli import run_scan

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)

# (id, source, expected_algorithm)
CASES = [
    ("crypto-rsa-keygen",
     "from cryptography.hazmat.primitives.asymmetric import rsa\n"
     "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", "RSA"),
    ("crypto-rsa-pss",
     "from cryptography.hazmat.primitives.asymmetric import padding\n"
     "padding.PSS(mgf=None, salt_length=0)\n", "RSA"),
    ("crypto-rsa-oaep",
     "from cryptography.hazmat.primitives.asymmetric import padding\n"
     "padding.OAEP(mgf=None, algorithm=None, label=None)\n", "RSA"),
    ("crypto-rsa-pkcs1v15",
     "from cryptography.hazmat.primitives.asymmetric import padding\n"
     "padding.PKCS1v15()\n", "RSA"),
    ("crypto-dsa-keygen",
     "from cryptography.hazmat.primitives.asymmetric import dsa\n"
     "dsa.generate_private_key(key_size=2048)\n", "DSA"),
    ("crypto-ec-keygen",
     "from cryptography.hazmat.primitives.asymmetric import ec\n"
     "ec.generate_private_key(ec.SECP256R1())\n", "ECDSA"),
    ("crypto-ecdsa-sign",
     "from cryptography.hazmat.primitives.asymmetric import ec\n"
     "ec.ECDSA(None)\n", "ECDSA"),
    ("crypto-ecdh",
     "from cryptography.hazmat.primitives.asymmetric import ec\n"
     "ec.ECDH()\n", "ECDH"),
    ("crypto-x25519",
     "from cryptography.hazmat.primitives.asymmetric import x25519\n"
     "x25519.X25519PrivateKey.generate()\n", "ECDH"),
    ("crypto-x448",
     "from cryptography.hazmat.primitives.asymmetric import x448\n"
     "x448.X448PrivateKey.generate()\n", "ECDH"),
    ("crypto-ed25519",
     "from cryptography.hazmat.primitives.asymmetric import ed25519\n"
     "ed25519.Ed25519PrivateKey.generate()\n", "EdDSA"),
    ("crypto-ed448",
     "from cryptography.hazmat.primitives.asymmetric import ed448\n"
     "ed448.Ed448PrivateKey.generate()\n", "EdDSA"),
    ("crypto-dh",
     "from cryptography.hazmat.primitives.asymmetric import dh\n"
     "dh.generate_parameters(generator=2, key_size=2048)\n", "DH"),
    ("pycryptodome-rsa",
     "from Crypto.PublicKey import RSA\n"
     "RSA.generate(2048)\n", "RSA"),
    ("pycryptodome-dsa",
     "from Crypto.PublicKey import DSA\n"
     "DSA.generate(2048)\n", "DSA"),
    ("pycryptodome-elgamal",
     "from Crypto.PublicKey import ElGamal\n"
     "ElGamal.generate(2048, None)\n", "ElGamal"),
    ("cryptodomex-rsa",
     "from Cryptodome.PublicKey import RSA\n"
     "RSA.generate(3072)\n", "RSA"),
    ("rsa-lib",
     "import rsa\n"
     "rsa.newkeys(2048)\n", "RSA"),
    ("ecdsa-lib",
     "import ecdsa\n"
     "ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1)\n", "ECDSA"),
    ("pynacl-ed25519",
     "import nacl.signing\n"
     "nacl.signing.SigningKey.generate()\n", "EdDSA"),
    ("pyopenssl-rsa",
     "from OpenSSL import crypto\n"
     "k = crypto.PKey()\n"
     "k.generate_key(crypto.TYPE_RSA, 2048)\n", "RSA"),
    ("pyopenssl-dsa",
     "from OpenSSL import crypto\n"
     "k = crypto.PKey()\n"
     "k.generate_key(crypto.TYPE_DSA, 1024)\n", "DSA"),
    ("jwt-encode-keyword",
     "import jwt\n"
     "jwt.encode({}, key, algorithm='RS256')\n", "JWT-asymmetric"),
    ("jwt-encode-positional",
     "import jwt\n"
     "jwt.encode({}, key, 'ES256')\n", "JWT-asymmetric"),
    ("jwt-decode-list",
     "import jwt\n"
     "jwt.decode(token, key, algorithms=['RS512'])\n", "JWT-asymmetric"),
    ("jwt-encode-ps384",
     "import jwt\n"
     "jwt.encode({}, key, algorithm='PS384')\n", "JWT-asymmetric"),
    ("jwt-encode-eddsa",
     "import jwt\n"
     "jwt.encode({}, key, algorithm='EdDSA')\n", "JWT-asymmetric"),
]


@pytest.mark.parametrize("name,src,expected", CASES, ids=[c[0] for c in CASES])
def test_detects(tmp_path, name, src, expected):
    (tmp_path / "m.py").write_text(src)
    algos = {a.algorithm for a in run_scan(tmp_path) if a.detection == "source"}
    assert expected in algos, f"{name}: expected {expected}, got {algos}"
