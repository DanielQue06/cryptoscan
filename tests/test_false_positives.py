"""False-positive guards: quantum-safe or unrelated code must NOT be flagged."""

import shutil
from pathlib import Path

import pytest

from cryptoscan.cli import run_scan

pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)

# (id, source) -- each must yield zero source findings.
SAFE_CASES = [
    ("aes-cipher",
     "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
     "Cipher(algorithms.AES(key), modes.CTR(iv))\n"),
    ("sha256",
     "import hashlib\n"
     "hashlib.sha256(b'data').hexdigest()\n"),
    ("sha512",
     "import hashlib\n"
     "hashlib.sha512(b'data').digest()\n"),
    ("hmac-stdlib",
     "import hmac, hashlib\n"
     "hmac.new(key, msg, hashlib.sha256)\n"),
    ("jwt-hs256-keyword",
     "import jwt\n"
     "jwt.encode({}, secret, algorithm='HS256')\n"),
    ("jwt-hs256-positional",
     "import jwt\n"
     "jwt.encode({}, secret, 'HS512')\n"),
    ("bcrypt",
     "import bcrypt\n"
     "bcrypt.hashpw(pw, bcrypt.gensalt())\n"),
    ("fernet-symmetric",
     "from cryptography.fernet import Fernet\n"
     "Fernet.generate_key()\n"),
    ("local-var-named-rsa",
     "class Thing:\n"
     "    def generate_private_key(self):\n"
     "        return 1\n"
     "rsa = Thing()\n"
     "rsa.generate_private_key()\n"),
    ("generic-generate-key",
     "obj.generate_key('aes', 256)\n"),
    ("local-padding-object",
     "class P:\n"
     "    def PSS(self):\n"
     "        return 1\n"
     "padding = P()\n"
     "padding.PSS()\n"),
    ("chacha20",
     "from cryptography.hazmat.primitives.ciphers import algorithms\n"
     "algorithms.ChaCha20(key, nonce)\n"),
    ("ml-kem-pqc-safe",
     "# A post-quantum KEM should not be flagged as vulnerable.\n"
     "kyber.generate_keypair()\n"),
]


@pytest.mark.parametrize("name,src", SAFE_CASES, ids=[c[0] for c in SAFE_CASES])
def test_no_false_positive(tmp_path, name, src):
    (tmp_path / "m.py").write_text(src)
    findings = [a for a in run_scan(tmp_path) if a.detection == "source"]
    assert findings == [], f"{name}: unexpected findings {[ (f.algorithm, f.code) for f in findings]}"
