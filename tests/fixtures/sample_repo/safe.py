"""Quantum-resistant crypto. cryptoscan must NOT flag anything in this file."""

import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def hash_it(data: bytes) -> bytes:
    # SHA-256 is quantum-resistant enough; not a finding.
    return hashlib.sha256(data).digest()


def encrypt_aes(key: bytes, iv: bytes, data: bytes) -> bytes:
    # AES-256 is symmetric and quantum-resistant; not a finding.
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    enc = cipher.encryptor()
    return enc.update(data) + enc.finalize()
