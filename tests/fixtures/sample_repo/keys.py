"""Deliberately vulnerable crypto for testing cryptoscan. Do not use in production."""

from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec, ed25519, dh
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


def make_rsa_key():
    # Quantum-vulnerable: RSA relies on integer factorization.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_dsa_key():
    # Quantum-vulnerable: discrete log.
    return dsa.generate_private_key(key_size=2048)


def make_ec_key():
    # Quantum-vulnerable: elliptic-curve discrete log.
    return ec.generate_private_key(ec.SECP256R1())


def make_ed25519_key():
    # Quantum-vulnerable: Edwards-curve discrete log.
    return ed25519.Ed25519PrivateKey.generate()


def make_dh_params():
    # Quantum-vulnerable: finite-field discrete log.
    return dh.generate_parameters(generator=2, key_size=2048)


def rsa_sign(key, message):
    return key.sign(message, padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                         salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256())
