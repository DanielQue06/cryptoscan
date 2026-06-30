"""JWT usage. RS256 implies RSA (vulnerable); HS256 is HMAC (safe, must NOT flag)."""

import jwt


def issue_vulnerable(payload, private_key):
    # RS256 -> RSA, quantum-vulnerable.
    return jwt.encode(payload, private_key, algorithm="RS256")


def issue_safe(payload, secret):
    # HS256 -> HMAC-SHA256, symmetric. Must NOT be flagged.
    return jwt.encode(payload, secret, algorithm="HS256")


def issue_vulnerable_positional(payload, private_key):
    # RS256 passed positionally (common PyJWT style) -> RSA, vulnerable.
    return jwt.encode(payload, private_key, "RS256")
