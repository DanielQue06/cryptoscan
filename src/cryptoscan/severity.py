"""Explainable severity heuristic.

We deliberately do NOT pretend to know business context (how sensitive the data
is, how exposed the system is). Instead we score migration priority from signals
the tool can actually observe, and we always emit the reasoning alongside the
level so a human can override it.

Signals used:
  * primitive type   - key-agreement > signing > public-key-encryption
  * key size         - smaller classical keys are weaker today, so more urgent
  * detection locus  - first-party source > dependency-only mention
  * third-party touch- whether the finding flows through a declared dependency
"""

from __future__ import annotations

from .classify import CryptoAsset

LEVELS = ["info", "low", "medium", "high", "critical"]

# Primitive base scores. Key agreement scores highest because of
# "harvest now, decrypt later": traffic captured today can be decrypted once a
# quantum computer exists, so the exposure is retroactive.
_PRIMITIVE_BASE = {
    "key-agree": (3, "key agreement is exposed to harvest-now-decrypt-later: "
                     "traffic captured today can be decrypted retroactively"),
    "signature": (2, "signing can be forged once the underlying curve/modulus "
                     "is broken"),
    "pke": (2, "public-key encryption protects confidentiality that breaks "
               "retroactively"),
    "encryption": (1, "encryption primitive"),
    "library": (0, "library-level signal only"),
}


def _level_from_score(score: int) -> str:
    if score >= 6:
        return "critical"
    if score >= 4:
        return "high"
    if score >= 2:
        return "medium"
    if score >= 1:
        return "low"
    return "info"


def score_asset(asset: CryptoAsset, third_party_libs: set[str] | None = None) -> CryptoAsset:
    """Compute and attach severity + reason to a single asset (in place)."""
    third_party_libs = third_party_libs or set()
    reasons: list[str] = []
    score = 0

    base, base_reason = _PRIMITIVE_BASE.get(asset.primitive, (1, "cryptographic primitive"))
    score += base
    reasons.append(base_reason)

    # Detection locus.
    if asset.detection == "source":
        score += 1
        reasons.append("found in first-party source")
    else:
        # Dependency-only mention: weaker, lower-confidence signal.
        reasons.append("dependency-manifest signal only (no direct call located)")

    # Key size: smaller classical keys are already weaker, raising urgency.
    if asset.key_size is not None:
        if asset.family in {"rsa", "dsa", "dh"}:
            if asset.key_size < 2048:
                score += 2
                reasons.append(f"undersized {asset.key_size}-bit key (weak even classically)")
            elif asset.key_size < 3072:
                score += 1
                reasons.append(f"{asset.key_size}-bit key (below 112-bit security margin long term)")
            else:
                reasons.append(f"{asset.key_size}-bit key")
        else:
            reasons.append(f"{asset.key_size}-bit parameter")
    elif asset.detection == "source":
        reasons.append("key size not statically determinable")

    # Third-party library touch.
    if asset.detection == "source" and asset.library in third_party_libs:
        score += 1
        reasons.append(f"relies on third-party crypto library '{asset.library}'")

    asset.severity_score = score
    asset.severity = _level_from_score(score)
    asset.severity_reason = "; ".join(reasons)
    return asset


def score_all(
    assets: list[CryptoAsset], third_party_libs: set[str] | None = None
) -> list[CryptoAsset]:
    """Score every asset and return them sorted by severity (highest first)."""
    for a in assets:
        score_asset(a, third_party_libs)
    order = {lvl: i for i, lvl in enumerate(LEVELS)}
    assets.sort(key=lambda a: (order.get(a.severity, 0), a.severity_score), reverse=True)
    return assets
