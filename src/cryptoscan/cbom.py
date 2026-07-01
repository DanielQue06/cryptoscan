"""Build a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM).

Each detected crypto asset becomes a component of type ``cryptographic-asset``
with ``cryptoProperties`` populated (primitive, curve, key size, OID where we
know it). The quantum-vulnerability flag and its reason, plus our severity, are
attached as namespaced ``properties`` so they survive in standard tooling.
"""

from __future__ import annotations

import json
from pathlib import Path

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.model.crypto import (
    AlgorithmProperties,
    CryptoAssetType,
    CryptoFunction,
    CryptoPrimitive,
    CryptoProperties,
)
from cyclonedx.output import make_outputter
from cyclonedx.schema import OutputFormat, SchemaVersion

from . import __version__
from .classify import CryptoAsset

# Map our primitive strings to CycloneDX CryptoPrimitive enum values.
_PRIMITIVE_MAP = {
    "signature": CryptoPrimitive.SIGNATURE,
    "key-agree": CryptoPrimitive.KEY_AGREE,
    "pke": CryptoPrimitive.PKE,
    "encryption": CryptoPrimitive.BLOCK_CIPHER,
    "library": CryptoPrimitive.OTHER,
}

_NS = "cryptohound"


def _algorithm_props(asset: CryptoAsset) -> AlgorithmProperties | None:
    if asset.detection != "source":
        return None
    primitive = _PRIMITIVE_MAP.get(asset.primitive, CryptoPrimitive.UNKNOWN)
    curve = None
    if asset.family in {"ecdsa", "ecdh", "eddsa"} and asset.code:
        upper = asset.code.upper()
        for token in ("SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1",
                      "ED25519", "ED448", "X25519", "X448"):
            if token in upper:
                curve = token
                break
    return AlgorithmProperties(
        primitive=primitive,
        curve=curve,
        crypto_functions=[CryptoFunction.KEYGEN],
        classical_security_level=asset.key_size,
    )


def _component_for(asset: CryptoAsset, index: int) -> Component:
    name = asset.algorithm
    if asset.key_size:
        name = f"{asset.algorithm}-{asset.key_size}"

    props = [
        Property(name=f"{_NS}:quantum_vulnerable",
                 value=str(asset.quantum_vulnerable).lower()),
        Property(name=f"{_NS}:quantum_reason", value=asset.reason),
        Property(name=f"{_NS}:severity", value=asset.severity),
        Property(name=f"{_NS}:severity_score", value=str(asset.severity_score)),
        Property(name=f"{_NS}:severity_reason", value=asset.severity_reason),
        Property(name=f"{_NS}:detection", value=asset.detection),
        Property(name=f"{_NS}:family", value=asset.family),
        Property(name=f"{_NS}:library", value=asset.library),
    ]
    if asset.file:
        loc = asset.file if asset.line <= 0 else f"{asset.file}:{asset.line}"
        props.append(Property(name=f"{_NS}:location", value=loc))
    if asset.code:
        props.append(Property(name=f"{_NS}:evidence", value=asset.code))
    if asset.version:
        props.append(Property(name=f"{_NS}:version", value=asset.version))

    crypto_properties = CryptoProperties(
        asset_type=CryptoAssetType.ALGORITHM,
        algorithm_properties=_algorithm_props(asset),
    )

    return Component(
        name=name,
        type=ComponentType.CRYPTOGRAPHIC_ASSET,
        bom_ref=f"crypto-{index}-{asset.family}",
        crypto_properties=crypto_properties,
        properties=props,
    )


def build_bom(assets: list[CryptoAsset], target: str) -> Bom:
    """Build a CycloneDX BOM from scored assets."""
    bom = Bom()
    bom.metadata.component = Component(
        name=f"cryptoscan-target:{target}",
        type=ComponentType.APPLICATION,
        bom_ref="cryptoscan-target",
    )
    bom.metadata.properties.add(
        Property(name=f"{_NS}:tool_version", value=__version__)
    )
    components = []
    for i, asset in enumerate(assets):
        comp = _component_for(asset, i)
        bom.components.add(comp)
        components.append(comp)
    # Register the crypto assets as dependencies of the target so the
    # CycloneDX dependency graph is complete.
    bom.register_dependency(bom.metadata.component, components)
    return bom


def to_json(bom: Bom) -> str:
    """Serialize a BOM to a CycloneDX 1.6 JSON string."""
    outputter = make_outputter(bom, OutputFormat.JSON, SchemaVersion.V1_6)
    return outputter.output_as_string(indent=2)


def write_cbom(assets: list[CryptoAsset], target: str, path: Path) -> Path:
    """Build and write cbom.json, returning the path."""
    bom = build_bom(assets, target)
    payload = to_json(bom)
    # Re-dump through json to guarantee stable 2-space formatting.
    path.write_text(json.dumps(json.loads(payload), indent=2) + "\n", encoding="utf-8")
    return path
