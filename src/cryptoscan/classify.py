"""Normalize raw detections into a common CryptoAsset model.

Two inputs feed in:
  * source findings from Semgrep (scanner.Finding)
  * dependency findings from manifests (deps.DependencyFinding)

We also try to recover a key size from the matched source line, and read the
real source text (Semgrep redacts the snippet to "requires login" when run
unauthenticated, so we read the file ourselves).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .deps import DependencyFinding
from .scanner import Finding

# Map common named elliptic curves to their field size in bits.
_CURVE_BITS = {
    "SECP192R1": 192, "SECP224R1": 224, "SECP256R1": 256, "SECP256K1": 256,
    "SECP384R1": 384, "SECP521R1": 521, "PRIME256V1": 256,
    "BRAINPOOLP256R1": 256, "BRAINPOOLP384R1": 384, "BRAINPOOLP512R1": 512,
    "ED25519": 256, "ED448": 448, "X25519": 256, "X448": 448,
}

_KEY_SIZE_RE = re.compile(r"key_size\s*=\s*(\d+)")
_GENERATE_POS_RE = re.compile(r"\.generate\(\s*(\d{3,5})")  # e.g. RSA.generate(2048)
_NEWKEYS_RE = re.compile(r"newkeys\(\s*(\d{3,5})")


@dataclass
class CryptoAsset:
    """A single cryptographic asset, normalized for CBOM + reporting."""

    algorithm: str
    primitive: str
    family: str
    quantum_vulnerable: bool
    reason: str
    library: str
    detection: str  # "source" | "dependency"
    file: str = ""
    line: int = 0
    code: str = ""
    key_size: Optional[int] = None
    rule_id: str = ""
    package: str = ""
    version: str = ""
    # filled in by severity.py
    severity: str = ""
    severity_score: int = 0
    severity_reason: str = ""
    extra: dict = field(default_factory=dict)


def _read_source_line(root: Path, rel_path: str, line: int) -> str:
    """Return the trimmed source text at ``line`` (1-based), or empty string."""
    if line <= 0:
        return ""
    for candidate in (Path(rel_path), root / rel_path):
        try:
            if candidate.is_file():
                lines = candidate.read_text(
                    encoding="utf-8", errors="replace"
                ).splitlines()
                if 0 < line <= len(lines):
                    return lines[line - 1].strip()
        except OSError:
            continue
    return ""


def _extract_key_size(code: str) -> Optional[int]:
    """Best-effort key-size recovery from a source line."""
    if not code:
        return None
    for rx in (_KEY_SIZE_RE, _GENERATE_POS_RE, _NEWKEYS_RE):
        m = rx.search(code)
        if m:
            return int(m.group(1))
    upper = code.upper()
    for curve, bits in _CURVE_BITS.items():
        if curve in upper:
            return bits
    return None


def classify_source(findings: list[Finding], root: Path) -> list[CryptoAsset]:
    """Turn Semgrep findings into CryptoAssets."""
    assets: list[CryptoAsset] = []
    for f in findings:
        code = f.code
        if not code or code.lower() == "requires login":
            code = _read_source_line(root, f.path, f.line)
        assets.append(
            CryptoAsset(
                algorithm=f.algorithm,
                primitive=f.primitive,
                family=f.family,
                quantum_vulnerable=f.quantum_vulnerable,
                reason=f.reason,
                library=f.library,
                detection="source",
                file=f.path,
                line=f.line,
                code=code,
                key_size=_extract_key_size(code),
                rule_id=f.rule_id,
            )
        )
    return assets


def classify_dependencies(deps: list[DependencyFinding]) -> list[CryptoAsset]:
    """Turn dependency findings into (lower-confidence) CryptoAssets."""
    assets: list[CryptoAsset] = []
    for d in deps:
        fams = ", ".join(d.families)
        assets.append(
            CryptoAsset(
                algorithm=d.package,
                primitive="library",
                family="dependency",
                quantum_vulnerable=True,
                reason=(
                    f"Declared dependency '{d.package}' can provide "
                    f"quantum-vulnerable primitives ({fams})."
                ),
                library=d.package,
                detection="dependency",
                file=d.manifest,
                line=d.line,
                package=d.package,
                version=d.version,
                extra={"families": d.families},
            )
        )
    return assets
