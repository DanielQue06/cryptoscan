"""Dependency-manifest scanning.

A second detection signal: even if source patterns miss a usage, the presence
of a known classical-crypto library in the dependency manifest is worth
recording in the CBOM. We map each known package to the quantum-vulnerable
algorithm families it can provide.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

# Known crypto-providing packages -> the vulnerable families they expose.
# Keep this conservative: only packages that genuinely provide classical
# asymmetric crypto. Pure-symmetric or hashing libs are intentionally absent.
KNOWN_CRYPTO_LIBS: dict[str, list[str]] = {
    "cryptography": ["rsa", "dsa", "ecdsa", "eddsa", "dh", "ecdh"],
    "pyopenssl": ["rsa", "dsa", "ecdsa"],
    "pycryptodome": ["rsa", "dsa", "ecdsa", "elgamal", "dh"],
    "pycryptodomex": ["rsa", "dsa", "ecdsa", "elgamal", "dh"],
    "pycrypto": ["rsa", "dsa", "elgamal"],
    "rsa": ["rsa"],
    "ecdsa": ["ecdsa"],
    "pyjwt": ["jwt"],
    "pynacl": ["eddsa", "ecdh"],
    "ed25519": ["eddsa"],
    "python-jose": ["rsa", "ecdsa", "jwt"],
    "jwcrypto": ["rsa", "ecdsa", "jwt"],
    "authlib": ["rsa", "ecdsa", "jwt"],
    "paramiko": ["rsa", "dsa", "ecdsa", "eddsa", "dh", "ecdh"],
}

_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9._-]+)")


@dataclass
class DependencyFinding:
    """A known crypto library found in a dependency manifest."""

    package: str
    version: str
    families: list[str]
    manifest: str
    line: int = 0
    direct: bool = True  # we only parse top-level manifests, so always direct here
    extra: dict = field(default_factory=dict)


def _normalize(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _parse_requirements(path: Path) -> list[tuple[str, str, int]]:
    """Return (package, version, line) tuples from a requirements.txt."""
    out: list[tuple[str, str, int]] = []
    for i, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_LINE.match(line)
        if not m:
            continue
        pkg = _normalize(m.group(1))
        ver = ""
        vm = re.search(r"[=<>!~]=?\s*([0-9][^\s,;]*)", line)
        if vm:
            ver = vm.group(1)
        out.append((pkg, ver, i))
    return out


def _parse_pyproject(path: Path) -> list[tuple[str, str, int]]:
    """Best-effort extraction of dependency names from a pyproject.toml."""
    out: list[tuple[str, str, int]] = []
    try:
        try:
            import tomllib  # py3.11+
        except ModuleNotFoundError:  # pragma: no cover
            import tomli as tomllib  # type: ignore
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return out

    candidates: list[str] = []
    proj = data.get("project", {})
    candidates += proj.get("dependencies", []) or []
    for group in (proj.get("optional-dependencies", {}) or {}).values():
        candidates += group or []
    # poetry style
    poetry = data.get("tool", {}).get("poetry", {})
    candidates += list((poetry.get("dependencies", {}) or {}).keys())

    for spec in candidates:
        m = _REQ_LINE.match(str(spec))
        if not m:
            continue
        pkg = _normalize(m.group(1))
        ver = ""
        vm = re.search(r"([0-9][^\s,;\"']*)", str(spec))
        if vm:
            ver = vm.group(1)
        out.append((pkg, ver, 0))
    return out


def scan_dependencies(root: Path) -> list[DependencyFinding]:
    """Find known crypto libraries declared in manifests under ``root``."""
    if root.is_file():
        root = root.parent

    findings: list[DependencyFinding] = []
    seen: set[str] = set()

    manifests: list[tuple[Path, list[tuple[str, str, int]]]] = []
    for req in root.rglob("requirements*.txt"):
        manifests.append((req, _parse_requirements(req)))
    for pyproj in root.rglob("pyproject.toml"):
        manifests.append((pyproj, _parse_pyproject(pyproj)))

    for manifest_path, entries in manifests:
        for pkg, ver, line in entries:
            if pkg not in KNOWN_CRYPTO_LIBS or pkg in seen:
                continue
            seen.add(pkg)
            findings.append(
                DependencyFinding(
                    package=pkg,
                    version=ver,
                    families=KNOWN_CRYPTO_LIBS[pkg],
                    manifest=str(manifest_path),
                    line=line,
                )
            )
    return findings
