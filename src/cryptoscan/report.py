"""Human-readable Markdown report generator."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .classify import CryptoAsset
from .severity import LEVELS

# Short, actionable guidance per algorithm family. Discovery tool: we point at
# the migration target, we do not perform the migration.
_NEXT_STEPS = {
    "rsa": "Plan migration to a NIST PQC signature/KEM (ML-DSA / ML-KEM, "
           "FIPS 204/203). Inventory where RSA keys are issued, stored, and trusted.",
    "dsa": "DSA is deprecated; move to ML-DSA (FIPS 204). Note: many platforms "
           "have already removed DSA support.",
    "ecdsa": "Migrate signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). "
             "Track every relying party that pins the public key.",
    "eddsa": "Ed25519/Ed448 are quantum-vulnerable; plan migration to ML-DSA "
             "(FIPS 204). Consider hybrid signatures during transition.",
    "dh": "Replace finite-field DH key exchange with ML-KEM (FIPS 203), "
          "ideally in a hybrid (classical + PQC) construction first.",
    "ecdh": "Replace ECDH with ML-KEM (FIPS 203). Prioritize: captured traffic "
            "is exposed to harvest-now-decrypt-later.",
    "elgamal": "ElGamal is rarely needed; migrate to ML-KEM (FIPS 203) for "
               "key encapsulation or remove if unused.",
    "jwt": "Re-issue tokens with PQC-capable signing once your JWT library "
           "supports it; in the interim shorten token lifetimes. RS*/PS*/ES*/"
           "EdDSA all rely on broken assumptions.",
    "dependency": "A dependency can provide classical asymmetric crypto. Confirm "
                  "whether it is actually used for key material you must protect.",
    "unknown": "An asymmetric private key is loaded here; the exact algorithm is "
               "resolved at runtime. Identify the key type (RSA/DSA/EC/Ed) and map "
               "it to the relevant NIST PQC standard (ML-KEM / ML-DSA).",
}

_SEV_EMOJI = {
    "critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪",
}


def _severity_counts(assets: list[CryptoAsset]) -> Counter:
    return Counter(a.severity for a in assets)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def build_report(assets: list[CryptoAsset], target: str) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = _severity_counts(assets)
    source = [a for a in assets if a.detection == "source"]
    deps = [a for a in assets if a.detection == "dependency"]

    lines: list[str] = []
    lines.append("# Cryptographic Discovery Report")
    lines.append("")
    lines.append(f"- **Target:** `{target}`")
    lines.append(f"- **Generated:** {now}")
    lines.append(f"- **Tool:** cryptoscan {__version__}")
    lines.append(f"- **Total findings:** {len(assets)} "
                 f"({len(source)} in source, {len(deps)} from dependencies)")
    lines.append("")

    # Severity summary line.
    summary = "  ".join(
        f"{_SEV_EMOJI[l]} {l}: {counts.get(l, 0)}"
        for l in reversed(LEVELS) if counts.get(l, 0)
    )
    lines.append(f"**Severity breakdown:** {summary or 'none'}")
    lines.append("")
    lines.append("> cryptoscan finds and ranks quantum-vulnerable cryptography. "
                 "It does **not** fix it. Severity reflects observable signals "
                 "(primitive, key size, where it lives), not your data sensitivity "
                 "— treat it as a starting point for human triage.")
    lines.append("")

    # Findings table.
    lines.append("## Findings")
    lines.append("")
    if not assets:
        lines.append("No quantum-vulnerable cryptography detected. 🎉")
        lines.append("")
    else:
        lines.append("| # | Severity | Algorithm | Primitive | Key size | Location | Why |")
        lines.append("|---|----------|-----------|-----------|----------|----------|-----|")
        for i, a in enumerate(assets, start=1):
            loc = a.file if a.line <= 0 else f"{a.file}:{a.line}"
            ksize = str(a.key_size) if a.key_size else "—"
            lines.append(
                f"| {i} | {_SEV_EMOJI[a.severity]} {a.severity} "
                f"| {_md_escape(a.algorithm)} | {a.primitive} | {ksize} "
                f"| `{_md_escape(loc)}` | {_md_escape(a.severity_reason)} |"
            )
        lines.append("")

    # What to do next, grouped by family present.
    lines.append("## What to do next")
    lines.append("")
    families = []
    for a in assets:
        if a.family not in families:
            families.append(a.family)
    if not families:
        lines.append("Nothing to migrate based on this scan.")
        lines.append("")
    else:
        for fam in families:
            guidance = _NEXT_STEPS.get(fam, "Review usage and plan a PQC migration.")
            lines.append(f"### {fam.upper()}")
            lines.append("")
            lines.append(guidance)
            lines.append("")

    lines.append("---")
    lines.append("")
    lines.append("_Generated by cryptoscan. This finds problems; it does not fix them._")
    lines.append("")
    return "\n".join(lines)


def write_report(assets: list[CryptoAsset], target: str, path: Path) -> Path:
    path.write_text(build_report(assets, target), encoding="utf-8")
    return path
