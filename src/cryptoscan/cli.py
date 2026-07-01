"""cryptoscan command-line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .cbom import write_cbom
from .classify import CryptoAsset, classify_dependencies, classify_source
from .deps import scan_dependencies
from .report import write_report
from .scanner import SemgrepError, SemgrepNotFound, scan
from .severity import LEVELS, score_all

_FAIL_ORDER = {lvl: i for i, lvl in enumerate(LEVELS)}


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cryptohound",
        description="Find quantum-vulnerable cryptography in a repository and "
                    "emit a CycloneDX CBOM plus a human-readable report.",
    )
    p.add_argument("path", type=Path, help="Path to the repository or file to scan.")
    p.add_argument("-o", "--output-dir", type=Path, default=Path("."),
                   help="Directory to write cbom.json / report.md into (default: cwd).")
    p.add_argument("-f", "--format", choices=["json", "md", "both"], default="both",
                   help="Which artifacts to write (default: both).")
    p.add_argument("--fail-on-severity", choices=LEVELS, default=None,
                   help="Exit non-zero if any finding is at or above this severity "
                        "(useful in CI).")
    p.add_argument("--include-deps", action="store_true",
                   help="Also report known crypto libraries found in dependency "
                        "manifests (requirements*.txt, pyproject.toml). Off by "
                        "default to keep false positives low: a library being "
                        "installed does not mean vulnerable crypto is used.")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="Suppress the console summary.")
    p.add_argument("--version", action="version", version=f"cryptoscan {__version__}")
    return p


def run_scan(path: Path, include_deps: bool = False) -> list[CryptoAsset]:
    """Run the full pipeline and return scored assets.

    The dependency manifest is always parsed (cheaply) so we can note when a
    source finding flows through a third-party crypto library — that is a
    severity signal, not a standalone finding. The lower-confidence
    "this library is installed" findings are only emitted when ``include_deps``
    is set, to keep false positives low.
    """
    findings = scan(path)
    assets = classify_source(findings, path if path.is_dir() else path.parent)

    deps = scan_dependencies(path)
    third_party = {d.package for d in deps}
    if include_deps:
        assets += classify_dependencies(deps)

    return score_all(assets, third_party)


def _print_summary(assets: list[CryptoAsset]) -> None:
    if not assets:
        print("No quantum-vulnerable cryptography detected.")
        return
    print(f"Found {len(assets)} quantum-vulnerable crypto asset(s):\n")
    for a in assets:
        loc = a.file if a.line <= 0 else f"{a.file}:{a.line}"
        print(f"  [{a.severity:>8}] {a.algorithm:<16} {loc}")
        print(f"             {a.severity_reason}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if not args.path.exists():
        print(f"error: path does not exist: {args.path}", file=sys.stderr)
        return 2

    try:
        assets = run_scan(args.path, include_deps=args.include_deps)
    except SemgrepNotFound as e:
        print(f"error: {e}", file=sys.stderr)
        return 3
    except SemgrepError as e:
        print(f"error: {e}", file=sys.stderr)
        return 4

    args.output_dir.mkdir(parents=True, exist_ok=True)
    target = str(args.path)
    written: list[Path] = []
    if args.format in ("json", "both"):
        written.append(write_cbom(assets, target, args.output_dir / "cbom.json"))
    if args.format in ("md", "both"):
        written.append(write_report(assets, target, args.output_dir / "report.md"))

    if not args.quiet:
        _print_summary(assets)
        print()
        for w in written:
            print(f"  wrote {w}")

    # CI gating.
    if args.fail_on_severity:
        threshold = _FAIL_ORDER[args.fail_on_severity]
        worst = max((_FAIL_ORDER[a.severity] for a in assets), default=-1)
        if worst >= threshold:
            if not args.quiet:
                print(f"\nfail-on-severity: findings at or above "
                      f"'{args.fail_on_severity}' present.", file=sys.stderr)
            return 1

    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
