"""Runs Semgrep over a target path using the bundled rule pack and returns findings."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RULES_DIR = Path(__file__).parent / "rules"


class SemgrepNotFound(RuntimeError):
    """Raised when the semgrep executable cannot be located."""


class SemgrepError(RuntimeError):
    """Raised when semgrep runs but fails."""


@dataclass
class Finding:
    """A single crypto usage detected in source code."""

    rule_id: str
    path: str
    line: int
    end_line: int
    message: str
    algorithm: str
    primitive: str
    quantum_vulnerable: bool
    reason: str
    library: str
    family: str
    code: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def find_semgrep() -> str:
    """Locate the semgrep executable, raising a helpful error if missing."""
    exe = shutil.which("semgrep")
    if exe:
        return exe
    raise SemgrepNotFound(
        "semgrep was not found on your PATH.\n"
        "cryptoscan uses Semgrep as its detection engine. Install it with:\n"
        "    pip install semgrep\n"
        "or see https://semgrep.dev/docs/getting-started/ for other options."
    )


def run_semgrep(target: Path, rules_dir: Path = RULES_DIR) -> dict[str, Any]:
    """Run semgrep against ``target`` with our rule pack and return parsed JSON."""
    exe = find_semgrep()
    cmd = [
        exe,
        "scan",
        "--config",
        str(rules_dir),
        "--json",
        "--quiet",
        "--metrics",
        "off",
        "--disable-version-check",
        "--no-git-ignore",
        str(target),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    # semgrep exit codes: 0 = no findings, 1 = findings found, >=2 = error.
    if proc.returncode >= 2:
        raise SemgrepError(
            f"semgrep failed (exit {proc.returncode}):\n{proc.stderr.strip()}"
        )
    if not proc.stdout.strip():
        raise SemgrepError(f"semgrep produced no output:\n{proc.stderr.strip()}")
    return json.loads(proc.stdout)


def parse_results(raw: dict[str, Any]) -> list[Finding]:
    """Convert raw semgrep JSON into a list of Finding objects."""
    findings: list[Finding] = []
    for r in raw.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        findings.append(
            Finding(
                rule_id=r.get("check_id", ""),
                path=r.get("path", ""),
                line=r.get("start", {}).get("line", 0),
                end_line=r.get("end", {}).get("line", 0),
                message=(extra.get("message") or "").strip(),
                algorithm=meta.get("algorithm", "unknown"),
                primitive=meta.get("primitive", "unknown"),
                quantum_vulnerable=bool(meta.get("quantum_vulnerable", False)),
                reason=meta.get("reason", ""),
                library=meta.get("library", "unknown"),
                family=meta.get("family", "unknown"),
                code=(extra.get("lines") or "").strip(),
                extra=meta,
            )
        )
    return findings


def scan(target: Path, rules_dir: Path = RULES_DIR) -> list[Finding]:
    """Scan ``target`` and return parsed findings."""
    raw = run_semgrep(target, rules_dir)
    return parse_results(raw)


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    for f in scan(Path(sys.argv[1])):
        print(f"{f.path}:{f.line}  {f.algorithm}  {f.reason}")
