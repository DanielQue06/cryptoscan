# cryptoscan — project recap

## What it is

`cryptoscan` is an open-source CLI that scans a Python codebase and finds every
use of cryptography a future quantum computer could break (RSA, DSA, ECDSA,
EdDSA, Diffie-Hellman/ECDH, ElGamal, and asymmetric JWTs). It emits two
artifacts: a **CycloneDX 1.6 CBOM** (`cbom.json`, the machine-readable
cryptographic bill of materials) and a **human-readable report** (`report.md`)
that ranks findings by severity and gives per-family "what to do next" guidance.

It is the discovery layer of post-quantum migration: **it finds problems, it does
not fix them.** No code changes, no key management, no migration.

## How it works

- **Detection engine:** Semgrep. Crypto-detection logic lives as a rule pack in
  `src/cryptoscan/rules/` (one file per library/family), so contributors can add
  coverage without touching Python. cryptoscan shells out to Semgrep and
  post-processes the JSON.
- **Two signals:** source-code patterns (high confidence) plus an optional
  dependency-manifest scan (`--include-deps`, off by default to keep noise down).
- **Precision by design:** every rule is *fully qualified*, so Semgrep's import
  resolution only matches real crypto-library calls — a local variable named
  `rsa` or a generic `generate_key()` is never flagged.
- **Explainable severity:** ranked from signals the tool can actually see
  (primitive type, key size, first-party vs dependency, third-party touch). It
  emits the reason alongside the level and does not pretend to know your data
  sensitivity.

## What was built

- Installable CLI (`cryptoscan`) with `--output-dir`, `--format json|md|both`,
  `--fail-on-severity` (CI gating), `--include-deps`, `--quiet`.
- Semgrep rule pack covering: `cryptography`, pycryptodome/PyCrypto (keygen +
  `pkcs1_15`/`pss`/`DSS` signatures), the `rsa` and `ecdsa` libs, PyNaCl,
  pyOpenSSL, paramiko key classes, PyJWT / python-jose / Authlib JWTs, and
  asymmetric private-key loaders.
- CycloneDX 1.6 CBOM generator (validated against the real schema) and a
  Markdown report generator.
- ~100 tests: per-library detection, false-positive guards, CLI behavior,
  dependency parsing, severity logic, CBOM validity, and a benchmark gate.
- A labeled benchmark (`benchmark/`) plus an evaluation writeup
  (`EVALUATION.md`), and a clean MIT-licensed README.

## How good it is (measured, not asserted)

| Measurement | Result |
|-------------|--------|
| Labeled benchmark — detection recall | **100%** (29/29) |
| Labeled benchmark — precision | **100%** (0/16 negatives flagged) |
| Labeled benchmark — family accuracy | **100%** |
| Real-repo corpus (107 repositories) | **0 false positives**, 151 genuine findings |

Recall started at **72.4%** before library coverage was expanded; adding
paramiko, pycryptodome signatures, python-jose, Authlib, and key loaders raised
it to 100% on the benchmark with no loss of precision, and the same rules found
*more* real usage on the 107-repo corpus while still flagging nothing in
crypto-light projects (Flask, FastAPI, NumPy, SciPy, etc.).

Two real misses were found by testing and fixed: pyOpenSSL key generation, and
JWT algorithms passed positionally (`jwt.encode(payload, key, "RS256")`).

## Honest limitations

- **Static, rule-based.** It catches the specific APIs of the libraries it knows.
  Crypto reached through custom/C-binding libraries (e.g. Electrum's
  `electrum_ecc`), dynamic dispatch, or config strings can be missed.
- **Recall is bounded by the rule set**, not provably complete. The benchmark
  number is honest but its author also wrote the rules — the real-repo corpus is
  the independent check.
- **Python only**, by design for v1.
- Findings can appear in test code (real calls, but you may only care about
  production paths).

## How to run it

```bash
cd ~/"Quantum crypt scanner"
source .venv/bin/activate          # activate the environment each new terminal

cryptoscan tests/fixtures/sample_repo        # scan the bundled sample
cryptoscan ~/path/to/project -o scan-output  # scan a real project
open scan-output/report.md

pytest -n auto                      # run the test suite
python benchmark/run_benchmark.py   # see the precision/recall numbers
cryptoscan ~/path/to/project --fail-on-severity high ; echo "exit: $?"   # CI gate
```

First Semgrep run is slow (~10–30s) while it initializes; later runs are fast.
If you hit `ModuleNotFoundError: pkg_resources`, run `pip install "setuptools<81"`.

## Natural next steps

- **Taint/dataflow rules** to catch crypto that flows through variables across
  lines (single-line patterns miss this).
- **Broaden the benchmark** so 100% becomes a harder, more meaningful bar.
- **More libraries** (e.g. `securesystemslib`, `python-gnupg`) and an opt-in
  `--exclude` glob to drop test-directory findings.
- Publish to PyPI and add a GitHub Actions workflow.
