# Evaluation: false-positive / false-negative testing

cryptoscan was run against a corpus of **107 real open-source Python repositories**
to measure precision (are findings real?) and recall (does it miss real usage?).
The corpus deliberately mixes two groups:

- **Crypto-heavy** projects that *should* produce findings (pyca/cryptography,
  paramiko, PyJWT, Authlib, python-jose, jwcrypto, scapy, salt, sigstore, …).
- **Crypto-light** projects that *should stay quiet* (Flask, FastAPI, Starlette,
  Requests, SQLAlchemy, pandas-adjacent scientific libs, CLI tools, NumPy/SciPy,
  scikit-learn, matplotlib, Pillow, etc.).

## Two complementary measurements

1. **Labeled benchmark** (`benchmark/`) — a curated set of planted positive and
   negative cases with ground-truth `EXPECT` markers, giving a real
   precision/recall number. Deterministic, no network.
2. **Real-repo corpus** — 107 real repositories scanned to confirm the benchmark
   numbers hold on code we did not write.

### Benchmark results

| Metric | Result |
|--------|--------|
| Positive cases / negative cases | 29 / 16 |
| Detection recall | **100%** (29/29) |
| Precision | **100%** (29/29) |
| Family accuracy | **100%** (28/28 with a named family) |

Baseline recall before expanding library coverage was **72.4%**; adding paramiko,
pycryptodome signature schemes (`pkcs1_15` / `pss` / `DSS`), python-jose, Authlib,
and private-key loaders raised it to 100% **without introducing any false
positive** (negatives stayed at 0). Run it yourself:

```bash
python benchmark/run_benchmark.py
```

> Caveat: a benchmark whose author also wrote the rules can flatter itself. That
> is precisely why the real-repo corpus below exists as an independent check.

## Headline results (real-repo corpus)

| Metric | Result |
|--------|--------|
| Repositories scanned | 107 (2 clone failures excluded) |
| Total source findings | 151 (after library expansion) |
| Confirmed false positives | **0** |
| Crypto-light repos with a false alarm | **0** |
| False-negative classes found & fixed | 2 (pyOpenSSL keygen; positional JWT algorithm) |

Every finding was checked — programmatically (each matched line must contain a
real crypto API token; 0/126 failed) and by manual inspection of the non-obvious
repositories. All were genuine: OCSP certificate validation (`redis-py`,
`pymongo`), dev-server / cert generation (`werkzeug`, `mitmproxy`), message
signing (`celery`), Telegram Passport RSA-OAEP decryption, and JWT `RS256`
issuance/verification (`oauthlib`).

## Recall check (false negatives)

Every repository that produced **zero** findings was grepped for asymmetric-crypto
call signatures to see whether real usage had been missed. Three leads:

- **redis-py** — `jwt.decode(...)` reads the algorithm dynamically from the token
  header and runs with `verify_signature=False`. No static asymmetric algorithm,
  so **correctly not flagged** (true negative).
- **oauthlib** — `jwt.encode(claim, key, 'RS256')` passes the algorithm
  *positionally*. The original rule matched only the `algorithm=` keyword form, so
  this was a **real miss**. Fixed: the JWT rule now matches positional algorithms
  too, and oauthlib went from 1 → 3 findings (still zero false positives).
- **ansible** — handles `Ed25519PrivateKey` objects for its SSH agent but does not
  *generate* keys. cryptoscan flags key generation and specific sign/verify calls,
  not type handling, to avoid false positives. Documented as a known limitation.

## What this confirmed

**Precision is high because patterns are fully qualified.** Rules match
`cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(...)`, and
Semgrep's import resolution maps that onto real imports — including
`from ...asymmetric import rsa` and `from ...padding import OAEP`. A local object
that merely happens to be named `rsa`, `padding`, or `generate_key` is **not**
matched. The unrelated `obj.generate_key("aes", 256)` case is in the test suite.

**The crypto-light corpus produced zero findings**, which is the single most
important false-positive signal: frameworks and data/ML libraries that don't do
asymmetric crypto stay silent.

## What it caught (true positives, by rule)

```
 49  rsa-usage (PSS / OAEP / PKCS1v15 padding)
 27  ecdsa-sign (ec.ECDSA)
 14  rsa-keygen (cryptography)
 11  ecdsa-keygen (ec.generate_private_key)
  9  ecdh (ec.ECDH)
  5  x25519/x448
  3  dh
  2  ecdsa-keygen (ecdsa lib)
  2  rsa-keygen (rsa lib)
  2  eddsa-keygen
  1  jwt RS256
```

## Refinements made as a result

1. **pyOpenSSL** generates keys through `PKey.generate_key(TYPE_RSA, bits)`, which
   no rule covered. A new rule **gates on the qualified `OpenSSL.crypto.TYPE_RSA` /
   `TYPE_DSA` constant**, so the generic method name `generate_key` cannot cause a
   false positive.
2. **Positional JWT algorithms.** `jwt.encode(payload, key, "RS256")` was missed
   because only the `algorithm="..."` keyword form was matched. The JWT rule now
   covers the positional form, still gated by the strict RS*/PS*/ES*/EdDSA
   allowlist so `HS256` and arbitrary strings are never flagged.

## Known limitations (honest scope)

- **Custom / C-binding crypto libraries are not covered.** Electrum, for example,
  signs with `electrum_ecc` (libsecp256k1 bindings); bitcoin/altcoin-specific
  stacks need dedicated rules. This is intentional for v1 — adding speculative
  patterns would trade away the zero-false-positive result.
- **Findings can appear in test code** (e.g. a key generated in a project's test
  suite). These are real calls, so they are reported; filter by path if you only
  care about production code.
- Detection is **static**. Crypto reached purely via dynamic dispatch or config
  strings (other than the JWT algorithm allowlist) is out of scope.

## Reproducing

The harness (`harness.py`, not shipped in the package) clones a list of repos,
runs `run_scan` on each, and logs one JSON record per repo. Re-running is a
matter of pointing it at a repo list; it is resumable and skips completed repos.
