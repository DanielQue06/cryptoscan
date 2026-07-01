# Publishing cryptoscan to PyPI

The package already builds cleanly and passes `twine check`. The name
`cryptoscan` is available on PyPI as of this writing. This is the full path from
"works on my machine" to `pip install cryptoscan`.

## One-time setup

1. **Create a PyPI account** at https://pypi.org/account/register/.
2. **Turn on 2FA** (PyPI requires it for uploads): Account settings → Two factor
   authentication → set up with an authenticator app.
3. **Create an API token**: Account settings → API tokens → "Add API token".
   - Scope: "Entire account" for the first upload (you can switch to a
     project-scoped token after the project exists).
   - Copy the token (starts with `pypi-`). You only see it once.

## Publish (from your Mac)

```bash
cd ~/"Quantum crypt scanner"
source .venv/bin/activate

pip install build twine          # one-time

# Build fresh artifacts into dist/
python -m build

# Sanity check
twine check dist/*

# Upload. Username is literally __token__; password is your pypi-... token.
twine upload dist/*
```

When prompted:
- Username: `__token__`
- Password: paste your `pypi-...` token

That's it. Within a minute or two:

```bash
pip install cryptoscan
```

works for anyone, anywhere.

## Before the first upload — bump checklist

- [ ] Version in `pyproject.toml` is correct (`0.1.0`). PyPI will not let you
      re-upload the same version, so bump it for any change.
- [ ] `[project.urls]` point at your real GitHub repo (not the `your-org`
      placeholder).
- [ ] README renders (it's used as the PyPI project description; `twine check`
      verifies this).

## Optional: test it first on TestPyPI

If you want a dry run that doesn't touch the real index:

```bash
twine upload --repository testpypi dist/*
pip install --index-url https://test.pypi.org/simple/ cryptoscan
```

(Requires a separate account at https://test.pypi.org.)

## Nicer long-term: Trusted Publishing (no tokens)

Once the GitHub repo exists, PyPI can publish automatically from a GitHub Actions
release with no API token to store or rotate. It's the more secure setup. Ask me
to add the workflow and I'll wire it up.

## Note on the runtime dependency

cryptoscan depends on Semgrep, which is declared in `pyproject.toml`, so
`pip install cryptoscan` pulls it in automatically. If a user hits
`ModuleNotFoundError: pkg_resources`, they need `pip install "setuptools<81"` —
this is documented in the README troubleshooting section.
