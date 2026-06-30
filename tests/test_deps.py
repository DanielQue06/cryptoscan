"""Dependency-manifest parsing (pure Python, no semgrep needed)."""

from pathlib import Path

from cryptoscan.deps import scan_dependencies


def test_requirements_txt(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "cryptography==42.0.5\n"
        "PyJWT>=2.8\n"
        "requests==2.31.0\n"
        "# a comment\n"
        "pycryptodome\n"
    )
    found = {d.package: d for d in scan_dependencies(tmp_path)}
    assert "cryptography" in found
    assert "pyjwt" in found  # normalized lowercase
    assert "pycryptodome" in found
    assert "requests" not in found  # not a crypto lib


def test_version_extracted(tmp_path):
    (tmp_path / "requirements.txt").write_text("cryptography==42.0.5\n")
    d = scan_dependencies(tmp_path)[0]
    assert d.version == "42.0.5"


def test_pyproject_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        "[project]\n"
        'name = "x"\n'
        'dependencies = ["cryptography>=42", "click", "pyopenssl"]\n'
    )
    found = {d.package for d in scan_dependencies(tmp_path)}
    assert "cryptography" in found
    assert "pyopenssl" in found
    assert "click" not in found


def test_name_normalization(tmp_path):
    # Real-world casing/separators: PyJWT -> pyjwt, python_jose -> python-jose.
    (tmp_path / "requirements.txt").write_text("PyJWT==2.0\npython_jose==3.3\n")
    found = {d.package for d in scan_dependencies(tmp_path)}
    assert "pyjwt" in found
    assert "python-jose" in found


def test_no_manifest_no_findings(tmp_path):
    assert scan_dependencies(tmp_path) == []


def test_each_known_lib_maps_to_families(tmp_path):
    (tmp_path / "requirements.txt").write_text("ecdsa\npynacl\nauthlib\n")
    found = {d.package: d.families for d in scan_dependencies(tmp_path)}
    assert "ecdsa" in found["ecdsa"]
    assert found["pynacl"]
    assert found["authlib"]
