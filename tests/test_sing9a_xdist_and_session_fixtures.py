"""Behavioral tests for xdist configuration, SLH-DSA session fixtures, and repo invariants."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

import pytest

from smartscript_depot.verification import pqc_slh_dsa

_REPO_ROOT = Path(__file__).resolve().parents[1]


def _has_option_pair(addopts: list[str], flag: str, value: str) -> bool:
    return any(
        addopts[idx] == flag and addopts[idx + 1] == value
        for idx in range(len(addopts) - 1)
    )


def test_pyproject_xdist_and_pure_stdlib_dependencies() -> None:
    pyproject_data = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert pyproject_data["project"]["dependencies"] == []

    dev_deps = pyproject_data["project"]["optional-dependencies"]["dev"]
    assert any(dep.startswith("pytest-xdist") for dep in dev_deps)

    addopts = pyproject_data["tool"]["pytest"]["ini_options"]["addopts"]
    assert _has_option_pair(addopts, "-n", "auto")
    assert _has_option_pair(addopts, "--dist", "loadfile")


@pytest.mark.parametrize(
    ("fixture_name", "alg"),
    [
        ("slh_dsa_keypair", "slh-dsa-shake-256f"),
        ("slh_dsa_shake_256f_keypair", "slh-dsa-shake-256f"),
        ("slh_dsa_sha2_256f_keypair", "slh-dsa-sha2-256f"),
        ("slh_dsa_shake_256s_keypair", "slh-dsa-shake-256s"),
    ],
)
def test_session_slh_dsa_fixtures_sign_verify_and_fail_closed(
    request: pytest.FixtureRequest,
    fixture_name: str,
    alg: str,
) -> None:
    pk, sk = request.getfixturevalue(fixture_name)
    message = f"sing9a-verify-{fixture_name}".encode()
    signature = pqc_slh_dsa.sign(sk, message, alg=alg, deterministic=True)

    assert pqc_slh_dsa.verify(pk, message, signature, alg=alg) is True
    assert pqc_slh_dsa.verify(pk, message + b"!", signature, alg=alg) is False

    tampered = bytearray(signature)
    tampered[0] ^= 0x01
    assert pqc_slh_dsa.verify(pk, message, bytes(tampered), alg=alg) is False


def test_default_fixture_matches_shake_256f(
    slh_dsa_keypair: tuple[bytes, bytes],
    slh_dsa_shake_256f_keypair: tuple[bytes, bytes],
) -> None:
    assert slh_dsa_keypair == slh_dsa_shake_256f_keypair


def test_generate_keypair_memoization_and_randomized_passthrough() -> None:
    sk_seed = bytes([0xA1]) * 32
    sk_prf = bytes([0xA2]) * 32
    pk_seed = bytes([0xA3]) * 32

    kp_a = pqc_slh_dsa.generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=sk_seed,
        sk_prf=sk_prf,
        pk_seed=pk_seed,
    )
    kp_b = pqc_slh_dsa.generate_keypair(
        "  SLH-DSA-SHAKE-256F  ",
        sk_seed=sk_seed,
        sk_prf=sk_prf,
        pk_seed=pk_seed,
    )
    assert kp_a == kp_b

    rand_a = pqc_slh_dsa.generate_keypair("slh-dsa-shake-256f")
    rand_b = pqc_slh_dsa.generate_keypair("slh-dsa-shake-256f")
    assert rand_a != rand_b

    with pytest.raises(ValueError, match="32 bytes"):
        pqc_slh_dsa.generate_keypair(
            "slh-dsa-shake-256f",
            sk_seed=b"short",
            sk_prf=sk_prf,
            pk_seed=pk_seed,
        )


def test_repo_governance_invariants() -> None:
    do_router = _REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    assert do_router.is_file()
    assert len(do_router.read_text(encoding="utf-8").splitlines()) <= 250

    forbidden = "fractal" + "pus"
    src_root = _REPO_ROOT / "src" / "smartscript_depot"
    offenders: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(alias.name == forbidden or alias.name.startswith(f"{forbidden}.") for alias in node.names):
                    offenders.append(str(py_file.relative_to(_REPO_ROOT)))
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (node.module == forbidden or node.module.startswith(f"{forbidden}."))
            ):
                offenders.append(str(py_file.relative_to(_REPO_ROOT)))
    assert offenders == []
