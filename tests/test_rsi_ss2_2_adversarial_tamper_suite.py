"""Adversarial tamper test suite for RSI-SS2-2 (#438, Epic #436).

Exercises in-process CLI invocation (``smartscript_depot.bridge.cli.main``),
one dedicated real subprocess CLI smoke test (``python -m smartscript_depot.bridge.cli``),
and direct Python APIs (``verify_signature_gate``, ``verify_manifest_static``,
``seal_proof_certificate``, ``verify_proof_certificate``, ``verify_contribution``,
and ``PackRegistry(pqc_strict=True)``) using genuine FIPS 205 SLH-DSA cryptography.

Pure Python 3.11+ stdlib + pytest only. Zero mocks or stubs.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import cli as cli_mod
from smartscript_depot.core.registry import PackRegistry, PackTrustError
from smartscript_depot.security.verify_signature_gate import (
    strip_signature_claims,
    verify_signature_gate,
)
from smartscript_depot.verification import VerificationPolicy, verify_manifest_static
from smartscript_depot.verification.certificate import (
    seal_proof_certificate,
    verify_proof_certificate,
)
from smartscript_depot.verification.contribution_gate import (
    DEFAULT_TARGET_REPO,
    compute_pack_sha256,
    verify_contribution,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_PQC_ALG,
    canonicalize_pack_payload,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
_ZERO_SHA384 = "00" * 48
_FORGED_ALG = "SLH-DSA-SHA2-128s"
_FORGED_SIG_B64 = "QUFBQQ=="
_TEST_HMAC_KEY = "rsi-ss2-2-adversarial-hmac-key"


def _base_pack(
    pack_id: str = "local.adversarial.demo",
    *,
    command: str = "echo SAFE",
) -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "name": "adversarial-demo",
        "description": "Minimal valid pack for RSI-SS2-2 adversarial tamper tests.",
        "steps": [
            {
                "id": "step_cmd",
                "gear": "S0",
                "op": "const",
                "params": {"command": command},
            }
        ],
    }


def _write_json(path: Path, data: dict[str, Any]) -> Path:
    path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _write_public_key_json(path: Path, *, pk: bytes, key_id: str, alg: str = DEFAULT_PQC_ALG) -> Path:
    payload = {
        "schema_version": "pqc_key.v1",
        "key_id": key_id,
        "alg": alg,
        "public_key_b64": base64.b64encode(pk).decode("ascii"),
    }
    return _write_json(path, payload)


def _run_cli_inproc(args: list[str]) -> subprocess.CompletedProcess[str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    try:
        with (
            contextlib.redirect_stdout(stdout_buf),
            contextlib.redirect_stderr(stderr_buf),
        ):
            rc = cli_mod.main(args)
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) else (0 if code is None else 1)
    return subprocess.CompletedProcess(
        args=["smartscript_depot.bridge.cli", *args],
        returncode=int(rc),
        stdout=stdout_buf.getvalue(),
        stderr=stderr_buf.getvalue(),
    )


def _run_cli_subprocess(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{_SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(_SRC_DIR)
    )
    return subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.cli", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=str(_REPO_ROOT),
        check=False,
    )


def _run_cli_verify_json(args: list[str]) -> tuple[int, dict[str, Any]]:
    proc = _run_cli_inproc(["verify", *args, "--json"])
    payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, payload


def _flip_hex_nibble(hex_str: str) -> str:
    first = hex_str[0].lower()
    replacement = "1" if first == "0" else "0"
    return replacement + hex_str[1:]


def _flip_b64_bit(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def _make_consent(pack_path: Path, source_repo: str = "acme/adversarial-packs") -> dict[str, Any]:
    sha = compute_pack_sha256(pack_path)
    return {
        "source_repo_name": source_repo,
        "target_repo": DEFAULT_TARGET_REPO,
        "pack_sha256": sha,
        "consent_phrase": f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo} TO {DEFAULT_TARGET_REPO}",
    }


@pytest.fixture(scope="module")
def primary_keypair() -> tuple[bytes, bytes]:
    """Generate one genuine FIPS 205 SLH-DSA keypair shared across module tests."""
    return generate_keypair(
        DEFAULT_PQC_ALG,
        sk_seed=b"\x11" * 32,
        sk_prf=b"\x22" * 32,
        pk_seed=b"\x33" * 32,
    )


@pytest.fixture(scope="module")
def secondary_keypair() -> tuple[bytes, bytes]:
    """Generate a second distinct genuine FIPS 205 SLH-DSA keypair for key-swap attacks."""
    return generate_keypair(
        DEFAULT_PQC_ALG,
        sk_seed=b"\x44" * 32,
        sk_prf=b"\x55" * 32,
        pk_seed=b"\x66" * 32,
    )


# ---------------------------------------------------------------------------
# 1. Live @coto Forged SLH-DSA Pack Repro (CLI + Direct Gate + Cert + Contrib)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("placement", ["top_level", "nested_signature", "nested_metadata"])
def test_forged_coto_pack_fails_closed_across_cli_and_apis(
    tmp_path: Path,
    placement: str,
) -> None:
    pack = _base_pack(f"local.forged.{placement}", command="echo TAMPERED")
    forged_claims = {
        "alg": _FORGED_ALG,
        "sig_b64": _FORGED_SIG_B64,
        "sha384": _ZERO_SHA384,
    }
    if placement == "top_level":
        pack.update(forged_claims)
    elif placement == "nested_signature":
        pack["signature"] = forged_claims
    else:
        pack["metadata"] = dict(forged_claims)

    pack_path = _write_json(tmp_path / f"forged_{placement}.smartscript.json", pack)

    # In-process CLI --json (WITHOUT --require-signature or --pqc-strict)
    rc_json, out_json = _run_cli_verify_json([str(pack_path)])
    assert rc_json == 1
    assert out_json["ok"] is False
    assert out_json["static_policy_ok"] is True
    assert out_json["signature_verified"] is False
    assert isinstance(out_json["signature_reason"], str)
    assert len(out_json["signature_reason"]) > 0

    # In-process CLI human-readable (no --json)
    proc_human = _run_cli_inproc(["verify", str(pack_path)])
    assert proc_human.returncode == 1

    # Direct verify_signature_gate
    gate_res = verify_signature_gate(pack)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False
    assert gate_res.reason in {"DIGEST_MISMATCH", "UNSUPPORTED_SIGNATURE_ALG"}

    # Direct verify_manifest_static
    static_report = verify_manifest_static(pack, policy=VerificationPolicy())
    assert static_report.ok is False
    assert static_report.static_policy_ok is True
    assert static_report.signature_verified is False
    assert static_report.signature_reason

    # Direct seal_proof_certificate + verify_proof_certificate
    cert = seal_proof_certificate(
        manifest=pack,
        manifest_id=pack["id"],
        effect_result=static_report.effect_result,
        taint_result=static_report.taint_result,
        bounds_result=static_report.bounds_result,
        key=_TEST_HMAC_KEY,
    )
    assert cert.verified is False
    assert cert.verdict == "VIOLATION"
    assert cert.static_policy_ok is True
    assert cert.signature_verified is False
    assert verify_proof_certificate(cert, manifest=pack, key=_TEST_HMAC_KEY) is False

    # Direct verify_contribution
    test_file = tmp_path / f"test_{placement}.py"
    test_file.write_text("def test_behavior():\n    assert 2 + 2 == 4\n", encoding="utf-8")
    contrib_report = verify_contribution(
        pack_path,
        test_paths=[test_file],
        consent_data=_make_consent(pack_path),
    )
    assert contrib_report.ok is False
    assert contrib_report.signature_verified is False
    assert any(f.gate == "signature" for f in contrib_report.findings)

    # PackRegistry(pqc_strict=True) rejects forged pack
    strict_registry = PackRegistry(include_defaults=False, pqc_strict=True)
    with pytest.raises(PackTrustError):
        strict_registry.load_manifest(str(pack_path))


# ---------------------------------------------------------------------------
# 2. Zeroed / Mismatched / Malformed Digest Attacks (sha384 & sha256)
# ---------------------------------------------------------------------------


def test_zeroed_sha384_digest_without_signature_fails_closed(tmp_path: Path) -> None:
    pack = {**_base_pack("local.zero.digest"), "sha384": _ZERO_SHA384}
    pack_path = _write_json(tmp_path / "zero_digest.smartscript.json", pack)

    gate_res = verify_signature_gate(pack)
    assert gate_res.ok is False
    assert gate_res.digest_present is True
    assert gate_res.digest_verified is False
    assert gate_res.reason == "DIGEST_MISMATCH"

    rc, out = _run_cli_verify_json([str(pack_path)])
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False
    assert out["signature_reason"] == "DIGEST_MISMATCH"


@pytest.mark.parametrize(
    ("digest_field", "bad_value"),
    [
        ("sha384", "not-hex"),
        ("sha256", "deadbeef"),
    ],
)
def test_malformed_or_truncated_digest_fails_closed(
    tmp_path: Path,
    digest_field: str,
    bad_value: str,
) -> None:
    pack = {**_base_pack(f"local.bad.{digest_field}"), digest_field: bad_value}
    pack_path = _write_json(tmp_path / f"bad_{digest_field}.smartscript.json", pack)

    gate_res = verify_signature_gate(pack)
    assert gate_res.ok is False
    assert gate_res.digest_verified is False
    assert gate_res.reason == "INVALID_DIGEST_FORMAT"

    rc, out = _run_cli_verify_json([str(pack_path)])
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_reason"] == "INVALID_DIGEST_FORMAT"


def test_valid_sha384_then_one_byte_tampered_command_fails_closed(tmp_path: Path) -> None:
    pack = _base_pack("local.tampered.sha384", command="echo SAFE")
    unsigned_bytes = canonicalize_pack_payload(strip_signature_claims(pack))
    pack["sha384"] = hashlib.sha384(unsigned_bytes).hexdigest()

    # Positive check before mutation
    assert verify_signature_gate(pack).ok is True

    # Mutate 1 byte in command
    pack["steps"][0]["params"]["command"] = "echo SAFX"
    pack_path = _write_json(tmp_path / "tampered_sha384.smartscript.json", pack)

    gate_res = verify_signature_gate(pack)
    assert gate_res.ok is False
    assert gate_res.digest_verified is False
    assert gate_res.reason == "DIGEST_MISMATCH"

    rc, out = _run_cli_verify_json([str(pack_path)])
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_reason"] == "DIGEST_MISMATCH"


# ---------------------------------------------------------------------------
# 3. Bit-Flipped Valid FIPS 205 PackEnvelopeV2 Attacks (Detached & Embedded)
# ---------------------------------------------------------------------------


def test_bit_flipped_signature_b64_fails_closed(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = primary_keypair
    pack = _base_pack("local.bitflip.sig", command="echo SAFE")
    env = sign_pack_envelope(pack, secret_key=sk, key_id="key-primary", deterministic=True)

    flipped_env = env.to_dict()
    flipped_env["signature_b64"] = _flip_b64_bit(flipped_env["signature_b64"])

    # Direct API
    gate_res = verify_signature_gate(pack, envelope=flipped_env, public_key=pk)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False

    # Subprocess CLI (detached)
    pack_path = _write_json(tmp_path / "pack.smartscript.json", pack)
    env_path = _write_json(tmp_path / "pack.envelope.json", flipped_env)
    pk_path = _write_public_key_json(tmp_path / "primary.pk.json", pk=pk, key_id="key-primary")
    rc, out = _run_cli_verify_json(
        [str(pack_path), "--envelope", str(env_path), "--public-key", str(pk_path)]
    )
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False

    # Subprocess CLI (embedded)
    embedded_pack = {**pack, "pack_envelope_v2": flipped_env}
    embedded_path = _write_json(tmp_path / "embedded_flip.smartscript.json", embedded_pack)
    rc_emb, out_emb = _run_cli_verify_json(
        [str(embedded_path), "--public-key", str(pk_path)]
    )
    assert rc_emb == 1
    assert out_emb["ok"] is False
    assert out_emb["signature_verified"] is False


def test_bit_flipped_payload_digest_fails_closed(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = primary_keypair
    pack = _base_pack("local.bitflip.digest", command="echo SAFE")
    env = sign_pack_envelope(pack, secret_key=sk, key_id="key-primary", deterministic=True)

    flipped_env = env.to_dict()
    flipped_env["payload_digest"] = _flip_hex_nibble(flipped_env["payload_digest"])

    gate_res = verify_signature_gate(pack, envelope=flipped_env, public_key=pk)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False

    pack_path = _write_json(tmp_path / "pack.smartscript.json", pack)
    env_path = _write_json(tmp_path / "pack.envelope.json", flipped_env)
    pk_path = _write_public_key_json(tmp_path / "primary.pk.json", pk=pk, key_id="key-primary")
    rc, out = _run_cli_verify_json(
        [str(pack_path), "--envelope", str(env_path), "--public-key", str(pk_path)]
    )
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False


def test_mutated_payload_with_original_valid_envelope_fails_closed(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = primary_keypair
    safe_pack = _base_pack("local.payload.mutate", command="echo SAFE")
    env = sign_pack_envelope(safe_pack, secret_key=sk, key_id="key-primary", deterministic=True)

    tampered_pack = _base_pack("local.payload.mutate", command="echo TAMPERED")

    gate_res = verify_signature_gate(tampered_pack, envelope=env, public_key=pk)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False

    tampered_path = _write_json(tmp_path / "tampered.smartscript.json", tampered_pack)
    env_path = _write_json(tmp_path / "tampered.envelope.json", env.to_dict())
    pk_path = _write_public_key_json(tmp_path / "primary.pk.json", pk=pk, key_id="key-primary")
    rc, out = _run_cli_verify_json(
        [str(tampered_path), "--envelope", str(env_path), "--public-key", str(pk_path)]
    )
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False


def test_wrong_public_key_fails_closed(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
    secondary_keypair: tuple[bytes, bytes],
) -> None:
    _pk1, sk1 = primary_keypair
    pk2, _sk2 = secondary_keypair
    pack = _base_pack("local.wrong.pk", command="echo SAFE")
    env = sign_pack_envelope(pack, secret_key=sk1, key_id="key-primary", deterministic=True)

    gate_res = verify_signature_gate(pack, envelope=env, public_key=pk2)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False

    pack_path = _write_json(tmp_path / "pack.smartscript.json", pack)
    env_path = _write_json(tmp_path / "pack.envelope.json", env.to_dict())
    pk2_path = _write_public_key_json(tmp_path / "secondary.pk.json", pk=pk2, key_id="key-secondary")
    rc, out = _run_cli_verify_json(
        [str(pack_path), "--envelope", str(env_path), "--public-key", str(pk2_path)]
    )
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False


def test_embedded_valid_envelope_without_public_key_fails_closed(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
) -> None:
    _pk, sk = primary_keypair
    pack = _base_pack("local.embedded.nopk", command="echo SAFE")
    env = sign_pack_envelope(pack, secret_key=sk, key_id="key-primary", deterministic=True)
    embedded_pack = {**pack, "pack_envelope_v2": env.to_dict()}

    gate_res = verify_signature_gate(embedded_pack)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False
    assert gate_res.reason == "MISSING_PUBLIC_KEY"

    embedded_path = _write_json(tmp_path / "embedded_nopk.smartscript.json", embedded_pack)
    rc, out = _run_cli_verify_json([str(embedded_path)])
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False
    assert out["signature_reason"] == "MISSING_PUBLIC_KEY"


def test_downgraded_alg_to_ed25519_fails_closed(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = primary_keypair
    pack = _base_pack("local.downgrade.ed25519", command="echo SAFE")
    env = sign_pack_envelope(pack, secret_key=sk, key_id="key-primary", deterministic=True)
    downgraded_env = env.to_dict()
    downgraded_env["alg"] = "ed25519"

    gate_res = verify_signature_gate(pack, envelope=downgraded_env, public_key=pk)
    assert gate_res.ok is False
    assert gate_res.signature_verified is False
    assert gate_res.reason == "DEPRECATED_ALG_BLOCKED"

    pack_path = _write_json(tmp_path / "pack.smartscript.json", pack)
    env_path = _write_json(tmp_path / "pack.envelope.json", downgraded_env)
    pk_path = _write_public_key_json(tmp_path / "primary.pk.json", pk=pk, key_id="key-primary")
    rc, out = _run_cli_verify_json(
        [str(pack_path), "--envelope", str(env_path), "--public-key", str(pk_path)]
    )
    assert rc == 1
    assert out["ok"] is False
    assert out["signature_verified"] is False
    assert out["signature_reason"] == "DEPRECATED_ALG_BLOCKED"


# ---------------------------------------------------------------------------
# 4. Unsigned Pack Semantics & --require-signature Fail-Closed Policy
# ---------------------------------------------------------------------------


def test_unsigned_pack_default_and_require_signature_policy(tmp_path: Path) -> None:
    pack = _base_pack("local.unsigned.clean", command="echo SAFE")
    pack_path = _write_json(tmp_path / "unsigned.smartscript.json", pack)

    # Default subprocess verify (no --require-signature)
    rc_default, out_default = _run_cli_verify_json([str(pack_path)])
    assert rc_default == 0
    assert out_default["ok"] is True
    assert out_default["static_policy_ok"] is True
    assert out_default["signature_verified"] is False
    assert out_default["signature_reason"] == "UNSIGNED_PACK"

    # Subprocess verify --require-signature
    rc_req, out_req = _run_cli_verify_json(["--require-signature", str(pack_path)])
    assert rc_req == 1
    assert out_req["ok"] is False
    assert out_req["signature_verified"] is False
    assert out_req["signature_reason"] == "SIGNATURE_REQUIRED_MISSING"

    # Direct Python API (verify_signature_gate & verify_manifest_static)
    gate_req = verify_signature_gate(pack, require_signature=True)
    assert gate_req.ok is False
    assert gate_req.signature_verified is False
    assert gate_req.reason == "SIGNATURE_REQUIRED_MISSING"

    static_req = verify_manifest_static(pack, policy=VerificationPolicy(require_signature=True))
    assert static_req.ok is False
    assert static_req.signature_verified is False
    assert static_req.signature_reason == "SIGNATURE_REQUIRED_MISSING"

    # Direct verify_contribution with require_signature=True
    test_file = tmp_path / "test_unsigned.py"
    test_file.write_text("def test_real():\n    assert 'safe'.upper() == 'SAFE'\n", encoding="utf-8")
    contrib_req = verify_contribution(
        pack_path,
        test_paths=[test_file],
        consent_data=_make_consent(pack_path),
        require_signature=True,
    )
    assert contrib_req.ok is False
    assert contrib_req.signature_verified is False
    assert contrib_req.signature_reason == "SIGNATURE_REQUIRED_MISSING"


# ---------------------------------------------------------------------------
# 5. Valid Genuine FIPS 205 Signed Pack (Positive Control — End-to-End)
# ---------------------------------------------------------------------------


def test_valid_fips205_signed_pack_end_to_end_positive_control(
    tmp_path: Path,
    primary_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = primary_keypair
    pack = _base_pack("local.signed.valid", command="echo SAFE")
    pack_path = _write_json(tmp_path / "valid.smartscript.json", pack)
    pk_path = _write_public_key_json(tmp_path / "primary.pk.json", pk=pk, key_id="key-primary")

    # 1. Detached --envelope + --public-key + --require-signature
    detached_env = sign_pack_envelope(
        pack_path.read_bytes(), secret_key=sk, key_id="key-primary", deterministic=True
    )
    env_path = _write_json(tmp_path / "valid.smartscript.json.envelope.json", detached_env.to_dict())
    rc_det, out_det = _run_cli_verify_json(
        [
            str(pack_path),
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--require-signature",
        ]
    )
    assert rc_det == 0
    assert out_det["ok"] is True
    assert out_det["static_policy_ok"] is True
    assert out_det["signature_verified"] is True
    assert out_det["signature_reason"] is None

    # 2. Embedded pack_envelope_v2 + --public-key + --require-signature
    embedded_env = sign_pack_envelope(
        pack, secret_key=sk, key_id="key-primary", deterministic=True
    )
    embedded_pack = {**pack, "pack_envelope_v2": embedded_env.to_dict()}
    embedded_path = _write_json(tmp_path / "embedded_valid.smartscript.json", embedded_pack)
    rc_emb, out_emb = _run_cli_verify_json(
        [
            str(embedded_path),
            "--public-key",
            str(pk_path),
            "--require-signature",
        ]
    )
    assert rc_emb == 0
    assert out_emb["ok"] is True
    assert out_emb["static_policy_ok"] is True
    assert out_emb["signature_verified"] is True
    assert out_emb["signature_reason"] is None

    # 3. Direct verify_contribution with require_signature=True
    test_file = tmp_path / "test_valid_signed.py"
    test_file.write_text("def test_valid():\n    assert len([1, 2, 3]) == 3\n", encoding="utf-8")
    contrib_ok = verify_contribution(
        pack_path,
        test_paths=[test_file],
        consent_data=_make_consent(pack_path),
        require_signature=True,
        public_key=pk,
        envelope_data=detached_env.to_dict(),
    )
    assert contrib_ok.ok is True
    assert contrib_ok.static_policy_ok is True
    assert contrib_ok.signature_verified is True
    assert contrib_ok.signature_reason is None

    # 4. Direct verify_proof_certificate: valid signed manifest -> True; tampered -> False
    static_ok = verify_manifest_static(
        pack,
        policy=VerificationPolicy(
            require_signature=True,
            public_key=pk,
            envelope=embedded_env.to_dict(),
        ),
    )
    assert static_ok.ok is True
    cert = seal_proof_certificate(
        manifest=pack,
        manifest_id=pack["id"],
        effect_result=static_ok.effect_result,
        taint_result=static_ok.taint_result,
        bounds_result=static_ok.bounds_result,
        key=_TEST_HMAC_KEY,
        require_signature=True,
        signature_public_key=pk,
        signature_envelope=embedded_env,
    )
    assert cert.verified is True
    assert cert.signature_verified is True
    assert (
        verify_proof_certificate(
            cert,
            manifest=pack,
            key=_TEST_HMAC_KEY,
            require_signature=True,
            signature_public_key=pk,
            signature_envelope=embedded_env,
        )
        is True
    )
    tampered_pack = _base_pack("local.signed.valid", command="echo TAMPERED")
    assert (
        verify_proof_certificate(
            cert,
            manifest=tampered_pack,
            key=_TEST_HMAC_KEY,
            require_signature=True,
            signature_public_key=pk,
            signature_envelope=embedded_env,
        )
        is False
    )

    # 5. PackRegistry(pqc_strict=True) loads validly signed pack with trusted key
    strict_registry = PackRegistry(
        include_defaults=False,
        pqc_strict=True,
        trusted_keys={"key-primary": pk},
    )
    loaded = strict_registry.load_manifest(str(pack_path))
    assert loaded.id == "local.signed.valid"


# ---------------------------------------------------------------------------
# 6. Real Subprocess CLI Smoke Test (Fail-Closed End-to-End)
# ---------------------------------------------------------------------------


def test_forged_pack_subprocess_smoke_fails_closed(tmp_path: Path) -> None:
    """Dedicated real subprocess smoke test proving CLI fails closed on forged pack."""
    pack = _base_pack("local.forged.subprocess_smoke", command="echo TAMPERED")
    pack.update(
        {
            "alg": _FORGED_ALG,
            "sig_b64": _FORGED_SIG_B64,
            "sha384": _ZERO_SHA384,
        }
    )
    pack_path = _write_json(tmp_path / "forged_smoke.smartscript.json", pack)

    proc = _run_cli_subprocess(["verify", str(pack_path), "--json"])
    assert proc.returncode == 1
    payload = json.loads(proc.stdout)
    assert payload["ok"] is False
    assert payload["static_policy_ok"] is True
    assert payload["signature_verified"] is False
    assert isinstance(payload["signature_reason"], str)
    assert payload["signature_reason"]
