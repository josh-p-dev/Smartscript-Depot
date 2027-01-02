"""Adversarial behavioral tests for SING-1B (#441): fail-closed --pqc-strict in CLIs.

Verifies real (non-mock) FIPS 205 SLH-DSA PQC strict enforcement across:
1. ``smartscript_depot.bridge.cli`` (``depot run --pqc-strict``)
2. ``smartscript_depot.bridge.compose_cli`` (``compose --pqc-strict``)
3. ``smartscript_depot.bridge.dev_check_cli`` (``dev-check --strict-pqc``)
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.bridge.compose_cli import main as compose_main
from smartscript_depot.bridge.dev_check_cli import main as dev_check_main
from smartscript_depot.verification.pqc_envelope import compute_payload_digest
from smartscript_depot.verification.pqc_key_rotation import (
    rotate_signing_epoch,
    sign_pack_file,
)


def _write_minimal_pack(pack_dir: Path, name: str = "demo_pack") -> Path:
    pack_dir.mkdir(parents=True, exist_ok=True)
    pack_path = pack_dir / f"{name}.smartscript.json"
    manifest = {
        "schema_version": "smartscript.v2.1",
        "id": f"local.{name}",
        "uri": f"depot://local/{name}",
        "name": name,
        "version": "0.1.0",
        "description": "Minimal deterministic pack for PQC strict testing.",
        "effect_row": ["read_only"],
        "uses": [],
        "mixins": [],
        "params": {},
        "steps": [
            {
                "id": "step_canon",
                "kind": "det",
                "params": {
                    "action": "json_codec",
                    "mode": "canonicalize",
                    "payload": {"ok": True},
                },
            }
        ],
        "metadata": {"namespace": "local"},
    }
    pack_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return pack_path


def _generate_signing_keys(tmp_path: Path, key_id: str = "sing1b-test-key") -> tuple[Path, Path, Path]:
    key_dir = tmp_path / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    receipt = rotate_signing_epoch(
        key_dir,
        current_epoch=1,
        alg="slh-dsa-shake-256f",
        key_id=key_id,
    )
    sk_path = Path(receipt["secret_key_path"])
    pk_path = Path(receipt["public_key_path"])
    return key_dir, sk_path, pk_path


def _write_forged_envelope(pack_path: Path, out_path: Path, *, key_id: str = "sing1b-test-key", signature_b64: str | None = None) -> Path:
    digest = compute_payload_digest(pack_path.read_bytes(), digest_alg="sha384")
    forged_sig = (
        base64.b64encode(b"forged-invalid-slh-dsa-signature-bytes").decode("ascii")
        if signature_b64 is None
        else signature_b64
    )
    env = {
        "schema_version": "2.0",
        "alg": "slh-dsa-shake-256f",
        "digest_alg": "sha384",
        "payload_digest": digest,
        "key_id": key_id,
        "signature_b64": forged_sig,
        "created_utc": "2027-01-01T00:00:00Z",
    }
    out_path.write_text(json.dumps(env, indent=2) + "\n", encoding="utf-8")
    return out_path


# ---------------------------------------------------------------------------
# 1. cli.py (`depot run --pqc-strict`)
# ---------------------------------------------------------------------------


def test_cli_run_pqc_strict_rejects_unsigned_pack(tmp_path: Path) -> None:
    pack_path = _write_minimal_pack(tmp_path / "unsigned_run")
    rc = cli_main(["run", str(pack_path), "--offline", "--pqc-strict", "--json"])
    assert rc != 0


def test_cli_run_pqc_strict_rejects_forged_and_empty_signature(tmp_path: Path) -> None:
    pack_path = _write_minimal_pack(tmp_path / "forged_run")
    _key_dir, _sk_path, pk_path = _generate_signing_keys(tmp_path)

    forged_env = _write_forged_envelope(pack_path, tmp_path / "forged.envelope.json")
    rc_forged = cli_main(
        [
            "run",
            str(pack_path),
            "--offline",
            "--pqc-strict",
            "--envelope",
            str(forged_env),
            "--public-key",
            str(pk_path),
            "--json",
        ]
    )
    assert rc_forged != 0

    empty_env = _write_forged_envelope(pack_path, tmp_path / "empty.envelope.json", signature_b64="")
    rc_empty = cli_main(
        [
            "run",
            str(pack_path),
            "--offline",
            "--pqc-strict",
            "--envelope",
            str(empty_env),
            "--public-key",
            str(pk_path),
            "--json",
        ]
    )
    assert rc_empty != 0


def test_cli_run_pqc_strict_accepts_valid_slh_dsa_signed_pack(tmp_path: Path) -> None:
    pack_path = _write_minimal_pack(tmp_path / "signed_run")
    _key_dir, sk_path, pk_path = _generate_signing_keys(tmp_path)
    env_path = tmp_path / "detached.envelope.json"
    sign_pack_file(
        pack_path,
        secret_key_path=sk_path,
        out_path=env_path,
        key_id="sing1b-test-key",
        alg="slh-dsa-shake-256f",
        digest_alg="sha384",
    )

    rc = cli_main(
        [
            "run",
            str(pack_path),
            "--offline",
            "--pqc-strict",
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--json",
        ]
    )
    assert rc == 0


# ---------------------------------------------------------------------------
# 2. compose_cli.py (`compose --pqc-strict`)
# ---------------------------------------------------------------------------


def test_compose_cli_pqc_strict_rejects_unsigned_and_forged_packs(tmp_path: Path) -> None:
    pack_path = _write_minimal_pack(tmp_path / "compose_unsigned")
    rc_unsigned = compose_main(
        [
            "--pack",
            str(pack_path),
            "--offline",
            "--pqc-strict",
            "--json",
        ]
    )
    assert rc_unsigned != 0

    key_dir, _sk_path, _pk_path = _generate_signing_keys(tmp_path)
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    _write_forged_envelope(pack_path, sidecar)
    rc_forged = compose_main(
        [
            "--pack",
            str(pack_path),
            "--offline",
            "--pqc-strict",
            "--trust-store-dir",
            str(key_dir),
            "--json",
        ]
    )
    assert rc_forged != 0


def test_compose_cli_pqc_strict_accepts_valid_signed_pack(tmp_path: Path) -> None:
    pack_path = _write_minimal_pack(tmp_path / "compose_signed")
    key_dir, sk_path, _pk_path = _generate_signing_keys(tmp_path)
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sign_pack_file(
        pack_path,
        secret_key_path=sk_path,
        out_path=sidecar,
        key_id="sing1b-test-key",
        alg="slh-dsa-shake-256f",
        digest_alg="sha384",
    )

    rc = compose_main(
        [
            "--pack",
            str(pack_path),
            "--offline",
            "--pqc-strict",
            "--trust-store-dir",
            str(key_dir),
            "--json",
        ]
    )
    assert rc == 0


# ---------------------------------------------------------------------------
# 3. dev_check_cli.py (`dev-check --strict-pqc`)
# ---------------------------------------------------------------------------


def test_dev_check_strict_pqc_fails_closed_without_trust_store_on_forged_and_empty_sig(
    tmp_path: Path,
    capsys: object,
) -> None:
    pack_dir = tmp_path / "dev_check_forged"
    pack_path = _write_minimal_pack(pack_dir)
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")

    # Forged signature with valid SHA-384 digest and NO --trust-store-dir under --strict-pqc
    _write_forged_envelope(pack_path, sidecar)
    rc_forged = dev_check_main(["dev-check", str(pack_dir), "--strict-pqc", "--json"])
    assert rc_forged != 0
    forged_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    pqc_check = next(c for c in forged_out["checks"] if c["id"] == "pqc_trust")
    assert pqc_check["status"] == "fail"

    # Empty signature_b64 fails closed even without --strict-pqc
    _write_forged_envelope(pack_path, sidecar, signature_b64="")
    rc_empty = dev_check_main(["dev-check", str(pack_dir), "--json"])
    assert rc_empty != 0
    empty_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    pqc_check_empty = next(c for c in empty_out["checks"] if c["id"] == "pqc_trust")
    assert pqc_check_empty["status"] == "fail"


def test_dev_check_strict_pqc_passes_with_valid_signed_pack_and_trust_store(
    tmp_path: Path,
    capsys: object,
) -> None:
    pack_dir = tmp_path / "dev_check_valid"
    pack_path = _write_minimal_pack(pack_dir)
    key_dir, sk_path, _pk_path = _generate_signing_keys(tmp_path)
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sign_pack_file(
        pack_path,
        secret_key_path=sk_path,
        out_path=sidecar,
        key_id="sing1b-test-key",
        alg="slh-dsa-shake-256f",
        digest_alg="sha384",
    )

    rc = dev_check_main(
        [
            "dev-check",
            str(pack_dir),
            "--strict-pqc",
            "--trust-store-dir",
            str(key_dir),
            "--json",
        ]
    )
    assert rc == 0
    report = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    pqc_check = next(c for c in report["checks"] if c["id"] == "pqc_trust")
    assert pqc_check["status"] == "pass"
