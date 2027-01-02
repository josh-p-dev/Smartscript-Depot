"""Behavioral tests for the standalone Pack Doctor CLI (BH-SS4-3)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import doctor_cli, trust_cli
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import (
    load_public_key,
    rotate_signing_epoch,
    sign_pack_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

_ETA_RE = re.compile(r"\b(?:eta|remaining|estimated\s+time)\b", re.IGNORECASE)
_EXPECTED_CHECK_IDS = {
    "runtime_stdlib",
    "pqc_trust_store",
    "pack_signatures_airlock",
    "temp_loopback",
    "offline_library_and_registry_speed",
}
_EXPECTED_CHECK_KEYS = {
    "id",
    "title",
    "status",
    "message",
    "remediation",
    "evidence",
}
_KEY_ID = "doctor-test-signer-e1"
_ALG = "slh-dsa-shake-256f"


def _sample_manifest(pack_id: str = "demo/doctor-pack") -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": "Doctor Test Pack",
        "version": "1.0.0",
        "ability": "demo",
        "steps": [
            {
                "id": "s0_check",
                "kind": "det",
                "params": {"action": "hash_check"},
            }
        ],
    }


def _make_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    return env


def _assert_no_eta_strings(text: str) -> None:
    match = _ETA_RE.search(text)
    assert match is None, f"Unexpected ETA phrase {match.group(0)!r} in output: {text}"


def _assert_receipt_schema(receipt: dict[str, Any]) -> dict[str, dict[str, Any]]:
    assert receipt["schema_version"] == "depot.bridge.pack_doctor.v1"
    checks = receipt["checks"]
    assert isinstance(checks, list)
    assert len(checks) == len(_EXPECTED_CHECK_IDS)
    by_id: dict[str, dict[str, Any]] = {}
    for check in checks:
        assert set(check.keys()) == _EXPECTED_CHECK_KEYS
        assert check["status"] in {"pass", "warn", "fail"}
        assert isinstance(check["evidence"], dict)
        by_id[check["id"]] = check
    assert set(by_id.keys()) == _EXPECTED_CHECK_IDS
    return by_id


@pytest.fixture
def healthy_env(tmp_path: Path) -> dict[str, Any]:
    """Create an isolated healthy environment with a real SLH-DSA signed pack and pinned trust store."""
    key_dir = tmp_path / "trust_keys"
    pack_dir = tmp_path / "packs"
    store_dir = tmp_path / "trust_store"
    probe_tmp = tmp_path / "probe_tmp"
    pack_dir.mkdir()
    store_dir.mkdir()
    probe_tmp.mkdir()

    rotated = rotate_signing_epoch(
        key_dir,
        current_epoch=0,
        key_id=_KEY_ID,
        sk_seed=bytes(range(32)),
        sk_prf=bytes(range(32, 64)),
        pk_seed=bytes(range(64, 96)),
    )
    pk_files = sorted(key_dir.glob("*.pk.json"))
    assert len(pk_files) == 1
    pk_bytes, loaded_key_id, _alg = load_public_key(pk_files[0])
    assert loaded_key_id == _KEY_ID
    pk_digest = hashlib.sha384(pk_bytes).hexdigest()

    store_path = store_dir / "trust_store.json"
    rc = trust_cli.main(
        [
            "pin",
            "--store",
            str(store_path),
            "--key-id",
            _KEY_ID,
            "--algorithm",
            _ALG,
            "--digest",
            pk_digest,
            "--epoch",
            "1",
            "--json",
        ]
    )
    assert rc == 0

    pack_path = pack_dir / "signed_demo.smartscript.json"
    pack_path.write_text(
        json.dumps(_sample_manifest("demo/signed-detached"), sort_keys=True, indent=2),
        encoding="utf-8",
    )
    env_path = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=env_path,
        deterministic=True,
    )

    return {
        "key_dir": key_dir,
        "pack_dir": pack_dir,
        "pack_path": pack_path,
        "env_path": env_path,
        "store_path": store_path,
        "probe_tmp": probe_tmp,
        "pk_bytes": pk_bytes,
        "secret_key_path": Path(rotated["secret_key_path"]),
        "pk_digest": pk_digest,
    }


def test_healthy_end_to_end_json_plain_subcommand_and_module(
    healthy_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    base_args = [
        "--trust-store",
        str(healthy_env["store_path"]),
        "--trust-store-dir",
        str(healthy_env["key_dir"]),
        "--packs-dir",
        str(healthy_env["pack_dir"]),
        "--no-builtin",
        "--temp-dir",
        str(healthy_env["probe_tmp"]),
    ]

    # Direct main() with --json
    rc_json = doctor_cli.main([*base_args, "--json"])
    out_json = capsys.readouterr().out
    assert rc_json == 0
    _assert_no_eta_strings(out_json)
    receipt = json.loads(out_json)
    assert receipt["overall_status"] == "pass"
    assert receipt["summary"] == {"pass": 5, "warn": 0, "fail": 0, "total": 5}
    checks = _assert_receipt_schema(receipt)
    assert checks["pack_signatures_airlock"]["evidence"]["passed"] == 1
    assert checks["temp_loopback"]["evidence"]["writable"] is True
    assert checks["temp_loopback"]["evidence"]["loopback_ok"] is True

    # Zero stray files left in --temp-dir after atomic probe
    assert list(healthy_env["probe_tmp"].iterdir()) == []

    # Plain-English output via `doctor` subcommand
    rc_plain = doctor_cli.main(["doctor", *base_args])
    out_plain = capsys.readouterr().out
    assert rc_plain == 0
    _assert_no_eta_strings(out_plain)
    assert "[PASS]" in out_plain
    assert "[WARN]" not in out_plain
    assert "[FAIL]" not in out_plain

    # Subprocess `python -m smartscript_depot.bridge.doctor_cli`
    proc = subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.doctor_cli", *base_args, "--json"],
        capture_output=True,
        text=True,
        env=_make_subprocess_env(),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    _assert_no_eta_strings(proc.stdout)
    sub_receipt = json.loads(proc.stdout)
    assert sub_receipt["overall_status"] == "pass"
    _assert_receipt_schema(sub_receipt)
    assert list(healthy_env["probe_tmp"].iterdir()) == []


def test_healthy_embedded_envelope_pack_passes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key_dir = tmp_path / "keys"
    pack_dir = tmp_path / "packs"
    store_dir = tmp_path / "store"
    probe_tmp = tmp_path / "probe_tmp"
    pack_dir.mkdir()
    store_dir.mkdir()
    probe_tmp.mkdir()

    rotated = rotate_signing_epoch(
        key_dir,
        current_epoch=0,
        key_id=_KEY_ID,
        sk_seed=bytes(range(1, 33)),
        sk_prf=bytes(range(33, 65)),
        pk_seed=bytes(range(65, 97)),
    )
    pk_file = next(key_dir.glob("*.pk.json"))
    pk_bytes, _kid, _alg = load_public_key(pk_file)
    sk_raw = json.loads(Path(rotated["secret_key_path"]).read_text(encoding="utf-8"))
    sk_bytes = base64.b64decode(sk_raw["secret_key_b64"])

    store_path = store_dir / "trust_store.json"
    assert (
        trust_cli.main(
            [
                "pin",
                "--store",
                str(store_path),
                "--key-id",
                _KEY_ID,
                "--algorithm",
                _ALG,
                "--digest",
                hashlib.sha384(pk_bytes).hexdigest(),
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    manifest = _sample_manifest("demo/signed-embedded")
    envelope = sign_pack_envelope(
        manifest,
        secret_key=sk_bytes,
        key_id=_KEY_ID,
        deterministic=True,
    )
    embedded_doc = dict(manifest)
    embedded_doc["pqc_envelope"] = envelope.to_dict()
    (pack_dir / "embedded.smartscript.json").write_text(
        json.dumps(embedded_doc, indent=2),
        encoding="utf-8",
    )

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(store_path),
            "--trust-store-dir",
            str(key_dir),
            "--packs-dir",
            str(pack_dir),
            "--no-builtin",
            "--temp-dir",
            str(probe_tmp),
            "--strict",
            "--strict-pqc",
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    receipt = json.loads(out)
    assert receipt["overall_status"] == "pass"
    assert list(probe_tmp.iterdir()) == []


def test_default_builtin_packs_without_trust_store_warn_and_strict_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing_store = tmp_path / "missing" / "trust_store.json"
    probe_tmp = tmp_path / "probe_tmp"
    probe_tmp.mkdir()

    # Non-strict JSON: overall warn, exit code 0
    rc_json = doctor_cli.main(
        [
            "--trust-store",
            str(missing_store),
            "--temp-dir",
            str(probe_tmp),
            "--json",
        ]
    )
    out_json = capsys.readouterr().out
    assert rc_json == 0
    _assert_no_eta_strings(out_json)
    receipt = json.loads(out_json)
    assert receipt["overall_status"] == "warn"
    checks = _assert_receipt_schema(receipt)
    assert checks["pqc_trust_store"]["status"] == "warn"
    assert checks["pack_signatures_airlock"]["status"] == "warn"
    assert checks["pack_signatures_airlock"]["evidence"]["packs_inspected"] > 0

    # Plain-English contains [WARN]
    rc_plain = doctor_cli.main(
        [
            "--trust-store",
            str(missing_store),
            "--temp-dir",
            str(probe_tmp),
        ]
    )
    out_plain = capsys.readouterr().out
    assert rc_plain == 0
    _assert_no_eta_strings(out_plain)
    assert "[WARN]" in out_plain

    # Under --strict: exit code 1
    rc_strict = doctor_cli.main(
        [
            "--trust-store",
            str(missing_store),
            "--temp-dir",
            str(probe_tmp),
            "--strict",
            "--json",
        ]
    )
    out_strict = capsys.readouterr().out
    assert rc_strict == 1
    strict_receipt = json.loads(out_strict)
    assert strict_receipt["overall_status"] == "fail"


def test_corrupted_trust_store_json_fails(
    healthy_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    healthy_env["store_path"].write_text("{not valid json", encoding="utf-8")

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    _assert_no_eta_strings(out)
    receipt = json.loads(out)
    assert receipt["overall_status"] == "fail"
    checks = _assert_receipt_schema(receipt)
    assert checks["pqc_trust_store"]["status"] == "fail"

    rc_plain = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
        ]
    )
    out_plain = capsys.readouterr().out
    assert rc_plain == 1
    assert "[FAIL]" in out_plain


def test_tampered_revocation_checkpoint_fails(
    healthy_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_path: Path = healthy_env["store_path"]
    rc_rev = trust_cli.main(
        [
            "revoke",
            "--store",
            str(store_path),
            "--key-id",
            _KEY_ID,
            "--reason",
            "checkpoint_tamper_setup",
            "--json",
        ]
    )
    assert rc_rev == 0
    capsys.readouterr()

    ckpt_path = store_path.parent / "revocation_checkpoint.json"
    ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
    orig_root = str(ckpt["checkpoint"]["root_hash"])
    ckpt["checkpoint"]["root_hash"] = ("0" if orig_root[0] != "0" else "1") + orig_root[1:]
    ckpt_path.write_text(json.dumps(ckpt, indent=2), encoding="utf-8")

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(store_path),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    _assert_no_eta_strings(out)
    receipt = json.loads(out)
    assert receipt["overall_status"] == "fail"
    checks = _assert_receipt_schema(receipt)
    assert checks["pqc_trust_store"]["status"] == "fail"


def test_tampered_signature_and_unsigned_under_strict_pqc_fail(
    healthy_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    env_path: Path = healthy_env["env_path"]
    env_doc = json.loads(env_path.read_text(encoding="utf-8"))
    raw_sig = bytearray(base64.b64decode(env_doc["signature_b64"]))
    raw_sig[0] ^= 0xFF
    env_doc["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    env_path.write_text(json.dumps(env_doc, indent=2), encoding="utf-8")

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    receipt = json.loads(out)
    assert receipt["overall_status"] == "fail"
    checks = _assert_receipt_schema(receipt)
    assert checks["pack_signatures_airlock"]["status"] == "fail"

    # Unsigned pack under --strict-pqc fails
    env_path.unlink()
    rc_unsigned = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--strict-pqc",
            "--json",
        ]
    )
    out_unsigned = capsys.readouterr().out
    assert rc_unsigned == 1
    unsigned_receipt = json.loads(out_unsigned)
    assert unsigned_receipt["overall_status"] == "fail"
    unsigned_checks = _assert_receipt_schema(unsigned_receipt)
    assert unsigned_checks["pack_signatures_airlock"]["status"] == "fail"
    assert any(
        "unsigned" in msg.lower()
        for msg in unsigned_checks["pack_signatures_airlock"]["evidence"]["findings"]
    )


def test_revoked_signer_fails(
    healthy_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_rev = trust_cli.main(
        [
            "revoke",
            "--store",
            str(healthy_env["store_path"]),
            "--key-id",
            _KEY_ID,
            "--reason",
            "key_compromised",
            "--json",
        ]
    )
    assert rc_rev == 0
    capsys.readouterr()

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    _assert_no_eta_strings(out)
    receipt = json.loads(out)
    assert receipt["overall_status"] == "fail"
    checks = _assert_receipt_schema(receipt)
    assert checks["pqc_trust_store"]["evidence"]["revoked_key_count"] == 1
    assert checks["pack_signatures_airlock"]["status"] == "fail"
    assert any(
        "revoked" in msg.lower()
        for msg in checks["pack_signatures_airlock"]["evidence"]["findings"]
    )


def test_malformed_manifest_and_airlock_traversal_fail(
    healthy_env: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_json_dir = tmp_path / "bad_json_packs"
    bad_json_dir.mkdir()
    (bad_json_dir / "broken.smartscript.json").write_text("{broken", encoding="utf-8")

    rc_malformed = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(bad_json_dir),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out_malformed = capsys.readouterr().out
    assert rc_malformed == 1
    malformed_receipt = json.loads(out_malformed)
    assert malformed_receipt["overall_status"] == "fail"
    malformed_checks = _assert_receipt_schema(malformed_receipt)
    assert malformed_checks["pack_signatures_airlock"]["status"] == "fail"

    traversal_dir = tmp_path / "traversal_packs"
    traversal_dir.mkdir()
    traversal_manifest = _sample_manifest("demo/traversal")
    traversal_manifest["steps"][0]["params"]["entrypoint"] = "../escape.json"
    (traversal_dir / "escape.smartscript.json").write_text(
        json.dumps(traversal_manifest, indent=2),
        encoding="utf-8",
    )

    rc_traversal = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(traversal_dir),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out_traversal = capsys.readouterr().out
    assert rc_traversal == 1
    traversal_receipt = json.loads(out_traversal)
    assert traversal_receipt["overall_status"] == "fail"
    traversal_checks = _assert_receipt_schema(traversal_receipt)
    assert traversal_checks["pack_signatures_airlock"]["status"] == "fail"
    assert any(
        "traversal" in msg.lower()
        for msg in traversal_checks["pack_signatures_airlock"]["evidence"]["findings"]
    )


def test_nonexistent_and_unwritable_temp_dir_fail(
    healthy_env: dict[str, Any],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing_tmp = tmp_path / "missing_temp_dir"
    rc_missing = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(missing_tmp),
            "--json",
        ]
    )
    out_missing = capsys.readouterr().out
    assert rc_missing == 1
    missing_receipt = json.loads(out_missing)
    assert missing_receipt["overall_status"] == "fail"
    missing_checks = _assert_receipt_schema(missing_receipt)
    assert missing_checks["temp_loopback"]["status"] == "fail"
    assert missing_checks["temp_loopback"]["evidence"]["writable"] is False

    def _deny_write(*_args: Any, **_kwargs: Any) -> Any:
        msg = "permission denied"
        raise PermissionError(msg)

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _deny_write)
    rc_unwritable = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out_unwritable = capsys.readouterr().out
    assert rc_unwritable == 1
    unwritable_receipt = json.loads(out_unwritable)
    assert unwritable_receipt["overall_status"] == "fail"
    unwritable_checks = _assert_receipt_schema(unwritable_receipt)
    assert unwritable_checks["temp_loopback"]["status"] == "fail"
    assert unwritable_checks["temp_loopback"]["evidence"]["writable"] is False


def test_loopback_socket_bind_oserror_returns_graceful_fail(
    healthy_env: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _fail_bind(self: socket.socket, address: Any) -> None:
        msg = f"simulated bind failure on {address}"
        raise OSError(msg)

    monkeypatch.setattr(socket.socket, "bind", _fail_bind)

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(healthy_env["store_path"]),
            "--trust-store-dir",
            str(healthy_env["key_dir"]),
            "--packs-dir",
            str(healthy_env["pack_dir"]),
            "--no-builtin",
            "--temp-dir",
            str(healthy_env["probe_tmp"]),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 1
    _assert_no_eta_strings(out)
    receipt = json.loads(out)
    assert receipt["overall_status"] == "fail"
    checks = _assert_receipt_schema(receipt)
    assert checks["temp_loopback"]["status"] == "fail"
    assert checks["temp_loopback"]["evidence"]["loopback_ok"] is False
    assert "simulated bind failure" in checks["temp_loopback"]["message"]
