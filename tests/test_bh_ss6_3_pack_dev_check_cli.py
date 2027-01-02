"""Behavioral tests for the fast (<500ms) pack-author pre-flight CLI (BH-SS6-3)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import dev_check_cli
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import (
    load_public_key,
    load_secret_key,
    rotate_signing_epoch,
    sign_pack_file,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

_ETA_RE = re.compile(r"\b(?:eta|remaining|estimated\s+time)\b", re.IGNORECASE)
_EXPECTED_CHECK_IDS = {
    "manifest_schema",
    "bucket_a_hygiene",
    "pqc_trust",
    "dry_run_plan",
}
_EXPECTED_CHECK_KEYS = {
    "id",
    "title",
    "status",
    "message",
    "fix_hint",
    "elapsed_ms",
    "sha384",
    "evidence",
}
_KEY_ID = "dev-check-signer-e1"


def _sample_manifest(
    pack_id: str = "demo/dev-check-pack",
    *,
    version: str = "0.2.0",
    steps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "name": "Dev Check Sample Pack",
        "version": version,
        "ability": "demo",
        "steps": steps
        if steps is not None
        else [
            {"id": "prepare", "kind": "det", "params": {"action": "normalize"}},
            {
                "id": "verify",
                "kind": "det",
                "depends_on": ["prepare"],
                "params": {"action": "hash_check"},
            },
        ],
    }


def _make_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    return env


def _assert_receipt_schema(receipt: dict[str, Any]) -> dict[str, dict[str, Any]]:
    assert receipt["schema_version"] == dev_check_cli.SCHEMA_VERSION
    assert isinstance(receipt["passed"], bool)
    assert receipt["overall_status"] in {"pass", "warn", "fail"}
    assert isinstance(receipt["elapsed_ms"], (int, float))
    assert receipt["elapsed_ms"] >= 0
    assert isinstance(receipt["sha384"], str)
    checks = receipt["checks"]
    assert isinstance(checks, list)
    assert len(checks) == len(_EXPECTED_CHECK_IDS)
    by_id: dict[str, dict[str, Any]] = {}
    for check in checks:
        assert set(check.keys()) == _EXPECTED_CHECK_KEYS
        assert check["status"] in {"pass", "warn", "fail"}
        assert isinstance(check["elapsed_ms"], (int, float))
        assert isinstance(check["sha384"], str)
        assert isinstance(check["evidence"], dict)
        if check["status"] != "pass":
            assert check["fix_hint"].strip() != ""
        else:
            assert check["fix_hint"] == ""
        by_id[check["id"]] = check
    assert set(by_id.keys()) == _EXPECTED_CHECK_IDS
    return by_id


@pytest.fixture
def signed_pack_env(tmp_path: Path) -> dict[str, Any]:
    """Create an isolated pack directory signed with a real SLH-DSA keypair."""
    key_dir = tmp_path / "trust_keys"
    pack_dir = tmp_path / "sample_pack"
    pack_dir.mkdir()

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

    manifest_path = pack_dir / "sample.smartscript.json"
    manifest_data = _sample_manifest()
    manifest_path.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")
    (pack_dir / "README.md").write_text("# Sample Pack\nClean documentation.\n", encoding="utf-8")

    env_path = manifest_path.with_suffix(manifest_path.suffix + ".envelope.json")
    sign_pack_file(
        manifest_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=env_path,
        deterministic=True,
    )
    sk_bytes, _sk_key_id, _sk_alg = load_secret_key(rotated["secret_key_path"])
    return {
        "key_dir": key_dir,
        "pack_dir": pack_dir,
        "manifest_path": manifest_path,
        "envelope_path": env_path,
        "secret_key": sk_bytes,
        "public_key": pk_bytes,
    }


def test_healthy_signed_pack_passes_under_500ms(
    signed_pack_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = dev_check_cli.main(
        [
            "dev-check",
            str(signed_pack_env["pack_dir"]),
            "--trust-store-dir",
            str(signed_pack_env["key_dir"]),
            "--json",
        ]
    )
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    by_id = _assert_receipt_schema(receipt)
    assert receipt["passed"] is True
    assert receipt["overall_status"] == "pass"
    assert receipt["elapsed_ms"] < 500.0
    assert len(receipt["sha384"]) == 96
    for check_id in _EXPECTED_CHECK_IDS:
        assert by_id[check_id]["status"] == "pass"
    assert by_id["dry_run_plan"]["evidence"]["execution_order"] == ["prepare", "verify"]


def test_direct_manifest_file_and_plain_english_output(
    signed_pack_env: dict[str, Any],
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = dev_check_cli.main(
        [
            str(signed_pack_env["manifest_path"]),
            "--trust-store-dir",
            str(signed_pack_env["key_dir"]),
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "[PASS] Manifest Schema Validation" in out
    assert "[PASS] Bucket-A Hygiene Scanning" in out
    assert "[PASS] PQC Trust Check" in out
    assert "[PASS] Dry-Run Plan Verification" in out
    assert "SHA-384:" in out
    assert "ms" in out
    assert _ETA_RE.search(out) is None


def test_unsigned_pack_warns_by_default_and_fails_strict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = tmp_path / "unsigned_pack"
    pack_dir.mkdir()
    (pack_dir / "pack.smartscript.json").write_text(
        json.dumps(_sample_manifest()),
        encoding="utf-8",
    )

    rc_default = dev_check_cli.main([str(pack_dir), "--json"])
    assert rc_default == 0
    default_receipt = json.loads(capsys.readouterr().out)
    default_by_id = _assert_receipt_schema(default_receipt)
    assert default_receipt["passed"] is True
    assert default_receipt["overall_status"] == "warn"
    assert default_by_id["pqc_trust"]["status"] == "warn"
    assert "SLH-DSA" in default_by_id["pqc_trust"]["fix_hint"]

    rc_strict = dev_check_cli.main([str(pack_dir), "--strict", "--json"])
    assert rc_strict == 1
    strict_receipt = json.loads(capsys.readouterr().out)
    assert strict_receipt["passed"] is False

    rc_strict_pqc = dev_check_cli.main([str(pack_dir), "--strict-pqc", "--json"])
    assert rc_strict_pqc == 1
    strict_pqc_receipt = json.loads(capsys.readouterr().out)
    pqc_by_id = _assert_receipt_schema(strict_pqc_receipt)
    assert pqc_by_id["pqc_trust"]["status"] == "fail"


def test_missing_or_invalid_manifest_reports_fix_hint(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing_dir = tmp_path / "does_not_exist"
    rc_missing = dev_check_cli.main([str(missing_dir), "--json"])
    assert rc_missing == 1
    missing_receipt = json.loads(capsys.readouterr().out)
    missing_by_id = _assert_receipt_schema(missing_receipt)
    assert missing_by_id["manifest_schema"]["status"] == "fail"

    bad_dir = tmp_path / "bad_manifest"
    bad_dir.mkdir()
    (bad_dir / "bad.smartscript.json").write_text("{not valid json", encoding="utf-8")
    rc_bad = dev_check_cli.main([str(bad_dir), "--json"])
    assert rc_bad == 1
    bad_receipt = json.loads(capsys.readouterr().out)
    bad_by_id = _assert_receipt_schema(bad_receipt)
    assert bad_by_id["manifest_schema"]["status"] == "fail"
    assert "UTF-8" in bad_by_id["manifest_schema"]["fix_hint"]

    schema_dir = tmp_path / "incomplete_manifest"
    schema_dir.mkdir()
    (schema_dir / "manifest.json").write_text(
        json.dumps({"schema_version": "legacy.v0", "version": "not-semver", "steps": {}}),
        encoding="utf-8",
    )
    rc_schema = dev_check_cli.main([str(schema_dir), "--json"])
    assert rc_schema == 1
    schema_receipt = json.loads(capsys.readouterr().out)
    schema_by_id = _assert_receipt_schema(schema_receipt)
    assert schema_by_id["manifest_schema"]["status"] == "fail"
    assert len(schema_by_id["manifest_schema"]["evidence"]["errors"]) >= 4


def test_bucket_a_hygiene_flags_local_paths_and_tokens(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = tmp_path / "dirty_pack"
    pack_dir.mkdir()
    (pack_dir / "clean.smartscript.json").write_text(
        json.dumps(_sample_manifest()),
        encoding="utf-8",
    )
    # Build synthetic path and token fixtures via concatenation so this test file stays hygiene-clean.
    win_leak = "C" + ":" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"
    posix_leak = "/" + "home" + "/" + "alice" + "/" + "config.json"
    token_leak = "ghp" + "_" + "A" * 24
    (pack_dir / "notes.md").write_text(
        f"path={win_leak}\nposix={posix_leak}\ntoken={token_leak}\n",
        encoding="utf-8",
    )

    rc = dev_check_cli.main([str(pack_dir)])
    assert rc == 1
    out = capsys.readouterr().out
    assert "[FAIL] Bucket-A Hygiene Scanning" in out
    assert "Fix:" in out

    rc_json = dev_check_cli.main([str(pack_dir), "--json"])
    assert rc_json == 1
    receipt = json.loads(capsys.readouterr().out)
    by_id = _assert_receipt_schema(receipt)
    assert by_id["bucket_a_hygiene"]["status"] == "fail"
    assert by_id["bucket_a_hygiene"]["evidence"]["violation_count"] >= 3


def test_pqc_trust_detects_tamper_and_untrusted_key(
    signed_pack_env: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. Without --trust-store-dir, digest verifies -> warn with actionable fix hint
    rc_no_store = dev_check_cli.main([str(signed_pack_env["pack_dir"]), "--json"])
    assert rc_no_store == 0
    no_store_receipt = json.loads(capsys.readouterr().out)
    no_store_by_id = _assert_receipt_schema(no_store_receipt)
    assert no_store_by_id["pqc_trust"]["status"] == "warn"
    assert no_store_by_id["pqc_trust"]["evidence"]["digest_verified"] is True

    # 2. Empty trust store dir -> untrusted key_id fails
    empty_keys = tmp_path / "empty_keys"
    empty_keys.mkdir()
    rc_untrusted = dev_check_cli.main(
        [
            str(signed_pack_env["pack_dir"]),
            "--trust-store-dir",
            str(empty_keys),
            "--json",
        ]
    )
    assert rc_untrusted == 1
    untrusted_by_id = _assert_receipt_schema(json.loads(capsys.readouterr().out))
    assert untrusted_by_id["pqc_trust"]["status"] == "fail"
    assert "Pin" in untrusted_by_id["pqc_trust"]["fix_hint"]

    # 3. Tamper manifest after signing -> SHA-384 digest mismatch fails
    tampered = _sample_manifest(version="9.9.9")
    signed_pack_env["manifest_path"].write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    rc_tampered = dev_check_cli.main(
        [
            str(signed_pack_env["pack_dir"]),
            "--trust-store-dir",
            str(signed_pack_env["key_dir"]),
            "--json",
        ]
    )
    assert rc_tampered == 1
    tampered_by_id = _assert_receipt_schema(json.loads(capsys.readouterr().out))
    assert tampered_by_id["pqc_trust"]["status"] == "fail"
    assert "digest" in tampered_by_id["pqc_trust"]["message"].lower()


def test_pqc_trust_supports_embedded_envelope(
    signed_pack_env: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = tmp_path / "embedded_pack"
    pack_dir.mkdir()
    payload = _sample_manifest(pack_id="demo/embedded-pack")
    envelope = sign_pack_envelope(
        payload,
        secret_key=signed_pack_env["secret_key"],
        key_id=_KEY_ID,
    )
    embedded = dict(payload)
    embedded["pqc_envelope"] = envelope.to_dict()
    (pack_dir / "embedded.smartscript.json").write_text(json.dumps(embedded), encoding="utf-8")

    rc = dev_check_cli.main(
        [
            str(pack_dir),
            "--trust-store-dir",
            str(signed_pack_env["key_dir"]),
            "--json",
        ]
    )
    assert rc == 0
    by_id = _assert_receipt_schema(json.loads(capsys.readouterr().out))
    assert by_id["pqc_trust"]["status"] == "pass"
    assert by_id["pqc_trust"]["evidence"]["signature_verified"] is True


def test_dry_run_plan_rejects_dangling_refs_duplicates_and_cycles(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    dangling_dir = tmp_path / "dangling"
    dangling_dir.mkdir()
    (dangling_dir / "pack.smartscript.json").write_text(
        json.dumps(
            _sample_manifest(
                steps=[{"id": "a", "kind": "det", "depends_on": ["missing_step"]}],
            )
        ),
        encoding="utf-8",
    )
    rc_dangling = dev_check_cli.main([str(dangling_dir), "--json"])
    assert rc_dangling == 1
    dangling_by_id = _assert_receipt_schema(json.loads(capsys.readouterr().out))
    assert dangling_by_id["dry_run_plan"]["status"] == "fail"
    assert "dangling" in dangling_by_id["dry_run_plan"]["message"].lower()

    dup_dir = tmp_path / "duplicate"
    dup_dir.mkdir()
    (dup_dir / "pack.smartscript.json").write_text(
        json.dumps(
            _sample_manifest(
                steps=[
                    {"id": "dup", "kind": "det"},
                    {"id": "dup", "kind": "det"},
                ],
            )
        ),
        encoding="utf-8",
    )
    rc_dup = dev_check_cli.main([str(dup_dir), "--json"])
    assert rc_dup == 1
    dup_by_id = _assert_receipt_schema(json.loads(capsys.readouterr().out))
    assert dup_by_id["dry_run_plan"]["status"] == "fail"
    assert "duplicate" in dup_by_id["dry_run_plan"]["message"].lower()

    cycle_dir = tmp_path / "cycle"
    cycle_dir.mkdir()
    (cycle_dir / "pack.smartscript.json").write_text(
        json.dumps(
            _sample_manifest(
                steps=[
                    {"id": "s1", "kind": "det", "depends_on": ["s2"]},
                    {"id": "s2", "kind": "det", "depends_on": ["s1"]},
                ],
            )
        ),
        encoding="utf-8",
    )
    rc_cycle = dev_check_cli.main([str(cycle_dir), "--json"])
    assert rc_cycle == 1
    cycle_by_id = _assert_receipt_schema(json.loads(capsys.readouterr().out))
    assert cycle_by_id["dry_run_plan"]["status"] == "fail"
    assert "cycle" in cycle_by_id["dry_run_plan"]["fix_hint"].lower()


def test_deterministic_sha384_and_module_entrypoint(
    signed_pack_env: dict[str, Any],
) -> None:
    first = dev_check_cli.run_dev_check(
        signed_pack_env["pack_dir"],
        trust_store_dir=signed_pack_env["key_dir"],
    )
    second = dev_check_cli.run_dev_check(
        signed_pack_env["pack_dir"],
        trust_store_dir=signed_pack_env["key_dir"],
    )
    assert first["sha384"] == second["sha384"]
    first_plan = next(c for c in first["checks"] if c["id"] == "dry_run_plan")
    second_plan = next(c for c in second["checks"] if c["id"] == "dry_run_plan")
    assert first_plan["sha384"] == second_plan["sha384"]
    expected_len = len(hashlib.sha384(b"").hexdigest())
    assert len(first_plan["sha384"]) == expected_len

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.dev_check_cli",
            "dev-check",
            str(signed_pack_env["pack_dir"]),
            "--trust-store-dir",
            str(signed_pack_env["key_dir"]),
            "--json",
        ],
        cwd=str(REPO_ROOT),
        env=_make_subprocess_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    receipt = json.loads(proc.stdout)
    assert receipt["passed"] is True
    assert receipt["elapsed_ms"] < 500.0
