"""Tests for the standalone v1 -> FIPS 205 PackEnvelopeV2 manifest migration CLI."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.migrate_cli import (
    STATUS_ALREADY_V2,
    STATUS_DRY_RUN,
    STATUS_MIGRATED,
    MigrateError,
    main,
    migrate_manifest_file,
    upgrade_v1_manifest,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PACK_ENVELOPE_SCHEMA_VERSION,
    PackEnvelopeV2,
    compute_payload_digest,
)

FIXED_TS = "2027-01-01T12:00:00Z"


def _sample_v1_manifest() -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v1",
        "id": "demo/hello",
        "version": "1.0.0",
        "description": "Sample legacy v1 pack",
        "steps": [{"id": "s1", "kind": "script", "ref": "run.py"}],
    }


def _write_json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def test_upgrade_v1_manifest_deterministic_sha384_and_pack_envelope_v2() -> None:
    legacy = _sample_v1_manifest()
    first = upgrade_v1_manifest(legacy, timestamp_utc=FIXED_TS, key_id="key-alpha")
    second = upgrade_v1_manifest(legacy, timestamp_utc=FIXED_TS, key_id="key-alpha")

    assert first == second
    assert first["schema_version"] == PACK_ENVELOPE_SCHEMA_VERSION
    assert first["alg"] == DEFAULT_PQC_ALG
    assert first["digest_alg"] == DEFAULT_DIGEST_ALG
    assert first["created_utc"] == FIXED_TS
    assert first["key_id"] == "key-alpha"
    assert first["signature_b64"] == ""
    assert first["payload_digest"] == compute_payload_digest(legacy, digest_alg="sha384")

    env = PackEnvelopeV2.from_dict(first)
    assert env.schema_version == PACK_ENVELOPE_SCHEMA_VERSION
    assert env.alg == DEFAULT_PQC_ALG
    assert env.digest_alg == DEFAULT_DIGEST_ALG
    assert env.payload_digest == first["payload_digest"]
    assert env.created_utc == FIXED_TS
    assert first["migrated_from"] == {"schema_version": "smartscript.v1"}


def test_upgrade_legacy_ed25519_records_migrated_from() -> None:
    legacy = {
        "schema_version": "1.0",
        "alg": "ed25519",
        "signature_b64": "AAAA",
        "key_id": "legacy-k1",
        "payload": {"id": "demo/signed", "version": "0.1.0"},
    }
    upgraded = upgrade_v1_manifest(legacy, timestamp_utc=FIXED_TS)

    assert upgraded["alg"] == DEFAULT_PQC_ALG
    assert upgraded["digest_alg"] == "sha384"
    assert upgraded["key_id"] == "legacy-k1"
    assert upgraded["signature_b64"] == ""
    assert upgraded["payload"] == {"id": "demo/signed", "version": "0.1.0"}
    assert upgraded["payload_digest"] == compute_payload_digest(
        {"id": "demo/signed", "version": "0.1.0"},
        digest_alg="sha384",
    )
    assert upgraded["migrated_from"] == {
        "schema_version": "1.0",
        "legacy_alg": "ed25519",
    }


def test_dry_run_prints_unified_diff_without_modifying_disk(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path = _write_json(tmp_path / "pack.json", _sample_v1_manifest())
    original_bytes = manifest_path.read_bytes()

    rc = main([str(manifest_path), "--dry-run", "--timestamp-utc", FIXED_TS])
    captured = capsys.readouterr()

    assert rc == 0
    assert f"Status: {STATUS_DRY_RUN}" in captured.out
    assert "--- " in captured.out
    assert "+++ " in captured.out
    assert manifest_path.read_bytes() == original_bytes
    assert not manifest_path.with_name("pack.json.bak").exists()


def test_in_place_migration_creates_bak_backup_with_original_bytes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path = _write_json(tmp_path / "pack.json", _sample_v1_manifest())
    original_bytes = manifest_path.read_bytes()

    rc = main([str(manifest_path), "--timestamp-utc", FIXED_TS, "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    result = json.loads(captured.out)
    assert result["ok"] is True
    assert result["status"] == STATUS_MIGRATED
    assert result["changed"] is True

    backup_path = Path(result["backup_path"])
    assert backup_path.name == "pack.json.bak"
    assert backup_path.read_bytes() == original_bytes

    upgraded = json.loads(manifest_path.read_text(encoding="utf-8"))
    env = PackEnvelopeV2.from_dict(upgraded)
    assert env.schema_version == PACK_ENVELOPE_SCHEMA_VERSION
    assert env.alg == DEFAULT_PQC_ALG
    assert env.digest_alg == "sha384"
    assert env.created_utc == FIXED_TS


def test_no_backup_skips_bak_creation(tmp_path: Path) -> None:
    manifest_path = _write_json(tmp_path / "pack.json", _sample_v1_manifest())
    result = migrate_manifest_file(
        manifest_path,
        no_backup=True,
        timestamp_utc=FIXED_TS,
    )

    assert result["status"] == STATUS_MIGRATED
    assert result["backup_path"] is None
    assert not manifest_path.with_name("pack.json.bak").exists()


def test_output_path_writes_destination_and_preserves_source(tmp_path: Path) -> None:
    src_path = _write_json(tmp_path / "legacy.json", _sample_v1_manifest())
    dst_path = tmp_path / "out" / "upgraded.json"
    original_bytes = src_path.read_bytes()

    result = migrate_manifest_file(
        src_path,
        output_path=dst_path,
        timestamp_utc=FIXED_TS,
    )

    assert result["status"] == STATUS_MIGRATED
    assert result["output_path"] == str(dst_path)
    assert result["backup_path"] is None
    assert src_path.read_bytes() == original_bytes
    assert dst_path.is_file()
    upgraded = json.loads(dst_path.read_text(encoding="utf-8"))
    assert upgraded["schema_version"] == PACK_ENVELOPE_SCHEMA_VERSION


def test_directory_target_and_idempotent_already_v2(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_dir = tmp_path / "my-pack"
    pack_dir.mkdir()
    manifest_path = _write_json(pack_dir / "pack.json", _sample_v1_manifest())

    first = migrate_manifest_file(pack_dir, timestamp_utc=FIXED_TS)
    assert first["status"] == STATUS_MIGRATED
    upgraded_bytes = manifest_path.read_bytes()

    rc = main(["migrate", str(pack_dir), "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    second = json.loads(captured.out)
    assert second["ok"] is True
    assert second["status"] == STATUS_ALREADY_V2
    assert second["changed"] is False
    assert manifest_path.read_bytes() == upgraded_bytes


def test_missing_file_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = tmp_path / "does_not_exist.json"
    rc = main([str(missing), "--json"])
    captured = capsys.readouterr()

    assert rc == 1
    payload = json.loads(captured.err)
    assert payload["ok"] is False
    assert payload["error_code"] == "missing_file"


def test_malformed_json_fails_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bad_path = tmp_path / "broken.json"
    bad_path.write_text("{not valid json", encoding="utf-8")

    rc = main([str(bad_path)])
    captured = capsys.readouterr()

    assert rc == 1
    assert "ERROR [malformed_json]" in captured.err


def test_invalid_v1_schemas_fail_closed(tmp_path: Path) -> None:
    cases: list[Any] = [
        [],
        {},
        {"schema_version": "smartscript.v99", "id": "demo/future"},
        {"schema_version": "smartscript.v1"},
        {"schema_version": "smartscript.v1", "id": "demo/bad-steps", "steps": "not-a-list"},
    ]
    for idx, case in enumerate(cases):
        path = _write_json(tmp_path / f"invalid_{idx}.json", case)
        with pytest.raises(MigrateError) as exc_info:
            migrate_manifest_file(path, timestamp_utc=FIXED_TS)
        assert exc_info.value.error_code == "invalid_schema"


def test_naive_timestamp_rejected() -> None:
    with pytest.raises(MigrateError) as exc_info:
        upgrade_v1_manifest(_sample_v1_manifest(), timestamp_utc="2027-01-01T12:00:00")
    assert exc_info.value.error_code == "invalid_timestamp"


def test_plain_english_summary_mode(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    manifest_path = _write_json(tmp_path / "pack.json", _sample_v1_manifest())
    rc = main([str(manifest_path), "--timestamp-utc", FIXED_TS])
    captured = capsys.readouterr()

    assert rc == 0
    assert "Smartscript-Depot Pack Migration" in captured.out
    assert f"Status: {STATUS_MIGRATED}" in captured.out
    assert f"Algorithm: {DEFAULT_PQC_ALG} (sha384)" in captured.out
    assert "SHA-384 Digest:" in captured.out
    assert "Backup:" in captured.out
