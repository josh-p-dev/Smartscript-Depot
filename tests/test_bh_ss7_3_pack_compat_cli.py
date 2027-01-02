"""Live tests for the standalone Pack Runtime Compatibility Matrix CLI (BH-SS7-3 #407)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import compat_cli
from smartscript_depot.verification.pqc_envelope import (
    PACK_ENVELOPE_SCHEMA_VERSION,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _sign_sidecar(pack_path: Path, *, secret_key: bytes, key_id: str = "test-key-v2") -> Path:
    raw = pack_path.read_bytes()
    envelope = sign_pack_envelope(
        raw,
        secret_key=secret_key,
        key_id=key_id,
        alg="slh-dsa-shake-256f",
        digest_alg="sha384",
        deterministic=True,
    )
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    _write_json(sidecar, envelope.to_dict())
    return sidecar


@pytest.fixture(scope="module")
def slh_dsa_sk() -> bytes:
    _pk, sk = generate_keypair(alg="slh-dsa-shake-256f")
    return sk


def test_compatible_pack_has_zero_hints(tmp_path: Path, slh_dsa_sk: bytes) -> None:
    pack_path = _write_json(
        tmp_path / "good.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "acme/good-pack",
            "version": "1.2.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [{"id": "s1", "kind": "transform", "params": {"mode": "clean"}}],
        },
    )
    _sign_sidecar(pack_path, secret_key=slh_dsa_sk)

    report = compat_cli.audit_compatibility([str(pack_path)])
    assert report["schema_version"] == compat_cli.COMPAT_SCHEMA_VERSION
    assert report["overall_compatible"] is True
    assert report["summary"] == {
        "total": 1,
        "compatible": 1,
        "warn": 0,
        "incompatible": 0,
        "matrix_issues": 0,
    }
    rec = report["packs"][0]
    assert rec["pack_id"] == "acme/good-pack"
    assert rec["status"] == compat_cli.PACK_STATUS_COMPATIBLE
    assert rec["envelope_status"] == compat_cli.ENVELOPE_STATUS_V2_PQC
    assert rec["runtimes"] == {"3.11": True, "3.12": True, "3.13": True}
    assert rec["migration_hints"] == []


def test_incompatible_python_constraint_flagged(tmp_path: Path, slh_dsa_sk: bytes) -> None:
    pack_path = _write_json(
        tmp_path / "old_py.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "acme/legacy-py",
            "version": "1.0.0",
            "requires_python": "==3.9.*",
            "capabilities": ["read_only"],
            "steps": [],
        },
    )
    _sign_sidecar(pack_path, secret_key=slh_dsa_sk)

    report = compat_cli.audit_compatibility([str(pack_path)])
    assert report["overall_compatible"] is False
    rec = report["packs"][0]
    assert rec["status"] == compat_cli.PACK_STATUS_INCOMPATIBLE
    assert rec["runtimes"] == {"3.11": False, "3.12": False, "3.13": False}
    assert any("requires_python" in hint for hint in rec["migration_hints"])


def test_legacy_ed25519_and_v1_envelope_hints(tmp_path: Path) -> None:
    ed_pack = _write_json(
        tmp_path / "ed.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "acme/ed-pack",
            "version": "1.0.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [],
        },
    )
    _write_json(
        ed_pack.with_suffix(ed_pack.suffix + ".envelope.json"),
        {
            "schema_version": PACK_ENVELOPE_SCHEMA_VERSION,
            "alg": "ed25519",
            "digest_alg": "sha256",
            "key_id": "legacy-key",
            "signature_b64": "AAAA",
        },
    )

    v1_pack = _write_json(
        tmp_path / "v1.smartscript.json",
        {
            "schema_version": "smartscript.v1",
            "id": "acme/v1-pack",
            "version": "0.9.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [],
        },
    )
    _write_json(
        v1_pack.with_suffix(v1_pack.suffix + ".envelope.json"),
        {
            "schema_version": "1.0",
            "alg": "slh-dsa-shake-256f",
            "digest_alg": "sha384",
            "key_id": "old-schema-key",
            "signature_b64": "AAAA",
        },
    )

    report = compat_cli.audit_compatibility([str(tmp_path)])
    by_id = {p["pack_id"]: p for p in report["packs"]}

    ed_rec = by_id["acme/ed-pack"]
    assert ed_rec["envelope_status"] == compat_cli.ENVELOPE_STATUS_DEPRECATED_ALG
    assert ed_rec["status"] == compat_cli.PACK_STATUS_WARN
    assert any("ed25519" in h.lower() and "packenvelopev2" in h.lower() for h in ed_rec["migration_hints"])

    v1_rec = by_id["acme/v1-pack"]
    assert v1_rec["envelope_status"] == compat_cli.ENVELOPE_STATUS_LEGACY
    assert v1_rec["status"] == compat_cli.PACK_STATUS_WARN
    assert any("smartscript.v2" in h for h in v1_rec["migration_hints"])
    assert any("packenvelopev2" in h.lower() for h in v1_rec["migration_hints"])


def test_unsigned_pack_flagged_with_signing_hint(tmp_path: Path) -> None:
    pack_path = _write_json(
        tmp_path / "unsigned.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "acme/unsigned",
            "version": "1.0.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [],
        },
    )

    report = compat_cli.audit_compatibility([str(pack_path)])
    rec = report["packs"][0]
    assert rec["envelope_status"] == compat_cli.ENVELOPE_STATUS_UNSIGNED
    assert rec["status"] == compat_cli.PACK_STATUS_WARN
    assert any("fips 205" in h.lower() for h in rec["migration_hints"])


def test_undeclared_elevated_capability_flagged(tmp_path: Path, slh_dsa_sk: bytes) -> None:
    pack_path = _write_json(
        tmp_path / "sneaky.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "acme/sneaky-proc",
            "version": "1.0.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [
                {
                    "id": "exec_step",
                    "kind": "shell",
                    "params": {"command": "echo hello"},
                },
                {
                    "id": "fetch_step",
                    "kind": "http_get",
                    "params": {"url": "https://example.invalid"},
                },
            ],
        },
    )
    _sign_sidecar(pack_path, secret_key=slh_dsa_sk)

    report = compat_cli.audit_compatibility([str(pack_path)])
    rec = report["packs"][0]
    assert rec["status"] == compat_cli.PACK_STATUS_WARN
    assert "process" in rec["inferred_effects"]
    assert "net" in rec["inferred_effects"]
    assert any(
        "declare elevated effects" in h.lower() and "process" in h.lower() and "net" in h.lower()
        for h in rec["migration_hints"]
    )


def test_cross_pack_dependency_conflict_detected(tmp_path: Path, slh_dsa_sk: bytes) -> None:
    base = _write_json(
        tmp_path / "base.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "org-a/shared-lib",
            "version": "1.0.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [],
        },
    )
    consumer = _write_json(
        tmp_path / "consumer.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "org-b/consumer",
            "version": "1.0.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "dependencies": {"org-a/shared-lib": ">=2.0.0"},
            "steps": [],
        },
    )
    _sign_sidecar(base, secret_key=slh_dsa_sk)
    _sign_sidecar(consumer, secret_key=slh_dsa_sk)

    report = compat_cli.audit_compatibility([str(tmp_path)])
    assert report["overall_compatible"] is False
    assert report["summary"]["matrix_issues"] >= 1
    assert any(i["kind"] == "cross_org_version_conflict" for i in report["matrix_issues"])
    by_id = {p["pack_id"]: p for p in report["packs"]}
    assert by_id["org-b/consumer"]["status"] == compat_cli.PACK_STATUS_INCOMPATIBLE
    assert any("shared-lib" in h for h in by_id["org-b/consumer"]["migration_hints"])


def test_cli_plain_english_json_strict_and_airlock(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(
        tmp_path / "unsigned.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "acme/cli-test",
            "version": "1.0.0",
            "requires_python": ">=3.11",
            "capabilities": ["read_only"],
            "steps": [],
        },
    )

    rc_plain = compat_cli.main(["compat", str(pack_path)])
    plain_out = capsys.readouterr().out
    assert rc_plain == 0
    assert "Pack Compatibility Matrix" in plain_out
    assert "acme/cli-test" in plain_out
    assert "Migration Hints:" in plain_out

    rc_json = compat_cli.main([str(pack_path), "--json", "--python", "3.11", "--python", "3.12"])
    parsed = json.loads(capsys.readouterr().out)
    assert rc_json == 0
    assert parsed["schema_version"] == compat_cli.COMPAT_SCHEMA_VERSION
    assert parsed["target_runtimes"] == ["3.11", "3.12"]
    assert parsed["packs"][0]["pack_id"] == "acme/cli-test"

    rc_strict = compat_cli.main([str(pack_path), "--strict"])
    capsys.readouterr()
    assert rc_strict == 1

    rc_fail_incompat_on_warn = compat_cli.main([str(pack_path), "--fail-on-incompatible"])
    capsys.readouterr()
    assert rc_fail_incompat_on_warn == 0

    rc_trav = compat_cli.main(["../escape/pack.json", "--json"])
    err_payload = json.loads(capsys.readouterr().err)
    assert rc_trav == 1
    assert err_payload["error_code"] == "entry_point_airlock"


def test_default_pack_registry_discovery_runs_cleanly(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = compat_cli.main(["--json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["schema_version"] == compat_cli.COMPAT_SCHEMA_VERSION
    assert parsed["summary"]["total"] >= 1
    assert isinstance(parsed["packs"], list)
    assert isinstance(parsed["matrix"], list)
