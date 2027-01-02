"""Behavioral tests for BH-SS3-1 live pack dry-run & permission/trust planner CLI."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import plan_cli, trust_cli
from smartscript_depot.explain import (
    build_dry_run_plan,
    extract_input_requirements,
    format_rich_dry_run_plan,
)
from smartscript_depot.verification import (
    DEFAULT_PQC_ALG,
    generate_keypair,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import (
    load_public_key,
    rotate_signing_epoch,
    sign_pack_file,
)

_ETA_FORBIDDEN_RE = re.compile(r"\b(?:eta|remaining|estimated\s+time)\b", re.IGNORECASE)


def _assert_no_eta(text: str) -> None:
    match = _ETA_FORBIDDEN_RE.search(text)
    assert match is None, f"Forbidden ETA-like text found: {match.group(0)!r} in:\n{text}"


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _create_rotated_trust_store(store_dir: Path, *, key_id: str) -> dict[str, Any]:
    store_dir.mkdir(parents=True, exist_ok=True)
    return rotate_signing_epoch(
        store_dir,
        current_epoch=0,
        key_id=key_id,
        sk_seed=bytes(range(10, 42)),
        sk_prf=bytes(range(42, 74)),
        pk_seed=bytes(range(74, 106)),
    )


def _sample_manifest(marker_path: Path | None = None) -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": "demo/planner-sample",
        "uri": "depot://demo/planner-sample",
        "name": "Planner Sample",
        "version": "1.2.3",
        "description": "Sample manifest verifying DAG ordering and dry-run guarantees.",
        "abilities": ["s0_local", "s1_gate"],
        "effect_row": ["read_only", "fs_write"],
        "uses": ["depot://library/barge-in-turn"],
        "input_schema": {
            "type": "object",
            "required": ["target_path"],
            "properties": {
                "target_path": {
                    "type": "string",
                    "description": "Target path to inspect.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["fast", "deep"],
                    "default": "fast",
                },
            },
        },
        "steps": [
            {
                "id": "finalize",
                "kind": "det",
                "ref": "fs:write_report",
                "depends_on": ["analyze"],
                "params": {"marker": str(marker_path) if marker_path else "report.json"},
            },
            {
                "id": "fetch",
                "kind": "det",
                "ref": "http_get",
                "depends_on": [],
                "params": {},
            },
            {
                "id": "analyze",
                "kind": "det",
                "ref": "s0:analyze",
                "depends_on": ["fetch"],
                "params": {},
            },
        ],
    }


def _sign_pack_sidecar(pack_path: Path, *, secret_key: bytes, key_id: str, alg: str = DEFAULT_PQC_ALG) -> Path:
    raw_bytes = pack_path.read_bytes()
    envelope = sign_pack_envelope(
        raw_bytes,
        secret_key=secret_key,
        key_id=key_id,
        alg=alg,
        deterministic=True,
    )
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sidecar.write_text(json.dumps(envelope.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    return sidecar


@pytest.fixture(scope="module")
def slh_dsa_keypair() -> tuple[bytes, bytes]:
    return generate_keypair(DEFAULT_PQC_ALG)


def test_builtin_library_pack_plan_subcommand_and_direct_text_and_json(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc_sub = plan_cli.main(["plan", "depot://library/barge-in-turn"])
    assert rc_sub == 0
    sub_out = capsys.readouterr().out
    assert "Dry Run Plan: depot://library/barge-in-turn" in sub_out
    assert "Dry Run: 0 steps executed" in sub_out
    assert "status: unsigned" in sub_out
    assert "[required] current_state" in sub_out
    assert "[required] event_type" in sub_out
    assert "s0_local" in sub_out
    assert "Extends: depot://bases/3gear-core" in sub_out
    assert "Aggregate Effects: net, process" in sub_out
    _assert_no_eta(sub_out)

    rc_direct = plan_cli.main(["depot://library/barge-in-turn", "--json"])
    assert rc_direct == 0
    direct_out = capsys.readouterr().out
    payload = json.loads(direct_out)
    assert payload["schema_version"] == plan_cli.PLAN_SCHEMA_VERSION
    assert payload["dry_run"] is True
    assert payload["steps_executed"] == 0
    assert payload["pack"]["id"] == "library/barge-in-turn"
    assert payload["trust"]["status"] == "unsigned"
    assert len(payload["trust"]["payload_sha384"]) == 96
    assert payload["trust"]["revoked"] is False
    req_names = [item["name"] for item in payload["inputs"]["required"]]
    assert "current_state" in req_names
    assert "event_type" in req_names
    assert "s0_local" in payload["capabilities"]["abilities"]
    _assert_no_eta(direct_out)


def test_verified_fips205_signed_pack_strict_pqc_passes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir = tmp_path / "trust_keys"
    rotated = _create_rotated_trust_store(trust_dir, key_id="signer-alpha")
    pack_path = _write_json(tmp_path / "packs" / "signed.smartscript.json", _sample_manifest())
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        deterministic=True,
    )

    rc = plan_cli.main(
        [
            "plan",
            str(pack_path),
            "--trust-store-dir",
            str(trust_dir),
            "--strict-pqc",
            "--json",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    plan = json.loads(out)
    assert plan["trust"]["status"] == "verified"
    assert plan["trust"]["key_id"] == "signer-alpha"
    assert plan["trust"]["algorithm"] == DEFAULT_PQC_ALG
    assert plan["trust"]["revoked"] is False
    assert len(plan["trust"]["payload_sha384"]) == 96
    _assert_no_eta(out)


def test_unsigned_pack_default_ok_and_strict_pqc_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(tmp_path / "unsigned.smartscript.json", _sample_manifest())

    assert plan_cli.main([str(pack_path), "--json"]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["trust"]["status"] == "unsigned"

    rc_strict = plan_cli.main([str(pack_path), "--strict-pqc", "--json"])
    assert rc_strict != 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["trust"]["status"] == "unsigned"
    assert "strict_pqc_rejected" in captured.err


def test_tampered_pack_invalid_signature_fails_strict_pqc(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir = tmp_path / "trust_keys"
    rotated = _create_rotated_trust_store(trust_dir, key_id="signer-alpha")
    pack_path = _write_json(tmp_path / "tampered.smartscript.json", _sample_manifest())
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        deterministic=True,
    )

    # Tamper with pack content after signing.
    tampered = json.loads(pack_path.read_text(encoding="utf-8"))
    tampered["description"] = "Tampered after signing."
    pack_path.write_text(json.dumps(tampered, indent=2, sort_keys=True), encoding="utf-8")

    rc = plan_cli.main(
        [
            str(pack_path),
            "--trust-store-dir",
            str(trust_dir),
            "--strict-pqc",
            "--json",
        ]
    )
    assert rc != 0
    captured = capsys.readouterr()
    plan = json.loads(captured.out)
    assert plan["trust"]["status"] == "invalid_signature"
    assert plan["trust"]["revoked"] is False
    _assert_no_eta(captured.out)


def test_untrusted_key_fails_strict_pqc(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
    capsys: pytest.CaptureFixture[str],
) -> None:
    _public_key, secret_key = slh_dsa_keypair
    pack_path = _write_json(tmp_path / "untrusted.smartscript.json", _sample_manifest())
    _sign_pack_sidecar(pack_path, secret_key=secret_key, key_id="unknown-signer")

    trust_dir = tmp_path / "empty_trust_keys"
    trust_dir.mkdir(parents=True, exist_ok=True)

    rc = plan_cli.main(
        [
            str(pack_path),
            "--trust-store-dir",
            str(trust_dir),
            "--strict-pqc",
            "--json",
        ]
    )
    assert rc != 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["trust"]["status"] == "untrusted_key"
    assert plan["trust"]["key_id"] == "unknown-signer"


def test_revoked_signer_via_trust_cli_store_and_revocation_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir = tmp_path / "trust_keys"
    rotated = _create_rotated_trust_store(trust_dir, key_id="signer-revoked")
    pack_path = _write_json(tmp_path / "revoked.smartscript.json", _sample_manifest())
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        deterministic=True,
    )
    public_key, _key_id, _alg = load_public_key(rotated["public_key_path"])

    store_path = tmp_path / "trust_store.json"
    pk_digest = hashlib.sha384(public_key).hexdigest()
    assert (
        trust_cli.main(
            [
                "pin",
                "--store",
                str(store_path),
                "--key-id",
                "signer-revoked",
                "--algorithm",
                DEFAULT_PQC_ALG,
                "--digest",
                pk_digest,
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    assert (
        trust_cli.main(
            [
                "revoke",
                "--store",
                str(store_path),
                "--key-id",
                "signer-revoked",
                "--reason",
                "compromised_key_test",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    rc = plan_cli.main(
        [
            "plan",
            str(pack_path),
            "--trust-store",
            str(store_path),
            "--trust-store-dir",
            str(trust_dir),
            "--strict-pqc",
            "--json",
        ]
    )
    assert rc != 0
    captured = capsys.readouterr()
    plan = json.loads(captured.out)
    assert plan["trust"]["status"] == "revoked"
    assert plan["trust"]["revoked"] is True
    assert "revoked" in plan["trust"]["reason"].lower()
    _assert_no_eta(captured.out)


def test_airlock_rejects_traversal_and_disallowed_suffix(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    traversal_uri = "depot://" + "library/../../secret.json"
    assert plan_cli.main([traversal_uri, "--json"]) != 0
    err_uri = capsys.readouterr().err
    assert "entry_point_airlock" in err_uri

    traversal_path = "packs" + "/../" + "secret.json"
    assert plan_cli.main([traversal_path, "--json"]) != 0
    err_path = capsys.readouterr().err
    assert "entry_point_airlock" in err_path

    bad_file = tmp_path / "notes.txt"
    bad_file.write_text("not a manifest", encoding="utf-8")
    assert plan_cli.main([str(bad_file), "--json"]) != 0
    err_suffix = capsys.readouterr().err
    assert "entry_point_airlock" in err_suffix


def test_dag_ordering_capabilities_registry_root_inheritance_and_zero_execution(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker = tmp_path / "should_never_be_created.marker"
    custom_root = tmp_path / "custom_packs"
    _write_json(
        custom_root / "base.smartscript.json",
        {
            "schema_version": "smartscript.v2",
            "id": "custom/base",
            "abilities": ["s0_local"],
            "steps": [
                {"id": "init", "kind": "det", "ref": "s0:init", "depends_on": []},
            ],
        },
    )
    child_manifest = _sample_manifest(marker)
    child_manifest["id"] = "custom/child"
    child_manifest["extends"] = "depot://custom/base"
    child_manifest["steps"][1]["depends_on"] = ["init"]
    _write_json(custom_root / "child.smartscript.json", child_manifest)

    rc = plan_cli.main(
        [
            "plan",
            "depot://custom/child",
            "--registry-root",
            f"custom={custom_root}",
            "--json",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    plan = json.loads(out)

    # Zero execution proof
    assert plan["dry_run"] is True
    assert plan["steps_executed"] == 0
    assert not marker.exists()

    # Topological order includes inherited step before dependents
    step_ids = [step["id"] for step in plan["steps"]]
    assert step_ids == ["init", "fetch", "analyze", "finalize"]

    # Effects & capabilities
    effects = set(plan["capabilities"]["aggregate_effects"])
    assert {"fs_write", "net"}.issubset(effects)
    assert "s0_local" in plan["capabilities"]["abilities"]
    _assert_no_eta(out)


def test_explain_helpers_infer_inputs_and_format_rich_plan() -> None:
    manifest = {
        "id": "helper/inferred",
        "version": "0.2.0",
        "params": {"retries": 3},
        "steps": [
            {
                "id": "run_step",
                "kind": "det",
                "ref": "cmd:echo",
                "params": {"msg": "{{input.greeting}}", "target": "${destination}"},
                "depends_on": [],
            }
        ],
    }
    reqs = extract_input_requirements(manifest)
    assert reqs["source"] == "inferred"
    assert {item["name"] for item in reqs["required"]} == {"greeting", "destination"}
    assert [item["name"] for item in reqs["optional"]] == ["retries"]

    plan = build_dry_run_plan(manifest, manifest["steps"])
    rendered = format_rich_dry_run_plan(plan)
    assert "Dry Run: 0 steps executed" in rendered
    assert "process" in rendered
    assert "greeting" in rendered
    _assert_no_eta(rendered)
