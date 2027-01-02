"""Behavioral tests for BH-SS5-1 live pack diff & upgrade safety preview CLI."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import diff_cli
from smartscript_depot.registry.compat_matrix_verifier import (
    PackCompatSpec,
    diff_pack_compat_specs,
)
from smartscript_depot.verification import (
    DEFAULT_PQC_ALG,
    generate_keypair,
    sign_pack_envelope,
)

_ETA_FORBIDDEN_RE = re.compile(r"\b(?:eta|remaining|estimated\s+time)\b", re.IGNORECASE)


def _assert_no_eta(text: str) -> None:
    match = _ETA_FORBIDDEN_RE.search(text)
    assert match is None, f"Forbidden ETA-like text found: {match.group(0)!r} in:\n{text}"


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _write_public_key_file(trust_dir: Path, key_id: str, public_key: bytes) -> Path:
    trust_dir.mkdir(parents=True, exist_ok=True)
    pk_path = trust_dir / f"{key_id}.pk.json"
    payload = {
        "schema_version": "smartscript.pqc_key.v1",
        "key_id": key_id,
        "alg": DEFAULT_PQC_ALG,
        "epoch": 1,
        "public_key_b64": base64.b64encode(public_key).decode("ascii"),
        "public_key_sha384": hashlib.sha384(public_key).hexdigest(),
    }
    pk_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return pk_path


def _sign_sidecar(pack_path: Path, *, secret_key: bytes, key_id: str) -> Path:
    envelope = sign_pack_envelope(
        pack_path.read_bytes(),
        secret_key=secret_key,
        key_id=key_id,
        alg=DEFAULT_PQC_ALG,
        deterministic=True,
    )
    sidecar = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    sidecar.write_text(json.dumps(envelope.to_dict(), indent=2, sort_keys=True), encoding="utf-8")
    return sidecar


def _base_manifest(*, version: str = "1.0.0", marker: Path | None = None) -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": "demo/upgrade-sample",
        "name": "Upgrade Sample",
        "version": version,
        "requires_python": ">=3.11",
        "abilities": ["s0_local"],
        "effect_row": ["read_only"],
        "input_schema": {
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 10},
            },
        },
        "dependencies": {"demo/helper": ">=1.0.0,<2.0.0"},
        "steps": [
            {
                "id": "inspect",
                "kind": "det",
                "ref": "s0:inspect",
                "depends_on": [],
                "params": {"marker": str(marker) if marker else "none"},
            }
        ],
    }


def test_compat_upgrade_diff_detects_dropped_and_gained_runtimes() -> None:
    old = PackCompatSpec(
        org="demo",
        name="tool",
        version="1.0.0",
        requires_python=">=3.11",
        dependencies={"demo/core": "^1.0.0", "demo/old": ">=0.1.0"},
    )
    new = PackCompatSpec(
        org="demo",
        name="tool",
        version="2.0.0",
        requires_python=">=3.12",
        dependencies={"demo/core": "^2.0.0", "demo/extra": ">=1.0.0"},
    )
    diff = diff_pack_compat_specs(old, new, target_runtimes=((3, 11), (3, 12), (3, 13)))
    assert diff.compatible is False
    assert diff.breaking is True
    assert diff.dropped_runtimes == ((3, 11),)
    assert diff.gained_runtimes == ()
    assert diff.added_dependencies == {"demo/extra": ">=1.0.0"}
    assert diff.removed_dependencies == {"demo/old": ">=0.1.0"}
    assert diff.changed_dependencies == {"demo/core": {"old": "^1.0.0", "new": "^2.0.0"}}

    payload = diff.to_dict()
    assert payload["dropped_runtimes"] == ["3.11"]
    assert payload["breaking"] is True


def test_compat_upgrade_diff_flags_downgrade_and_invalid_spec() -> None:
    old = PackCompatSpec(org="demo", name="tool", version="2.0.0", requires_python=">=3.12")
    new = PackCompatSpec(org="demo", name="tool", version="1.5.0", requires_python=">=3.11")
    diff = diff_pack_compat_specs(old, new)
    assert diff.breaking is True
    assert diff.gained_runtimes == ((3, 11),)
    assert any(i.kind == "version_downgrade" for i in diff.issues)

    bad = PackCompatSpec(org="demo", name="tool", version="2.1.0", requires_python=">>=bad")
    bad_diff = diff_pack_compat_specs(old, bad)
    assert bad_diff.breaking is True
    assert any(i.kind == "invalid_python_spec" for i in bad_diff.issues)


def test_safe_additive_upgrade_zero_execution(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    marker = tmp_path / "should_not_exist.txt"
    pack_a = _write_json(tmp_path / "a" / "pack.json", _base_manifest(version="1.0.0", marker=marker))

    manifest_b = _base_manifest(version="1.1.0", marker=marker)
    manifest_b["input_schema"]["properties"]["verbose"] = {"type": "boolean", "default": False}
    pack_b = _write_json(tmp_path / "b" / "pack.json", manifest_b)

    code = diff_cli.main(["diff", str(pack_a), str(pack_b), "--json"])
    assert code == 0
    assert not marker.exists()

    out = json.loads(capsys.readouterr().out)
    assert out["schema_version"] == diff_cli.DIFF_SCHEMA_VERSION
    assert out["generated_at_utc"].endswith("Z")
    assert out["verdict"] == diff_cli.VERDICT_SAFE
    assert out["capabilities_delta"]["has_escalation"] is False
    assert out["schema_delta"]["has_breaking"] is False
    assert out["trust_delta"]["digest_changed"] is True
    assert out["trust_delta"]["digest_algorithm"] == "sha384"


def test_privilege_escalation_and_fail_flag(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_a = _write_json(tmp_path / "a" / "pack.json", _base_manifest(version="1.0.0"))
    manifest_b = _base_manifest(version="1.1.0")
    manifest_b["effect_row"] = ["fs_write", "net", "process"]
    manifest_b["abilities"] = ["s0_local", "shell_exec"]
    pack_b = _write_json(tmp_path / "b" / "pack.json", manifest_b)

    code_warn = diff_cli.main([str(pack_a), str(pack_b)])
    human = capsys.readouterr().out
    assert code_warn == 0
    assert "[CAUTION]" in human
    assert "ESCALATION" in human
    _assert_no_eta(human)

    code_fail = diff_cli.main(["diff", str(pack_a), str(pack_b), "--fail-on-escalation", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code_fail == 1
    assert out["verdict"] == diff_cli.VERDICT_CAUTION
    assert out["capabilities_delta"]["has_escalation"] is True
    perms = {e["permission"] for e in out["capabilities_delta"]["escalations"]}
    assert {"fs_write", "net", "process", "shell_exec"}.issubset(perms)


def test_schema_and_compat_breaking_changes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_a = _write_json(tmp_path / "a" / "pack.json", _base_manifest(version="1.0.0"))
    manifest_b = _base_manifest(version="2.0.0")
    manifest_b["requires_python"] = ">=3.12"
    manifest_b["input_schema"] = {
        "type": "object",
        "required": ["query", "token"],
        "properties": {
            "query": {"type": "integer"},
            "token": {"type": "string"},
        },
    }
    manifest_b["dependencies"] = {"demo/helper": ">=2.0.0"}
    pack_b = _write_json(tmp_path / "b" / "pack.json", manifest_b)

    code = diff_cli.main(["diff", str(pack_a), str(pack_b), "--fail-on-breaking", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert code == 1
    assert out["verdict"] == diff_cli.VERDICT_BREAKING
    assert out["schema_delta"]["has_breaking"] is True
    kinds = {c["kind"] for c in out["schema_delta"]["breaking_changes"]}
    assert "input_required_added" in kinds
    assert "input_removed" in kinds
    assert "input_type_changed" in kinds
    assert "python_runtime_dropped" in kinds
    assert "dependency_constraint_changed" in kinds


def test_pqc_trust_downgrade_signer_change_and_revocation_block(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir = tmp_path / "trust"
    pk1, sk1 = generate_keypair(
        alg=DEFAULT_PQC_ALG,
        sk_seed=bytes(range(1, 33)),
        sk_prf=bytes(range(33, 65)),
        pk_seed=bytes(range(65, 97)),
    )
    pk2, sk2 = generate_keypair(
        alg=DEFAULT_PQC_ALG,
        sk_seed=bytes(range(101, 133)),
        sk_prf=bytes(range(133, 165)),
        pk_seed=bytes(range(165, 197)),
    )
    _write_public_key_file(trust_dir, "key-v1", pk1)
    _write_public_key_file(trust_dir, "key-v2", pk2)

    pack_a = _write_json(tmp_path / "a" / "pack.json", _base_manifest(version="1.0.0"))
    _sign_sidecar(pack_a, secret_key=sk1, key_id="key-v1")

    # 1. verified -> unsigned downgrade
    pack_b_unsigned = _write_json(tmp_path / "b_unsigned" / "pack.json", _base_manifest(version="1.1.0"))
    code_downgrade = diff_cli.main(
        ["diff", str(pack_a), str(pack_b_unsigned), "--trust-store-dir", str(trust_dir), "--json"]
    )
    out_downgrade = json.loads(capsys.readouterr().out)
    assert code_downgrade == 0
    assert out_downgrade["verdict"] == diff_cli.VERDICT_CAUTION
    assert out_downgrade["trust_delta"]["old_status"] == "verified"
    assert out_downgrade["trust_delta"]["new_status"] == "unsigned"
    assert out_downgrade["trust_delta"]["downgraded"] is True

    # 2. signer key change (still verified)
    pack_b_key2 = _write_json(tmp_path / "b_key2" / "pack.json", _base_manifest(version="1.1.0"))
    _sign_sidecar(pack_b_key2, secret_key=sk2, key_id="key-v2")
    code_key_change = diff_cli.main(
        ["diff", str(pack_a), str(pack_b_key2), "--trust-store-dir", str(trust_dir), "--json"]
    )
    out_key_change = json.loads(capsys.readouterr().out)
    assert code_key_change == 0
    assert out_key_change["trust_delta"]["signer_key_changed"] is True
    assert out_key_change["verdict"] == diff_cli.VERDICT_CAUTION

    # 3. revoked signer via --revocation-log -> blocked (exit 1)
    rev_log = _write_json(tmp_path / "revocations.json", {"revoked_key_ids": ["key-v2"]})
    code_revoked = diff_cli.main(
        [
            "diff",
            str(pack_a),
            str(pack_b_key2),
            "--trust-store-dir",
            str(trust_dir),
            "--revocation-log",
            str(rev_log),
            "--json",
        ]
    )
    out_revoked = json.loads(capsys.readouterr().out)
    assert code_revoked == 1
    assert out_revoked["verdict"] == diff_cli.VERDICT_BLOCKED
    assert out_revoked["trust_delta"]["new_status"] == "revoked"
    assert out_revoked["trust_delta"]["blocked"] is True

    # 4. tampered manifest -> invalid_signature -> blocked (exit 1)
    tampered_manifest = _base_manifest(version="1.2.0")
    pack_b_key2.write_text(json.dumps(tampered_manifest, indent=2, sort_keys=True), encoding="utf-8")
    code_invalid = diff_cli.main(
        ["diff", str(pack_a), str(pack_b_key2), "--trust-store-dir", str(trust_dir), "--json"]
    )
    out_invalid = json.loads(capsys.readouterr().out)
    assert code_invalid == 1
    assert out_invalid["verdict"] == diff_cli.VERDICT_BLOCKED
    assert out_invalid["trust_delta"]["new_status"] == "invalid_signature"


def test_missing_pack_returns_nonzero_exit(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack_a = _write_json(tmp_path / "a" / "pack.json", _base_manifest(version="1.0.0"))
    missing = tmp_path / "does_not_exist.json"
    code = diff_cli.main(["diff", str(pack_a), str(missing), "--json"])
    assert code == 1
    err = json.loads(capsys.readouterr().err)
    assert err["ok"] is False
