"""Tests for SS-W15-3 schema migration verifier and canonical SHA-384 integration."""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core.canonical import (
    canonical_json_bytes,
    canonical_json_str,
    canonicalize_and_verify_manifest,
    sha256_canonical,
    sha384_canonical,
    sign_hmac,
    verify_hmac,
)
from smartscript_depot.packaging.schema_migration_verifier import (
    LATEST_SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    SchemaMigrationReceipt,
    migrate_pack_manifest,
    verify_schema_migration_compatibility,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "smartscript_depot"
_FORBIDDEN_IMPORT = "fractal" + "pus"


def _is_lower_hex(value: str, expected_len: int) -> bool:
    return len(value) == expected_len and all(ch in "0123456789abcdef" for ch in value)


def test_supported_and_latest_schema_version_constants() -> None:
    assert SUPPORTED_SCHEMA_VERSIONS == ("v1", "v2", "v2.1")
    assert LATEST_SCHEMA_VERSION == "v2.1"


def test_v1_to_v2_1_migration_defaults_and_receipt_round_trip() -> None:
    steps = [
        {"id": "step-1", "action": "fetch", "args": {"timeout": 10}},
        {"id": "step-2", "action": "transform", "args": {"mode": "strict"}},
    ]
    manifest_v1: dict[str, Any] = {
        "schema_version": "v1",
        "name": "demo-pack",
        "version": "1.2.3",
        "steps": steps,
    }

    receipt = verify_schema_migration_compatibility(manifest_v1)
    assert isinstance(receipt, SchemaMigrationReceipt)
    assert receipt.source_version == "v1"
    assert receipt.target_version == "v2.1"
    assert receipt.compatible is True
    assert receipt.idempotent is True
    assert receipt.errors == ()
    assert receipt.migration_path == ("v1", "v2", "v2.1")
    assert _is_lower_hex(receipt.canonical_digest, 96)
    assert receipt.migrated_digest == receipt.canonical_digest

    migrated = receipt.migrated_manifest
    assert migrated is not None
    assert migrated["schema_version"] == "v2.1"
    assert migrated["name"] == "demo-pack"
    assert migrated["version"] == "1.2.3"
    assert migrated["steps"] == steps
    assert migrated["capabilities"] == []
    assert migrated["metadata"] == {}
    assert "name" in receipt.preserved_fields
    assert "version" in receipt.preserved_fields
    assert "steps" in receipt.preserved_fields

    as_dict = receipt.to_dict()
    round_tripped = json.loads(json.dumps(as_dict, sort_keys=True))
    assert round_tripped == as_dict
    assert round_tripped["migration_path"] == ["v1", "v2", "v2.1"]
    assert round_tripped["canonical_digest"] == receipt.canonical_digest
    assert round_tripped["migrated_digest"] == receipt.migrated_digest


def test_v1_to_v2_1_preserves_existing_id_capabilities_and_metadata() -> None:
    manifest_v1: dict[str, Any] = {
        "schema_version": "v1",
        "id": "pack-alpha-01",
        "version": "0.4.0",
        "steps": [{"id": "s1", "op": "noop"}],
        "capabilities": ["fs.read", "net.none"],
        "metadata": {"author": "ci-bot", "tier": 2, "tags": ["stable", "offline"]},
    }

    receipt = verify_schema_migration_compatibility(manifest_v1)
    assert receipt.compatible is True
    assert receipt.idempotent is True
    assert receipt.migration_path == ("v1", "v2", "v2.1")
    assert receipt.migrated_manifest is not None
    assert receipt.migrated_manifest["id"] == "pack-alpha-01"
    assert receipt.migrated_manifest["capabilities"] == ["fs.read", "net.none"]
    assert receipt.migrated_manifest["metadata"] == {
        "author": "ci-bot",
        "tier": 2,
        "tags": ["stable", "offline"],
    }


def test_v2_to_v2_1_migration_lossless() -> None:
    manifest_v2: dict[str, Any] = {
        "schema_version": "v2",
        "name": "v2-pack",
        "id": "v2-pack-id",
        "version": "2.0.1",
        "steps": [{"id": "a", "run": "first"}, {"id": "b", "run": "second"}],
        "capabilities": ["cache.local"],
        "metadata": {"origin": "unit-test", "nested": {"k": [1, 2, 3]}},
    }

    receipt = verify_schema_migration_compatibility(manifest_v2)
    assert receipt.compatible is True
    assert receipt.idempotent is True
    assert receipt.errors == ()
    assert receipt.migration_path == ("v2", "v2.1")
    assert _is_lower_hex(receipt.canonical_digest, 96)
    assert receipt.migrated_digest == receipt.canonical_digest
    assert receipt.migrated_manifest == {
        **manifest_v2,
        "schema_version": "v2.1",
    }


def test_already_v2_1_manifest_is_exact_and_idempotent() -> None:
    manifest_v2_1: dict[str, Any] = {
        "schema_version": "v2.1",
        "name": "current-pack",
        "version": "2.1.0",
        "steps": [{"id": "only", "kind": "leaf"}],
        "capabilities": ["pure"],
        "metadata": {"owner": "core"},
    }

    receipt = verify_schema_migration_compatibility(manifest_v2_1)
    assert receipt.compatible is True
    assert receipt.idempotent is True
    assert receipt.errors == ()
    assert receipt.migration_path == ("v2.1",)
    assert receipt.migrated_manifest == manifest_v2_1

    remigrated = migrate_pack_manifest(receipt.migrated_manifest, target_version="v2.1")
    assert remigrated == manifest_v2_1
    assert sha384_canonical(remigrated) == receipt.canonical_digest


def test_v1_to_v2_intermediate_target_migration() -> None:
    manifest_v1: dict[str, Any] = {
        "schema_version": "v1",
        "name": "mid-pack",
        "steps": [{"id": "s1"}],
    }

    receipt = verify_schema_migration_compatibility(manifest_v1, target_version="v2")
    assert receipt.compatible is True
    assert receipt.idempotent is True
    assert receipt.migration_path == ("v1", "v2")
    assert receipt.migrated_manifest is not None
    assert receipt.migrated_manifest["schema_version"] == "v2"
    assert receipt.migrated_manifest["capabilities"] == []


@pytest.mark.parametrize("source_version", ["v1", "v2"])
def test_custom_extra_fields_are_preserved_without_drop(source_version: str) -> None:
    manifest: dict[str, Any] = {
        "schema_version": source_version,
        "name": "custom-pack",
        "steps": [{"id": "s1"}],
        "x_custom_flag": True,
        "x_annotations": {"reviewers": ["alice", "bob"], "score": 9.5},
        "legacy_notes": ["kept", "in-order"],
    }

    receipt = verify_schema_migration_compatibility(manifest)
    assert receipt.compatible is True
    assert receipt.idempotent is True
    assert receipt.migrated_manifest is not None
    assert receipt.migrated_manifest["x_custom_flag"] is True
    assert receipt.migrated_manifest["x_annotations"] == {
        "reviewers": ["alice", "bob"],
        "score": 9.5,
    }
    assert receipt.migrated_manifest["legacy_notes"] == ["kept", "in-order"]
    for key in ("x_custom_flag", "x_annotations", "legacy_notes"):
        assert key in receipt.preserved_fields


def _assert_rejected(receipt: SchemaMigrationReceipt) -> None:
    assert receipt.compatible is False
    assert receipt.idempotent is False
    assert len(receipt.errors) > 0
    assert receipt.migrated_manifest is None
    assert receipt.canonical_digest == ""
    assert receipt.migrated_digest == ""


@pytest.mark.parametrize("bad_version", ["v99", "", None, 123])
def test_verify_rejects_unknown_source_schema_version(bad_version: Any) -> None:
    manifest: dict[str, Any] = {
        "schema_version": bad_version,
        "name": "bad-ver",
        "steps": [],
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


@pytest.mark.parametrize("bad_target", ["v99", "", None])
def test_verify_rejects_unsupported_target_version(bad_target: Any) -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "good-src",
        "steps": [],
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest, target_version=bad_target))


def test_verify_rejects_downgrade_attempt() -> None:
    manifest_v2_1: dict[str, Any] = {
        "schema_version": "v2.1",
        "name": "modern-pack",
        "steps": [{"id": "s1"}],
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest_v2_1, target_version="v1"))


@pytest.mark.parametrize(
    "identity_fields",
    [
        {},
        {"name": ""},
        {"name": "   "},
        {"id": ""},
        {"id": "   "},
        {"name": "", "id": "   "},
        {"name": 123, "id": None},
    ],
)
def test_verify_rejects_missing_or_blank_identity(identity_fields: dict[str, Any]) -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "steps": [{"id": "s1"}],
        **identity_fields,
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


@pytest.mark.parametrize("bad_steps", [None, "not-a-list", {}, b"steps", 42])
def test_verify_rejects_missing_or_invalid_steps(bad_steps: Any) -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "bad-steps",
        "steps": bad_steps,
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


def test_verify_rejects_absent_steps_key() -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "no-steps",
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


@pytest.mark.parametrize("bad_caps", ["not-a-list", 123, {"a": 1}, b"cap"])
def test_verify_rejects_invalid_capabilities(bad_caps: Any) -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "bad-caps",
        "steps": [],
        "capabilities": bad_caps,
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


@pytest.mark.parametrize("bad_meta", ["not-a-dict", ["a"], 99])
def test_verify_rejects_invalid_metadata(bad_meta: Any) -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "bad-meta",
        "steps": [],
        "metadata": bad_meta,
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


@pytest.mark.parametrize("bad_payload", [None, [], "hello", 42])
def test_verify_rejects_non_mapping_payloads(bad_payload: Any) -> None:
    _assert_rejected(verify_schema_migration_compatibility(bad_payload))


@pytest.mark.parametrize("non_finite", [float("nan"), float("inf"), float("-inf")])
def test_verify_rejects_non_finite_floats_in_metadata(non_finite: float) -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "nan-meta",
        "steps": [],
        "metadata": {"threshold": non_finite},
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


def test_verify_rejects_non_json_serializable_objects() -> None:
    manifest: dict[str, Any] = {
        "schema_version": "v1",
        "name": "obj-meta",
        "steps": [],
        "metadata": {"raw": object()},
    }
    _assert_rejected(verify_schema_migration_compatibility(manifest))


@pytest.mark.parametrize(
    ("manifest", "target_version"),
    [
        (None, "v2.1"),
        (["not", "a", "mapping"], "v2.1"),
        ({"schema_version": "v99", "name": "p", "steps": []}, "v2.1"),
        ({"schema_version": "v1", "name": "p", "steps": []}, "v99"),
        ({"schema_version": "v2.1", "name": "p", "steps": []}, "v1"),
        ({"schema_version": "v1", "steps": []}, "v2.1"),
        ({"schema_version": "v1", "name": "p", "steps": "bad"}, "v2.1"),
        ({"schema_version": "v1", "name": "p", "steps": [], "metadata": {"x": float("nan")}}, "v2.1"),
        ({"schema_version": "v1", "name": "p", "steps": [], "metadata": {"x": object()}}, "v2.1"),
    ],
)
def test_migrate_pack_manifest_raises_value_error_fail_closed(
    manifest: Any,
    target_version: str,
) -> None:
    with pytest.raises(ValueError):
        migrate_pack_manifest(manifest, target_version=target_version)


def test_sha384_digest_invariant_under_dict_key_insertion_order() -> None:
    manifest_a: dict[str, Any] = {
        "schema_version": "v1",
        "name": "order-pack",
        "version": "1.0.0",
        "steps": [{"b": 2, "a": 1}],
        "metadata": {"z": True, "a": {"y": 2, "x": 1}},
        "extra_beta": 2,
        "extra_alpha": 1,
    }
    manifest_b: dict[str, Any] = {
        "extra_alpha": 1,
        "extra_beta": 2,
        "metadata": {"a": {"x": 1, "y": 2}, "z": True},
        "steps": [{"a": 1, "b": 2}],
        "version": "1.0.0",
        "name": "order-pack",
        "schema_version": "v1",
    }

    receipt_a = verify_schema_migration_compatibility(manifest_a)
    receipt_b = verify_schema_migration_compatibility(manifest_b)
    assert receipt_a.compatible is True
    assert receipt_b.compatible is True
    assert receipt_a.canonical_digest == receipt_b.canonical_digest
    assert receipt_a.migrated_digest == receipt_b.migrated_digest

    remigrated = migrate_pack_manifest(receipt_a.migrated_manifest)
    assert sha384_canonical(remigrated) == receipt_a.canonical_digest


def test_canonical_sha384_matches_hashlib_and_receipt_digest() -> None:
    sample: dict[str, Any] = {
        "schema_version": "v1",
        "name": "canon-pack",
        "version": "0.1.0",
        "steps": [{"id": "step-1", "count": 3}],
        "metadata": {"k": "v"},
    }
    receipt = verify_schema_migration_compatibility(sample)
    assert receipt.compatible is True
    assert receipt.migrated_manifest is not None

    expected = hashlib.sha384(canonical_json_bytes(receipt.migrated_manifest)).hexdigest()
    actual = sha384_canonical(receipt.migrated_manifest)
    assert _is_lower_hex(actual, 96)
    assert actual == expected
    assert actual == receipt.canonical_digest


@pytest.mark.parametrize("source_version", ["v1", "v2", "v2.1"])
def test_canonicalize_and_verify_manifest_valid(source_version: str) -> None:
    manifest: dict[str, Any] = {
        "schema_version": source_version,
        "name": f"pack-{source_version}",
        "steps": [{"id": "s1"}],
    }
    digest, migrated = canonicalize_and_verify_manifest(manifest)
    assert _is_lower_hex(digest, 96)
    assert migrated["schema_version"] == "v2.1"
    assert migrated["name"] == f"pack-{source_version}"
    assert migrated["steps"] == [{"id": "s1"}]
    if source_version in {"v1", "v2"}:
        assert migrated["capabilities"] == []
        assert migrated["metadata"] == {}
    assert sha384_canonical(migrated) == digest


def test_canonicalize_and_verify_manifest_rejects_invalid() -> None:
    with pytest.raises(ValueError, match="Manifest schema migration failed"):
        canonicalize_and_verify_manifest({"schema_version": "v99", "name": "x", "steps": []})


def test_existing_canonical_helpers_remain_intact() -> None:
    payload = {"b": 2, "a": 1}
    assert canonical_json_str(payload) == '{"a":1,"b":2}'
    assert sha256_canonical(payload) == hashlib.sha256(b'{"a":1,"b":2}').hexdigest()
    sig = sign_hmac(payload, key="unit-test-secret")
    assert verify_hmac(payload, sig, key="unit-test-secret") is True
    assert verify_hmac(payload, sig, key="wrong-secret") is False


def test_repo_invariants_router_loc_and_zero_forbidden_imports() -> None:
    router_path = SRC_ROOT / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    violations: list[str] = []
    for py_file in sorted(SRC_ROOT.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == _FORBIDDEN_IMPORT or alias.name.startswith(f"{_FORBIDDEN_IMPORT}."):
                        violations.append(f"{py_file.relative_to(REPO_ROOT)}: import {alias.name}")
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (node.module == _FORBIDDEN_IMPORT or node.module.startswith(f"{_FORBIDDEN_IMPORT}."))
            ):
                violations.append(f"{py_file.relative_to(REPO_ROOT)}: from {node.module}")
    assert violations == []
