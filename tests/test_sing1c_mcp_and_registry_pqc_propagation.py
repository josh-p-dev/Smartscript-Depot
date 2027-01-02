"""Adversarial behavioral tests for SING-1C (Issue #442):
1. McpServer(..., pqc_strict=True) propagates pqc_strict through depot_verify's loader
   even when registry.pqc_strict is False.
2. PackRegistry.load_manifest(..., pqc_strict=True) recursively verifies PQC trust on
   referenced sub-packs (step.ref, manifest.uses, manifest.extends) with cycle protection.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.mcp_server import McpServer
from smartscript_depot.core.registry import PackRegistry, PackTrustError
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_KEY_ID = "sing1c-trusted-key"


@pytest.fixture(scope="module")
def slh_dsa_keypair() -> tuple[bytes, bytes]:
    return generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(10, 42)),
        sk_prf=bytes(range(42, 74)),
        pk_seed=bytes(range(74, 106)),
    )


def _write_json(path: Path, doc: dict[str, Any]) -> Path:
    path.write_bytes(json.dumps(doc, sort_keys=True, indent=2).encode("utf-8"))
    return path


def _write_signed_pack(
    directory: Path,
    filename: str,
    manifest: dict[str, Any],
    *,
    secret_key: bytes,
    key_id: str = _KEY_ID,
) -> tuple[Path, Path]:
    pack_path = _write_json(directory / filename, manifest)
    raw_bytes = pack_path.read_bytes()
    envelope = sign_pack_envelope(
        raw_bytes,
        secret_key=secret_key,
        key_id=key_id,
        deterministic=True,
    )
    env_path = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    env_path.write_text(json.dumps(envelope.to_dict(), indent=2), encoding="utf-8")
    return pack_path, env_path


def _forge_envelope(env_path: Path) -> None:
    env_data = json.loads(env_path.read_text(encoding="utf-8"))
    sig_bytes = bytearray(base64.b64decode(env_data["signature_b64"]))
    sig_bytes[0] ^= 0xFF
    env_data["signature_b64"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")
    env_path.write_text(json.dumps(env_data, indent=2), encoding="utf-8")


def _make_leaf_manifest(pack_id: str = "demo/leaf") -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": f"Pack {pack_id}",
        "version": "1.0.0",
        "ability": "demo",
        "steps": [
            {
                "id": "s0",
                "kind": "det",
                "params": {"action": "noop"},
            }
        ],
    }


def _make_registry(tmp_path: Path, public_key: bytes, *, pqc_strict: bool = False) -> PackRegistry:
    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=pqc_strict,
        trusted_keys={_KEY_ID: public_key},
    )
    registry.register_root("demo", tmp_path)
    return registry


def test_mcp_depot_verify_rejects_unsigned_and_forged_pack_when_registry_not_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    # Registry has pqc_strict=False, but McpServer has pqc_strict=True.
    registry = _make_registry(tmp_path, pk, pqc_strict=False)
    server = McpServer(pack_registry=registry, pqc_strict=True)

    # 1. Unsigned pack must fail closed via depot_verify
    _write_json(tmp_path / "unsigned.smartscript.json", _make_leaf_manifest("demo/unsigned"))
    with pytest.raises(PackTrustError):
        server._tool_depot_verify({"uri": "depot://demo/unsigned"})

    # 2. Forged-signature pack must fail closed via depot_verify
    _pack_path, env_path = _write_signed_pack(
        tmp_path,
        "forged.smartscript.json",
        _make_leaf_manifest("demo/forged"),
        secret_key=sk,
    )
    _forge_envelope(env_path)
    with pytest.raises(PackTrustError):
        server._tool_depot_verify({"uri": "depot://demo/forged"})

    # 3. Validly signed outer pack referencing unsigned sub-pack via call step must also fail closed
    outer_doc = {
        "schema_version": "smartscript.v2",
        "id": "demo/outer-calls-unsigned",
        "name": "Outer Calls Unsigned",
        "version": "1.0.0",
        "ability": "demo",
        "steps": [
            {
                "id": "call_sub",
                "kind": "call",
                "ref": "depot://demo/unsigned",
            }
        ],
    }
    _write_signed_pack(tmp_path, "outer_calls_unsigned.smartscript.json", outer_doc, secret_key=sk)
    with pytest.raises(PackTrustError):
        server._tool_depot_verify({"uri": "depot://demo/outer_calls_unsigned"})


def test_registry_load_manifest_rejects_unsigned_and_forged_subpack_step_ref_and_uses(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    registry = _make_registry(tmp_path, pk, pqc_strict=False)

    # Unsigned sub-pack
    _write_json(tmp_path / "sub_unsigned.smartscript.json", _make_leaf_manifest("demo/sub_unsigned"))

    # Forged sub-pack
    _sub_forged_path, sub_forged_env = _write_signed_pack(
        tmp_path,
        "sub_forged.smartscript.json",
        _make_leaf_manifest("demo/sub_forged"),
        secret_key=sk,
    )
    _forge_envelope(sub_forged_env)

    # Outer pack signed validly, referencing unsigned sub-pack via step.ref
    outer_step_unsigned = {
        "schema_version": "smartscript.v2",
        "id": "demo/outer-step-unsigned",
        "name": "Outer Step Unsigned",
        "version": "1.0.0",
        "ability": "demo",
        "steps": [
            {"id": "s1", "kind": "call", "ref": "depot://demo/sub_unsigned"},
        ],
    }
    _write_signed_pack(
        tmp_path, "outer_step_unsigned.smartscript.json", outer_step_unsigned, secret_key=sk
    )
    with pytest.raises(PackTrustError):
        registry.load_manifest("depot://demo/outer_step_unsigned", pqc_strict=True)

    # Outer pack signed validly, referencing forged sub-pack via manifest.uses
    outer_uses_forged = {
        "schema_version": "smartscript.v2",
        "id": "demo/outer-uses-forged",
        "name": "Outer Uses Forged",
        "version": "1.0.0",
        "ability": "demo",
        "uses": ["depot://demo/sub_forged"],
        "steps": [
            {"id": "s1", "kind": "det", "params": {"action": "noop"}},
        ],
    }
    _write_signed_pack(
        tmp_path, "outer_uses_forged.smartscript.json", outer_uses_forged, secret_key=sk
    )
    with pytest.raises(PackTrustError):
        registry.load_manifest("depot://demo/outer_uses_forged", pqc_strict=True)


def test_registry_load_manifest_accepts_validly_signed_outer_and_subpack(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    registry = _make_registry(tmp_path, pk, pqc_strict=False)

    _write_signed_pack(
        tmp_path,
        "sub_valid.smartscript.json",
        _make_leaf_manifest("demo/sub_valid"),
        secret_key=sk,
    )
    outer_valid = {
        "schema_version": "smartscript.v2",
        "id": "demo/outer-valid",
        "name": "Outer Valid",
        "version": "1.0.0",
        "ability": "demo",
        "uses": ["depot://demo/sub_valid"],
        "steps": [
            {"id": "s1", "kind": "call", "ref": "depot://demo/sub_valid"},
        ],
    }
    _write_signed_pack(tmp_path, "outer_valid.smartscript.json", outer_valid, secret_key=sk)

    manifest = registry.load_manifest("depot://demo/outer_valid", pqc_strict=True)
    assert manifest.id == "demo/outer-valid"
    assert manifest.uses == ["depot://demo/sub_valid"]


def test_registry_load_manifest_cyclic_subpacks_terminate_cleanly_under_pqc_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    registry = _make_registry(tmp_path, pk, pqc_strict=False)

    pack_a = {
        "schema_version": "smartscript.v2",
        "id": "demo/cycle-a",
        "name": "Cycle A",
        "version": "1.0.0",
        "ability": "demo",
        "uses": ["depot://demo/cycle_b"],
        "steps": [
            {"id": "call_b", "kind": "call", "ref": "depot://demo/cycle_b"},
        ],
    }
    pack_b = {
        "schema_version": "smartscript.v2",
        "id": "demo/cycle-b",
        "name": "Cycle B",
        "version": "1.0.0",
        "ability": "demo",
        "uses": ["depot://demo/cycle_a"],
        "steps": [
            {"id": "call_a", "kind": "call", "ref": "depot://demo/cycle_a"},
        ],
    }
    _write_signed_pack(tmp_path, "cycle_a.smartscript.json", pack_a, secret_key=sk)
    _write_signed_pack(tmp_path, "cycle_b.smartscript.json", pack_b, secret_key=sk)

    manifest = registry.load_manifest("depot://demo/cycle_a", pqc_strict=True)
    assert manifest.id == "demo/cycle-a"
