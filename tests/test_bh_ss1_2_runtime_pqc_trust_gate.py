"""Behavioral tests for runtime FIPS 205 SLH-DSA PQC trust gate and entry-point airlock."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.mcp_server import McpServer, build_default_registry
from smartscript_depot.core.dag import DagManifest
from smartscript_depot.core.executor import DagExecutor
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackRegistry,
    PackTrustError,
    validate_entry_point_path,
)
from smartscript_depot.verification.pqc_envelope import (
    PackEnvelopeV2,
    sign_pack_envelope,
)
from smartscript_depot.verification.pqc_key_rotation import (
    rotate_signing_epoch,
    sign_pack_file,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"

_KEY_ID = "test-pqc-e1-gate"
_OTHER_KEY_ID = "test-pqc-untrusted"


@pytest.fixture(scope="module")
def slh_dsa_keypair() -> tuple[bytes, bytes]:
    return generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(32)),
        sk_prf=bytes(range(32, 64)),
        pk_seed=bytes(range(64, 96)),
    )


def _sample_manifest(pack_id: str = "demo/signed-pack") -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": "Signed Demo Pack",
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


def _write_signed_pack(
    directory: Path,
    filename: str,
    manifest: dict[str, Any],
    *,
    secret_key: bytes,
    key_id: str = _KEY_ID,
    embedded: bool = False,
) -> tuple[Path, Path | None]:
    pack_path = directory / filename
    if embedded:
        envelope = sign_pack_envelope(
            manifest,
            secret_key=secret_key,
            key_id=key_id,
            deterministic=True,
        )
        embedded_doc = dict(manifest)
        embedded_doc["pqc_envelope"] = envelope.to_dict()
        pack_path.write_text(json.dumps(embedded_doc, indent=2), encoding="utf-8")
        return pack_path, None

    raw_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")
    pack_path.write_bytes(raw_bytes)
    envelope = sign_pack_envelope(
        raw_bytes,
        secret_key=secret_key,
        key_id=key_id,
        deterministic=True,
    )
    env_path = pack_path.with_suffix(pack_path.suffix + ".envelope.json")
    env_path.write_text(json.dumps(envelope.to_dict(), indent=2), encoding="utf-8")
    return pack_path, env_path


def _make_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC_DIR)
    return env


def test_signed_detached_pack_accepted_under_pqc_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    pack_path, _env_path = _write_signed_pack(
        tmp_path,
        "signed_ok.smartscript.json",
        _sample_manifest(),
        secret_key=sk,
    )

    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    registry.register_root("demo", tmp_path)

    manifest = registry.load_manifest("depot://demo/signed_ok")
    assert manifest.id == "demo/signed-pack"

    executor = DagExecutor(registry=registry, offline=True, pqc_strict=True)
    receipt = executor.execute("depot://demo/signed_ok")
    assert receipt.status == "ok"

    direct_manifest = registry.load_manifest(str(pack_path))
    assert direct_manifest.id == "demo/signed-pack"


def test_signed_embedded_pack_accepted_under_pqc_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    pack_path, _ = _write_signed_pack(
        tmp_path,
        "embedded_ok.smartscript.json",
        _sample_manifest("demo/embedded"),
        secret_key=sk,
        embedded=True,
    )

    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    manifest = registry.load_manifest(str(pack_path))
    assert manifest.id == "demo/embedded"


def test_trust_store_dir_integration(tmp_path: Path) -> None:
    key_dir = tmp_path / "keys"
    pack_dir = tmp_path / "packs"
    pack_dir.mkdir()
    rotated = rotate_signing_epoch(
        key_dir,
        current_epoch=0,
        key_id="store-key-e1",
        sk_seed=bytes(range(10, 42)),
        sk_prf=bytes(range(42, 74)),
        pk_seed=bytes(range(74, 106)),
    )
    pack_path = pack_dir / "alpha.smartscript.json"
    pack_path.write_text(json.dumps(_sample_manifest("demo/alpha"), indent=2), encoding="utf-8")
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        deterministic=True,
    )

    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trust_store_dir=key_dir,
    )
    registry.register_root("demo", pack_dir)
    manifest = registry.load_manifest("depot://demo/alpha")
    assert manifest.id == "demo/alpha"


def test_tampered_payload_rejected_under_pqc_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    pack_path, _ = _write_signed_pack(
        tmp_path,
        "tampered.smartscript.json",
        _sample_manifest(),
        secret_key=sk,
    )
    tampered = _sample_manifest()
    tampered["name"] = "TAMPERED"
    pack_path.write_text(json.dumps(tampered, sort_keys=True, indent=2), encoding="utf-8")

    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    with pytest.raises(PackTrustError, match="PQC_VERIFY_FAILED"):
        registry.load_manifest(str(pack_path))

    executor = DagExecutor(registry=registry, offline=True, pqc_strict=True)
    with pytest.raises(PackTrustError, match="PQC_VERIFY_FAILED"):
        executor.execute(str(pack_path))


def test_tampered_signature_rejected_under_pqc_strict(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    pack_path, env_path = _write_signed_pack(
        tmp_path,
        "badsig.smartscript.json",
        _sample_manifest(),
        secret_key=sk,
    )
    assert env_path is not None
    env_doc = json.loads(env_path.read_text(encoding="utf-8"))
    raw_sig = bytearray(base64.b64decode(env_doc["signature_b64"]))
    raw_sig[0] ^= 0xFF
    env_doc["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    env_path.write_text(json.dumps(env_doc, indent=2), encoding="utf-8")

    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    with pytest.raises(PackTrustError, match="PQC_VERIFY_FAILED"):
        registry.load_manifest(str(pack_path))


def test_untrusted_key_and_deprecated_alg_rejected(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    pack_path, env_path = _write_signed_pack(
        tmp_path,
        "untrusted.smartscript.json",
        _sample_manifest(),
        secret_key=sk,
        key_id=_OTHER_KEY_ID,
    )
    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    with pytest.raises(PackTrustError, match="PQC_UNTRUSTED_KEY"):
        registry.load_manifest(str(pack_path))

    assert env_path is not None
    legacy_env = PackEnvelopeV2(
        alg="ed25519",
        digest_alg="sha384",
        payload_digest="0" * 96,
        key_id=_KEY_ID,
        signature_b64=base64.b64encode(b"legacy").decode("ascii"),
        created_utc="2027-01-01T00:00:00Z",
    )
    env_path.write_text(json.dumps(legacy_env.to_dict(), indent=2), encoding="utf-8")
    with pytest.raises(PackTrustError, match="DEPRECATED_ALG_BLOCKED"):
        registry.load_manifest(str(pack_path))


def test_unsigned_pack_and_inline_manifest_rejected_when_strict_allowed_when_default(
    tmp_path: Path,
) -> None:
    pack_path = tmp_path / "unsigned.smartscript.json"
    pack_path.write_text(json.dumps(_sample_manifest(), indent=2), encoding="utf-8")

    default_registry = PackRegistry(include_defaults=False, discover_plugins=False)
    default_registry.register_root("demo", tmp_path)
    loaded = default_registry.load_manifest("depot://demo/unsigned")
    assert loaded.id == "demo/signed-pack"
    default_receipt = DagExecutor(registry=default_registry, offline=True).execute(
        "depot://demo/unsigned"
    )
    assert default_receipt.status == "ok"

    strict_registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
    )
    strict_registry.register_root("demo", tmp_path)
    with pytest.raises(PackTrustError, match="PQC_UNSIGNED_PACK"):
        strict_registry.load_manifest("depot://demo/unsigned")

    strict_executor = DagExecutor(registry=strict_registry, offline=True, pqc_strict=True)
    with pytest.raises(PackTrustError, match="PQC_UNSIGNED_PACK"):
        strict_executor.execute("depot://demo/unsigned")

    inline_manifest = DagManifest.from_dict(_sample_manifest())
    with pytest.raises(PackTrustError, match="PQC_UNSIGNED_PACK"):
        strict_executor.execute(inline_manifest)


def test_entry_point_airlock_rejects_traversal_escape_and_disallowed_suffix(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside.smartscript.json"
    outside.write_text(json.dumps(_sample_manifest("demo/outside"), indent=2), encoding="utf-8")

    registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={_KEY_ID: pk},
    )
    registry.register_root("demo", root)

    with pytest.raises(EntryPointAirlockError, match="path traversal"):
        registry.load_manifest("depot://demo/../outside.smartscript.json")

    with pytest.raises(EntryPointAirlockError, match="path traversal"):
        validate_entry_point_path("../outside.json", pack_root=root)

    with pytest.raises(EntryPointAirlockError, match="escapes pack root"):
        validate_entry_point_path(str(outside), pack_root=root)

    with pytest.raises(EntryPointAirlockError, match="disallowed entry point suffix"):
        validate_entry_point_path("evil.py", pack_root=root)

    bad_manifest = _sample_manifest("demo/bad-ref")
    bad_manifest["steps"][0]["params"]["entrypoint"] = "../outside.json"
    bad_path, _ = _write_signed_pack(
        root,
        "bad_ref.smartscript.json",
        bad_manifest,
        secret_key=sk,
    )
    with pytest.raises(EntryPointAirlockError, match="path traversal"):
        registry.load_manifest(str(bad_path))

    link_path = root / "link_escape.smartscript.json"
    try:
        link_path.symlink_to(outside)
    except OSError:
        return
    with pytest.raises(EntryPointAirlockError, match="escapes registered root"):
        registry.load_manifest("depot://demo/link_escape")


def test_mcp_server_pqc_strict_dispatch_and_cli(
    tmp_path: Path,
    slh_dsa_keypair: tuple[bytes, bytes],
) -> None:
    pk, sk = slh_dsa_keypair
    pack_dir = tmp_path / "packs"
    pack_dir.mkdir()
    _write_signed_pack(
        pack_dir,
        "signed_mcp.smartscript.json",
        _sample_manifest("demo/signed-mcp"),
        secret_key=sk,
    )
    unsigned_path = pack_dir / "unsigned_mcp.smartscript.json"
    unsigned_path.write_text(json.dumps(_sample_manifest("demo/unsigned-mcp")), encoding="utf-8")

    registry = build_default_registry(pqc_strict=True, trusted_keys={_KEY_ID: pk})
    registry.register_root("demo", pack_dir)
    server = McpServer(pack_registry=registry, pqc_strict=True)

    ok_read = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "resources/read",
            "params": {"uri": "depot://demo/signed_mcp"},
        }
    )
    assert ok_read is not None and "result" in ok_read

    bad_read = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/read",
            "params": {"uri": "depot://demo/unsigned_mcp"},
        }
    )
    assert bad_read is not None and "error" in bad_read
    assert "PQC_UNSIGNED_PACK" in bad_read["error"]["message"]

    inline_call = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "depot_verify",
                "arguments": {"manifest": _sample_manifest("demo/inline")},
            },
        }
    )
    assert inline_call is not None
    assert inline_call["result"]["isError"] is True
    assert "PQC_UNSIGNED_PACK" in inline_call["result"]["content"][0]["text"]

    requests = [
        {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "depot_verify",
                "arguments": {"manifest": _sample_manifest("demo/cli-inline")},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "resources/read",
            "params": {"uri": "depot://bases/3gear-core"},
        },
    ]
    stdin_bytes = b"".join((json.dumps(r) + "\n").encode("utf-8") for r in requests)
    proc = subprocess.run(
        [sys.executable, "-m", "smartscript_depot.bridge.mcp_server", "--pqc-strict"],
        input=stdin_bytes,
        capture_output=True,
        env=_make_subprocess_env(),
        cwd=str(REPO_ROOT),
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0
    responses = [json.loads(line) for line in proc.stdout.decode("utf-8").splitlines() if line.strip()]
    assert len(responses) == 3
    assert responses[1]["result"]["isError"] is True
    assert "PQC_UNSIGNED_PACK" in responses[1]["result"]["content"][0]["text"]
    assert "error" in responses[2]
    assert "PQC_UNSIGNED_PACK" in responses[2]["error"]["message"]
