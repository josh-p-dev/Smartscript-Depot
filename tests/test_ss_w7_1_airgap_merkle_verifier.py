"""Tests for air-gapped Merkle mirror verifier and index_manifest integration."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.feed.index_manifest import (
    AIRGAP_MERKLE_SCHEMA_VERSION,
    MerkleRootMismatchError,
    PathHygieneError,
    PqcManifestSignatureError,
    build_airgap_merkle_manifest,
    build_depot_index_manifest,
    compute_merkle_root,
    generate_inclusion_proof,
    verify_airgap_mirror_directory,
    verify_depot_index_manifest,
    verify_inclusion_proof,
)
from smartscript_depot.mirror.airgap_merkle_verifier import (
    EMPTY_MERKLE_ROOT,
    INTERNAL_DOMAIN_PREFIX,
    LEAF_DOMAIN_PREFIX,
    scan_mirror_leaves,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_SLH_DSA_ALG = "slh-dsa-shake-256f"
_ML_DSA_ALG = "ml-dsa-87"


@pytest.fixture(scope="module")
def slh_keypair() -> tuple[bytes, bytes]:
    """Generate a single SLH-DSA keypair for the module to keep tests fast."""
    return generate_keypair()


def _write_pack(root: Path, rel_posix: str, pack_id: str, payload: dict[str, Any] | None = None) -> Path:
    target = root / rel_posix
    target.parent.mkdir(parents=True, exist_ok=True)
    body: dict[str, Any] = {
        "id": pack_id,
        "version": "1.0.0",
        "schema_version": "smartscript.v1",
        "abilities": ["alpha", "beta"],
    }
    if payload:
        body.update(payload)
    target.write_text(json.dumps(body, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    return target


def _populate_mirror(root: Path, count: int) -> list[str]:
    paths: list[str] = []
    for idx in range(count):
        rel = f"packs/pack_{idx:02d}.smartscript.json"
        _write_pack(root, rel, f"pack-{idx:02d}", {"seq": idx})
        paths.append(rel)
    return paths


def test_valid_offline_mirror_slh_dsa_and_inclusion_proofs(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    rel_paths = _populate_mirror(mirror, 4)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(
        mirror,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )
    assert manifest["schema_version"] == AIRGAP_MERKLE_SCHEMA_VERSION

    receipt = verify_airgap_mirror_directory(
        mirror,
        manifest,
        public_key=public_key,
    )
    assert receipt.merkle_valid is True
    assert receipt.pqc_valid is True
    assert receipt.ok is True
    assert receipt.verified_leaf_count == 4

    leaves = scan_mirror_leaves(mirror)
    assert [leaf.path for leaf in leaves] == sorted(rel_paths)
    for rel in rel_paths:
        proof = generate_inclusion_proof(leaves, rel)
        assert verify_inclusion_proof(proof.leaf_hash, proof, receipt.computed_merkle_root) is True


def test_altering_one_byte_fails_closed(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, 3)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(
        mirror,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )

    victim = mirror / "packs" / "pack_01.smartscript.json"
    raw = bytearray(victim.read_bytes())
    raw[0] = raw[0] ^ 0x01
    victim.write_bytes(bytes(raw))

    with pytest.raises(MerkleRootMismatchError):
        verify_airgap_mirror_directory(mirror, manifest, public_key=public_key)

    receipt = verify_airgap_mirror_directory(
        mirror,
        manifest,
        public_key=public_key,
        raise_on_error=False,
    )
    assert receipt.merkle_valid is False
    assert receipt.ok is False


def test_deleting_one_pack_fails_closed(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, 3)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(
        mirror,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )
    (mirror / "packs" / "pack_02.smartscript.json").unlink()

    with pytest.raises(MerkleRootMismatchError):
        verify_airgap_mirror_directory(mirror, manifest, public_key=public_key)


def test_injecting_extra_pack_fails_closed(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, 3)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(
        mirror,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )
    _write_pack(mirror, "packs/rogue.smartscript.json", "pack-rogue")

    with pytest.raises(MerkleRootMismatchError):
        verify_airgap_mirror_directory(mirror, manifest, public_key=public_key)


def test_pqc_signature_tamper_unknown_alg_and_downgrades(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, 2)
    public_key, private_key = slh_keypair

    manifest = build_airgap_merkle_manifest(
        mirror,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )

    # Tampered signature bytes
    tampered = dict(manifest)
    sig_b64 = str(manifest["signature_b64"])
    flipped = ("A" if sig_b64[0] != "A" else "B") + sig_b64[1:]
    tampered["signature_b64"] = flipped
    with pytest.raises(PqcManifestSignatureError):
        verify_airgap_mirror_directory(mirror, tampered, public_key=public_key)

    receipt = verify_airgap_mirror_directory(
        mirror,
        tampered,
        public_key=public_key,
        raise_on_error=False,
    )
    assert receipt.pqc_valid is False
    assert receipt.ok is False

    # Mismatched root inside manifest
    bad_root = dict(manifest)
    bad_root["merkle_root"] = "a" * 96
    with pytest.raises(MerkleRootMismatchError):
        verify_airgap_mirror_directory(mirror, bad_root, public_key=public_key)

    # Unknown and downgraded algorithms
    for bad_alg in ("unknown-alg", "ed25519", "hmac-sha256", "none"):
        downgraded = dict(manifest)
        downgraded["alg"] = bad_alg
        with pytest.raises(PqcManifestSignatureError):
            verify_airgap_mirror_directory(mirror, downgraded, public_key=public_key)


def test_mldsa_87_callbacks_and_fail_closed(tmp_path: Path) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, 2)

    def _signer(message: bytes) -> bytes:
        return hashlib.sha384(b"test-mldsa|" + message).digest()

    def _verifier_ok(message: bytes, signature: bytes) -> bool:
        return signature == hashlib.sha384(b"test-mldsa|" + message).digest()

    def _verifier_fail(_message: bytes, _signature: bytes) -> bool:
        return False

    manifest = build_airgap_merkle_manifest(
        mirror,
        pqc_alg=_ML_DSA_ALG,
        mldsa_signer=_signer,
    )

    receipt = verify_airgap_mirror_directory(
        mirror,
        manifest,
        mldsa_verifier=_verifier_ok,
    )
    assert receipt.merkle_valid is True
    assert receipt.pqc_valid is True
    assert receipt.ok is True

    with pytest.raises(PqcManifestSignatureError):
        verify_airgap_mirror_directory(mirror, manifest)

    with pytest.raises(PqcManifestSignatureError):
        verify_airgap_mirror_directory(
            mirror,
            manifest,
            mldsa_verifier=_verifier_fail,
        )


def test_empty_single_and_odd_leaf_counts(
    tmp_path: Path,
    slh_keypair: tuple[bytes, bytes],
) -> None:
    public_key, private_key = slh_keypair

    # Empty mirror
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    assert compute_merkle_root(scan_mirror_leaves(empty_dir)) == EMPTY_MERKLE_ROOT
    empty_manifest = build_airgap_merkle_manifest(
        empty_dir,
        pqc_alg=_SLH_DSA_ALG,
        secret_key=private_key,
    )
    empty_receipt = verify_airgap_mirror_directory(
        empty_dir,
        empty_manifest,
        public_key=public_key,
    )
    assert empty_receipt.ok is True
    assert empty_receipt.computed_merkle_root == EMPTY_MERKLE_ROOT
    assert empty_receipt.verified_leaf_count == 0

    # Single-pack and odd leaf counts
    for count in (1, 3, 5, 7):
        mirror = tmp_path / f"mirror_{count}"
        rel_paths = _populate_mirror(mirror, count)
        leaves = scan_mirror_leaves(mirror)
        root = compute_merkle_root(leaves)
        for rel in rel_paths:
            proof = generate_inclusion_proof(leaves, rel)
            assert verify_inclusion_proof(proof.leaf_hash, proof, root) is True


@pytest.mark.parametrize(
    "bad_path",
    [
        "packs/../escape.smartscript.json",
        "packs" + "\\" + "win.smartscript.json",
        "/abs/path.smartscript.json",
        "C" + ":" + "/drive/pack.smartscript.json",
    ],
)
def test_path_hygiene_rejects_unsafe_paths(tmp_path: Path, bad_path: str) -> None:
    mirror = tmp_path / "mirror"
    _populate_mirror(mirror, 1)
    leaves = scan_mirror_leaves(mirror)
    with pytest.raises(PathHygieneError):
        generate_inclusion_proof(leaves, bad_path)


def test_merkle_domain_separation() -> None:
    payload = b"identical-node-payload"
    leaf_digest = hashlib.sha384(LEAF_DOMAIN_PREFIX + payload).digest()
    internal_digest = hashlib.sha384(INTERNAL_DOMAIN_PREFIX + payload).digest()
    assert LEAF_DOMAIN_PREFIX != INTERNAL_DOMAIN_PREFIX
    assert leaf_digest != internal_digest


def test_index_manifest_merkle_root_integration(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    _populate_mirror(packs_dir, 3)

    # Default preserves legacy shape without merkle_root
    legacy = build_depot_index_manifest(
        packs_dir,
        depot_version="0.6.0",
        generated_utc="2027-01-01T00:00:00Z",
    )
    assert "merkle_root" not in legacy
    legacy_report = verify_depot_index_manifest(legacy, packs_root=packs_dir)
    assert legacy_report.ok is True

    # Opt-in include_merkle_root=True emits verified SHA-384 Merkle root
    with_merkle = build_depot_index_manifest(
        packs_dir,
        depot_version="0.6.0",
        generated_utc="2027-01-01T00:00:00Z",
        include_merkle_root=True,
    )
    assert isinstance(with_merkle["merkle_root"], str)
    assert len(with_merkle["merkle_root"]) == 96
    report_ok = verify_depot_index_manifest(with_merkle, packs_root=packs_dir)
    assert report_ok.ok is True

    # Tampering a pack on disk causes verification to fail
    victim = packs_dir / "packs" / "pack_00.smartscript.json"
    victim.write_text(victim.read_text(encoding="utf-8") + " ", encoding="utf-8")
    report_bad = verify_depot_index_manifest(with_merkle, packs_root=packs_dir)
    assert report_bad.ok is False
    assert any("merkle_root" in err for err in report_bad.errors)
