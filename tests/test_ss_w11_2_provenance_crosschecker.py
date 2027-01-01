"""Behavioral and adversarial falsification tests for Issue #204:
Offline SLSA + CycloneDX SBOM + SHA-384 + PQC dual-sig provenance crosschecker.

Covers:
1. Coherent SLSA + CycloneDX SBOM + SHA-384 bundle + PQC dual-sig (SLH-DSA & ML-DSA-87).
2. Substituting a valid SBOM from a different pack version fails closed.
3. Mismatching SLSA subject digest, SBOM component digest, or bundle SHA-384 fails closed.
4. Hash algorithm downgrade (SHA-256, SHA-1, MD5) fails closed with HASH_ALGORITHM_DOWNGRADE.
5. Missing PQC dual-sig, single-signature downgrade, or tampered payload_digest fails closed.
6. Malformed/non-mapping inputs fail closed cleanly without unhandled exceptions.
7. sbom_provenance_verifier.py integration and backwards compatibility.
8. Pure-stdlib / zero-fractalpus-import invariant on provenance_crosschecker.py.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification.provenance_crosschecker import (
    ProvenanceCrossCheckInput,
    ProvenanceCrossCheckReceipt,
    ProvenanceMismatch,
    crosscheck_offline_provenance,
)
from smartscript_depot.verification.sbom_provenance_verifier import (
    CYCLONEDX_BOM_FORMAT,
    crosscheck_sbom_provenance_bundle,
    verify_sbom_and_provenance,
)

_PACK_NAME = "demo-crosscheck-pack"
_PACK_VERSION = "1.2.0"
_EXPECTED_LAYERS = {"bundle", "slsa", "sbom", "pqc_dual_sig"}


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha1(data: bytes) -> str:
    return hashlib.sha1(data, usedforsecurity=False).hexdigest()


def _md5(data: bytes) -> str:
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def _make_bundle_bytes(version: str = _PACK_VERSION) -> bytes:
    payload = {
        "schema_version": "smartscript.v2.1",
        "name": _PACK_NAME,
        "version": version,
        "nodes": [{"id": "n1", "gear": "S0", "op": "noop"}],
        "edges": [],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _make_slsa_provenance(
    pack_name: str,
    digest_hex: str,
    *,
    digest_alg: str = "sha384",
    predicate_type: str = "https://slsa.dev/provenance/v1",
) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": pack_name, "digest": {digest_alg: digest_hex}}],
        "predicateType": predicate_type,
        "predicate": {
            "buildDefinition": {"buildType": "https://example.invalid/smartscript/v1"},
            "runDetails": {"builder": {"id": "https://example.invalid/builder/v1"}},
        },
    }


def _make_cyclonedx_sbom(
    pack_name: str,
    digest_hex: str,
    *,
    version: str = _PACK_VERSION,
    hash_alg: str = "SHA-384",
    include_sha256: bool = False,
    bundle_bytes: bytes | None = None,
) -> dict[str, Any]:
    hashes: list[dict[str, str]] = [{"alg": hash_alg, "content": digest_hex}]
    if include_sha256 and bundle_bytes is not None:
        hashes.append({"alg": "SHA-256", "content": _sha256(bundle_bytes)})
    return {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": "1.5",
        "version": 1,
        "components": [
            {
                "type": "file",
                "bom-ref": pack_name,
                "name": pack_name,
                "version": version,
                "purl": f"pkg:smartscript/{pack_name}@{version}",
                "hashes": hashes,
            }
        ],
        "dependencies": [{"ref": pack_name, "dependsOn": []}],
    }


def _make_pqc_dual_sig_slh_dsa(
    digest_hex: str,
    *,
    digest_alg: str = "sha384",
    include_ed25519: bool = True,
    include_pqc: bool = True,
) -> dict[str, Any]:
    fake_ed_sig = base64.b64encode(b"E" * 64).decode("ascii")
    fake_pqc_sig = base64.b64encode(b"S" * 128).decode("ascii")
    return {
        "schema_version": "pqc_dual_sig.v1",
        "digest_alg": digest_alg,
        "payload_digest": digest_hex,
        "ed25519_payload_digest": digest_hex if include_ed25519 else None,
        "slh_dsa_payload_digest": digest_hex if include_pqc else None,
        "ed25519_signature_b64": fake_ed_sig if include_ed25519 else None,
        "slh_dsa_signature_b64": fake_pqc_sig if include_pqc else None,
        "slh_dsa_alg": "slh-dsa-shake-256f",
        "ed25519_key_id": "ed25519-key-01",
        "slh_dsa_key_id": "slh-dsa-key-01",
        "created_utc": "2026-01-01T00:00:00Z",
    }


def _make_pqc_dual_sig_ml_dsa_87(
    digest_hex: str,
    *,
    digest_alg: str = "sha384",
) -> dict[str, Any]:
    fake_ed_sig = base64.b64encode(b"E" * 64).decode("ascii")
    fake_mldsa_sig = base64.b64encode(b"M" * 128).decode("ascii")
    return {
        "schema_version": "pqc_dual_sig.v1",
        "digest_alg": digest_alg,
        "payload_digest": digest_hex,
        "ed25519_payload_digest": digest_hex,
        "pqc_payload_digest": digest_hex,
        "ed25519_signature_b64": fake_ed_sig,
        "ml_dsa_signature_b64": fake_mldsa_sig,
        "pqc_alg": "ml-dsa-87",
        "ed25519_key_id": "ed25519-key-01",
        "pqc_key_id": "ml-dsa-87-key-01",
        "created_utc": "2026-01-01T00:00:00Z",
    }


def _mismatch_codes(receipt: ProvenanceCrossCheckReceipt) -> set[str]:
    return {m.code for m in receipt.mismatches}


# ---------------------------------------------------------------------------
# 1. Coherent offline provenance bundles (SLH-DSA & ML-DSA-87)
# ---------------------------------------------------------------------------


def test_coherent_slh_dsa_bundle_passes_and_is_json_serializable() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert isinstance(receipt, ProvenanceCrossCheckReceipt)
    assert receipt.consistent is True
    assert receipt.artifact_sha384 == digest
    assert receipt.digest_alg.upper() == "SHA-384"
    assert receipt.mismatches == ()
    assert len(receipt.checked_layers) == 4
    assert _EXPECTED_LAYERS.issubset(set(receipt.checked_layers))
    assert receipt.verified_at_utc

    serialized = json.dumps(receipt.to_dict())
    parsed = json.loads(serialized)
    assert parsed["consistent"] is True
    assert parsed["artifact_sha384"] == digest
    assert len(parsed["checked_layers"]) == 4


def test_coherent_ml_dsa_87_bundle_passes() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_ml_dsa_87(digest),
        bundle_sha384=digest,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is True
    assert receipt.artifact_sha384 == digest
    assert receipt.mismatches == ()
    assert len(receipt.checked_layers) == 4


# ---------------------------------------------------------------------------
# 2. Cross-version SBOM substitution fails closed
# ---------------------------------------------------------------------------


def test_substituted_sbom_from_different_pack_version_fails_closed() -> None:
    v1_bytes = _make_bundle_bytes(version="1.2.0")
    v2_bytes = _make_bundle_bytes(version="2.0.0")
    v1_digest = _sha384(v1_bytes)
    v2_digest = _sha384(v2_bytes)

    # Valid SBOM, but generated for v2.0.0 instead of v1.2.0
    substituted_sbom = _make_cyclonedx_sbom(_PACK_NAME, v2_digest, version="2.0.0")

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, v1_digest),
        cyclonedx_sbom=substituted_sbom,
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(v1_digest),
        bundle_bytes=v1_bytes,
        artifact_name=_PACK_NAME,
        expected_version="1.2.0",
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    codes = _mismatch_codes(receipt)
    assert codes & {"VERSION_MISMATCH", "DIGEST_MISMATCH"}


def test_same_digest_but_wrong_expected_version_in_sbom_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes(version="1.2.0")
    digest = _sha384(bundle_bytes)
    wrong_ver_sbom = _make_cyclonedx_sbom(_PACK_NAME, digest, version="9.9.9")

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=wrong_ver_sbom,
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version="1.2.0",
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "VERSION_MISMATCH" in _mismatch_codes(receipt)


# ---------------------------------------------------------------------------
# 3. Digest mismatches across SLSA, SBOM, and bundle SHA-384
# ---------------------------------------------------------------------------


def test_mismatched_slsa_subject_digest_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    tampered = "0" * 96

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, tampered),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "DIGEST_MISMATCH" in _mismatch_codes(receipt)
    assert any(m.layer == "slsa" for m in receipt.mismatches)


def test_mismatched_sbom_component_digest_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    tampered = "f" * 96

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, tampered),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "DIGEST_MISMATCH" in _mismatch_codes(receipt)
    assert any(m.layer == "sbom" for m in receipt.mismatches)


def test_mismatched_bundle_sha384_vs_bundle_bytes_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    wrong_sha = "a" * 96

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        bundle_sha384=wrong_sha,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "DIGEST_MISMATCH" in _mismatch_codes(receipt)


# ---------------------------------------------------------------------------
# 4. Hash algorithm downgrade (SHA-256, SHA-1, MD5)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("weak_alg", ["SHA-256", "SHA-1", "MD5"])
def test_bundle_hash_algorithm_downgrade_fails_closed(weak_alg: str) -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        bundle_digest_alg=weak_alg,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "HASH_ALGORITHM_DOWNGRADE" in _mismatch_codes(receipt)


@pytest.mark.parametrize(
    ("alg", "hasher"),
    [("sha256", _sha256), ("sha1", _sha1), ("md5", _md5)],
)
def test_slsa_hash_algorithm_downgrade_fails_closed(alg: str, hasher: Any) -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, hasher(bundle_bytes), digest_alg=alg),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "HASH_ALGORITHM_DOWNGRADE" in _mismatch_codes(receipt)


@pytest.mark.parametrize(
    ("alg", "hasher"),
    [("SHA-256", _sha256), ("SHA-1", _sha1), ("MD5", _md5)],
)
def test_sbom_hash_algorithm_downgrade_fails_closed(alg: str, hasher: Any) -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, hasher(bundle_bytes), hash_alg=alg),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "HASH_ALGORITHM_DOWNGRADE" in _mismatch_codes(receipt)


@pytest.mark.parametrize("weak_alg", ["sha256", "sha1", "md5"])
def test_pqc_envelope_hash_algorithm_downgrade_fails_closed(weak_alg: str) -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(digest, digest_alg=weak_alg),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "HASH_ALGORITHM_DOWNGRADE" in _mismatch_codes(receipt)


# ---------------------------------------------------------------------------
# 5. Missing PQC dual-sig, single-signature downgrade, tampered payload_digest
# ---------------------------------------------------------------------------


def test_missing_pqc_dual_sig_envelope_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=None,
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert len(receipt.mismatches) >= 1
    assert any(m.layer == "pqc_dual_sig" for m in receipt.mismatches)


def test_single_sig_ed25519_only_downgrade_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(
            digest, include_ed25519=True, include_pqc=False
        ),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert any(m.layer == "pqc_dual_sig" for m in receipt.mismatches)


def test_single_sig_pqc_only_downgrade_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(
            digest, include_ed25519=False, include_pqc=True
        ),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert any(m.layer == "pqc_dual_sig" for m in receipt.mismatches)


def test_tampered_pqc_payload_digest_fails_closed() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    tampered = "b" * 96

    inp = ProvenanceCrossCheckInput(
        slsa_provenance=_make_slsa_provenance(_PACK_NAME, digest),
        cyclonedx_sbom=_make_cyclonedx_sbom(_PACK_NAME, digest),
        pqc_dual_sig_envelope=_make_pqc_dual_sig_slh_dsa(tampered),
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert receipt.consistent is False
    assert "DIGEST_MISMATCH" in _mismatch_codes(receipt)
    assert any(m.layer == "pqc_dual_sig" for m in receipt.mismatches)


# ---------------------------------------------------------------------------
# 6. Malformed / non-mapping inputs fail closed cleanly
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_value", [None, "not-a-dict", 42, ["list"], object()])
def test_malformed_inputs_fail_closed_without_unhandled_exceptions(bad_value: Any) -> None:
    inp = ProvenanceCrossCheckInput(
        slsa_provenance=bad_value,
        cyclonedx_sbom=bad_value,
        pqc_dual_sig_envelope=bad_value,
        bundle_bytes=None,
        bundle_sha384=None,
    )
    receipt = crosscheck_offline_provenance(inp)

    assert isinstance(receipt, ProvenanceCrossCheckReceipt)
    assert receipt.consistent is False
    assert len(receipt.mismatches) >= 1
    for mismatch in receipt.mismatches:
        assert isinstance(mismatch, ProvenanceMismatch)
        assert isinstance(mismatch.to_dict(), dict)
    # Must remain JSON-serializable even on malformed inputs
    json.dumps(receipt.to_dict())


# ---------------------------------------------------------------------------
# 7. sbom_provenance_verifier.py integration & backwards compatibility
# ---------------------------------------------------------------------------


def test_sbom_provenance_verifier_integration_coherent_bundle_passes() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    sbom = _make_cyclonedx_sbom(_PACK_NAME, digest)
    prov = _make_slsa_provenance(_PACK_NAME, digest)
    pqc = _make_pqc_dual_sig_slh_dsa(digest)

    report = verify_sbom_and_provenance(
        sbom,
        prov,
        artifact_bytes={_PACK_NAME: bundle_bytes},
        pqc_dual_sig_envelope=pqc,
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
        require_crosscheck=True,
    )
    assert report.valid is True
    assert report.findings == ()

    direct_receipt = crosscheck_sbom_provenance_bundle(
        sbom=sbom,
        provenance=prov,
        pqc_dual_sig_envelope=pqc,
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
    )
    assert direct_receipt.consistent is True


def test_sbom_provenance_verifier_integration_mismatched_bundle_fails() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    sbom = _make_cyclonedx_sbom(_PACK_NAME, digest)
    prov = _make_slsa_provenance(_PACK_NAME, digest)
    bad_pqc = _make_pqc_dual_sig_slh_dsa("c" * 96)

    report = verify_sbom_and_provenance(
        sbom,
        prov,
        artifact_bytes={_PACK_NAME: bundle_bytes},
        pqc_dual_sig_envelope=bad_pqc,
        bundle_bytes=bundle_bytes,
        artifact_name=_PACK_NAME,
        expected_version=_PACK_VERSION,
        require_crosscheck=True,
    )
    assert report.valid is False
    assert len(report.findings) >= 1


def test_verify_sbom_and_provenance_backwards_compatibility() -> None:
    bundle_bytes = _make_bundle_bytes()
    digest = _sha384(bundle_bytes)
    sbom = _make_cyclonedx_sbom(_PACK_NAME, digest)
    prov = _make_slsa_provenance(_PACK_NAME, digest)

    # Legacy call signature without any crosscheck kwargs must still succeed
    report = verify_sbom_and_provenance(
        sbom,
        prov,
        artifact_bytes={_PACK_NAME: bundle_bytes},
    )
    assert report.valid is True
    assert _PACK_NAME in report.verified_components
    assert _PACK_NAME in report.verified_subjects


# ---------------------------------------------------------------------------
# 8. Pure-stdlib / zero-fractalpus-import invariant
# ---------------------------------------------------------------------------


def test_provenance_crosschecker_is_pure_stdlib_and_zero_fractalpus_imports() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    target = (
        repo_root
        / "src"
        / "smartscript_depot"
        / "verification"
        / "provenance_crosschecker.py"
    )
    assert target.is_file(), "provenance_crosschecker.py must exist"

    tree = ast.parse(target.read_text(encoding="utf-8"))
    stdlib_names = sys.stdlib_module_names

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                assert top != "fractalpus", f"Forbidden fractalpus import: {alias.name}"
                assert top in stdlib_names or top == "smartscript_depot", (
                    f"Non-stdlib import detected: {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            mod = node.module or ""
            top = mod.split(".", 1)[0]
            assert top != "fractalpus", f"Forbidden fractalpus import: {mod}"
            assert top in stdlib_names or top == "smartscript_depot", (
                f"Non-stdlib import detected: {mod}"
            )
