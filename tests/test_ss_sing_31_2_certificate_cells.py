"""Behavioral tests for SS-SING-31-2 (#557): certificate cells & slh_dsa_archive_verifier export."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot import verification
from smartscript_depot.core.verdicts import canonical_json_dumps
from smartscript_depot.security.revocation_transparency_log import RevocationTransparencyLog
from smartscript_depot.verification import certificate
from smartscript_depot.verification import slh_dsa_archive_verifier as archive_mod
from smartscript_depot.verification._certificate_cells import chain as cert_chain
from smartscript_depot.verification._certificate_cells import schema as cert_schema
from smartscript_depot.verification._certificate_cells import signing as cert_signing
from smartscript_depot.verification.certificate import (
    CERTIFICATE_SCHEMA_VERSION,
    KeyRotationAuditTrail,
    StaticProofCertificateV1,
    certify_lifecycle_crucible,
    compute_manifest_sha256,
    compute_policy_digest,
    seal_proof_certificate,
    verify_certificate_dual_sig_migration,
    verify_certificate_quorum,
    verify_certificate_revocation_transparency,
    verify_proof_certificate,
)
from smartscript_depot.verification.krl_lockfile_verifier import (
    KRL_SCHEMA_VERSION,
    LOCKFILE_SCHEMA_VERSION,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    POLICY_DUAL_REQUIRED,
    ed25519_generate_keypair,
    sign_dual_sig_bundle,
)
from smartscript_depot.verification.pqc_envelope import DEFAULT_PQC_ALG, sign_pack_envelope
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair as slh_dsa_generate_keypair

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CERT_PATH = _REPO_ROOT / "src" / "smartscript_depot" / "verification" / "certificate.py"
_CELLS_DIR = _REPO_ROOT / "src" / "smartscript_depot" / "verification" / "_certificate_cells"
_TEST_HMAC_KEY = "ss-sing-31-2-unit-test-hmac-key"
_SAMPLE_MANIFEST: dict[str, Any] = {
    "id": "demo/cert-cells-pack",
    "version": "1.0.0",
    "steps": [{"id": "s1", "kind": "deterministic"}],
}


def _seal_ok(
    manifest: dict[str, Any] | None = None,
    *,
    policy_dict: dict[str, Any] | None = None,
    key: str = _TEST_HMAC_KEY,
    issued_at_utc: str = "2027-01-02T00:00:00Z",
) -> StaticProofCertificateV1:
    m = manifest if manifest is not None else _SAMPLE_MANIFEST
    ok_effect = {"ok": True, "inferred_effects": ["read"], "declared_effects": ["read"]}
    ok_taint = {"ok": True, "violations": [], "warnings": []}
    ok_bounds = {
        "ok": True,
        "max_depth_bound": 3,
        "max_cost_usd_bound": 0.02,
        "max_s2_calls_bound": 1,
    }
    return seal_proof_certificate(
        manifest=m,
        manifest_id=str(m["id"]),
        effect_result=ok_effect,
        taint_result=ok_taint,
        bounds_result=ok_bounds,
        policy_dict=policy_dict,
        key=key,
        issued_at_utc=issued_at_utc,
    )


def test_certificate_facade_loc_ceiling_and_pure_stdlib_cells() -> None:
    """certificate.py stays <= 450 LOC and delegates to pure-stdlib _certificate_cells."""
    loc = len(_CERT_PATH.read_text(encoding="utf-8").splitlines())
    assert loc <= 450, f"certificate.py exceeded 450 LOC ceiling: {loc}"

    for name in ("__init__.py", "schema.py", "signing.py", "chain.py"):
        assert (_CELLS_DIR / name).is_file(), f"Missing cell file: {name}"

    assert certificate.StaticProofCertificateV1 is cert_schema.StaticProofCertificateV1
    assert certificate.seal_proof_certificate is cert_signing.seal_proof_certificate
    assert certificate.verify_proof_certificate is cert_chain.verify_proof_certificate
    assert certificate.verify_certificate_quorum is cert_chain.verify_certificate_quorum
    assert (
        certificate.verify_certificate_revocation_transparency
        is cert_chain.verify_certificate_revocation_transparency
    )
    assert (
        certificate.verify_certificate_dual_sig_migration
        is cert_chain.verify_certificate_dual_sig_migration
    )
    assert certificate.certify_lifecycle_crucible is cert_chain.certify_lifecycle_crucible

    for sym in certificate.__all__:
        assert getattr(certificate, sym) is not None, f"certificate.{sym} is None"

    for py_file in [_CERT_PATH, *sorted(_CELLS_DIR.glob("*.py"))]:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "fractalpus"
                    assert not alias.name.startswith("fractalpus.")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != "fractalpus"
                assert not mod.startswith("fractalpus.")


def test_digest_determinism_and_fast_canonical_bytes_parity() -> None:
    """Canonical SHA-256 digests and _fast_canonical_bytes match canonical_json_dumps."""
    m_a = {"b": 2, "a": {"y": [1, True, None, "caf\u00e9"], "x": 1.5}}
    m_b = {"a": {"x": 1.5, "y": [1, True, None, "caf\u00e9"]}, "b": 2}
    assert compute_manifest_sha256(m_a) == compute_manifest_sha256(m_b)
    assert compute_policy_digest(None) == compute_policy_digest({})
    assert compute_policy_digest({"k1": 1, "k2": 2}) == compute_policy_digest({"k2": 2, "k1": 1})

    for sample in (m_a, {"tuple_val": (1, 2)}, {"nested": [{"z": 0}]}):
        assert cert_signing._fast_canonical_bytes(sample) == canonical_json_dumps(sample).encode("utf-8")


def test_certificate_seal_roundtrip_tamper_and_strict_from_dict() -> None:
    """Sealing, JSON round-trip, tamper rejection, and strict schema validation all hold."""
    policy = {"allowed_effects": ["read"], "max_depth": 8}
    cert = _seal_ok(policy_dict=policy)
    assert cert.schema_version == CERTIFICATE_SCHEMA_VERSION
    assert cert.verified is True
    assert cert.verdict == "ALIGNED"
    assert cert.static_policy_ok is True

    expected_sha256 = hashlib.sha256(
        canonical_json_dumps(cert.unsigned_payload()).encode("utf-8")
    ).hexdigest()
    assert cert.certificate_sha256 == expected_sha256

    serialized = json.loads(json.dumps(cert.to_dict()))
    restored = StaticProofCertificateV1.from_dict(serialized)
    assert restored.to_dict() == cert.to_dict()
    assert restored.verify_integrity(
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        expected_policy_digest=compute_policy_digest(policy),
    )
    assert verify_proof_certificate(serialized, manifest=_SAMPLE_MANIFEST, key=_TEST_HMAC_KEY)

    assert not verify_proof_certificate(cert, manifest=_SAMPLE_MANIFEST, key="wrong-key")
    assert not verify_proof_certificate(
        cert,
        manifest={**_SAMPLE_MANIFEST, "version": "9.9.9"},
        key=_TEST_HMAC_KEY,
    )
    assert not verify_proof_certificate(
        cert,
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        expected_policy_digest=compute_policy_digest({"max_depth": 99}),
    )

    tampered = dict(serialized)
    tampered["max_depth_bound"] = 999
    assert not verify_proof_certificate(tampered, key=_TEST_HMAC_KEY)

    bad_float = dict(serialized)
    bad_float["verification_ms"] = float("nan")
    with pytest.raises(ValueError, match="finite"):
        StaticProofCertificateV1.from_dict(bad_float)

    missing_key = dict(serialized)
    missing_key.pop("hmac_signature")
    with pytest.raises(ValueError, match="hmac_signature"):
        StaticProofCertificateV1.from_dict(missing_key)


def test_certificate_chain_verifications_krl_sha384_audit_rtl_quorum_and_dualsig() -> None:
    """Chain verification helpers bind SHA-384 lockfiles, audit trails, RTL, quorum, and dual-sig."""
    cert = _seal_ok()
    pack_bytes = json.dumps(_SAMPLE_MANIFEST, sort_keys=True).encode("utf-8")
    pack_sha384 = hashlib.sha384(pack_bytes).hexdigest()
    assert len(pack_sha384) == 96

    krl = {"schema_version": KRL_SCHEMA_VERSION, "revoked_key_ids": ["revoked-key"]}
    lockfile = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {
            _SAMPLE_MANIFEST["id"]: {
                "sha256": cert.manifest_sha256,
                "sha384": pack_sha384,
            }
        },
    }
    assert verify_proof_certificate(
        cert,
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        krl=krl,
        lockfile=lockfile,
        key_id="active-key",
        pack_sha384=pack_sha384,
    )
    assert not verify_proof_certificate(
        cert,
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        krl=krl,
        lockfile=lockfile,
        key_id="revoked-key",
        pack_sha384=pack_sha384,
    )
    assert not verify_proof_certificate(
        cert,
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        lockfile=lockfile,
        pack_sha384=("0" if pack_sha384[0] != "0" else "1") + pack_sha384[1:],
    )

    trail = KeyRotationAuditTrail()
    trail.append(0, "pqc-k1", "create", attestation_sha384="a" * 96, timestamp_utc="2027-01-01T00:00:00Z")
    trail.append(1, "pqc-k2", "rotate", attestation_sha384="b" * 96, timestamp_utc="2027-01-01T01:00:00Z")
    assert verify_proof_certificate(cert, key=_TEST_HMAC_KEY, key_audit_chain=trail)

    entries = [{"event_id": f"e-{i}", "key_id": f"k-{i}", "status": "revoked"} for i in range(4)]
    old_cp = RevocationTransparencyLog(registry_id="krl", leaves=entries[:2]).checkpoint()
    new_log = RevocationTransparencyLog(registry_id="krl", leaves=entries)
    new_cp = new_log.checkpoint()
    cproof = new_log.consistency_proof(2, 4)
    inc = new_log.inclusion_proof(2)
    assert verify_certificate_revocation_transparency(
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
        revocation_log_consistency_proof=cproof.proof_path,
        revocation_log_inclusion_leaf=entries[2],
        revocation_log_inclusion_index=2,
        revocation_log_inclusion_proof=inc.audit_path,
    )
    assert verify_proof_certificate(
        cert,
        key=_TEST_HMAC_KEY,
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
        revocation_log_consistency_proof=cproof.proof_path,
    )
    assert not verify_certificate_revocation_transparency(
        revocation_log_checkpoint=new_cp,
        revocation_log_previous_checkpoint=old_cp,
    )

    slh_pk1, slh_sk1 = slh_dsa_generate_keypair(
        alg=DEFAULT_PQC_ALG,
        sk_seed=b"\x01" * 32,
        sk_prf=b"\x02" * 32,
        pk_seed=b"\x03" * 32,
    )
    slh_pk2, slh_sk2 = slh_dsa_generate_keypair(
        alg=DEFAULT_PQC_ALG,
        sk_seed=b"\x04" * 32,
        sk_prf=b"\x05" * 32,
        pk_seed=b"\x06" * 32,
    )
    env1 = sign_pack_envelope(_SAMPLE_MANIFEST, secret_key=slh_sk1, key_id="k1", alg=DEFAULT_PQC_ALG, deterministic=True)
    env2 = sign_pack_envelope(_SAMPLE_MANIFEST, secret_key=slh_sk2, key_id="k2", alg=DEFAULT_PQC_ALG, deterministic=True)
    qreport = verify_certificate_quorum(
        cert,
        envelopes=[env1, env2],
        trusted_public_keys={"k1": slh_pk1, "k2": slh_pk2},
        threshold_m=2,
        manifest=_SAMPLE_MANIFEST,
    )
    assert qreport.ok is True
    assert verify_proof_certificate(
        cert,
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        quorum_envelopes=[env1, env2],
        quorum_trusted_public_keys={"k1": slh_pk1, "k2": slh_pk2},
        quorum_threshold_m=2,
    )

    ed_pk, ed_sk = ed25519_generate_keypair(seed=b"\x11" * 32)
    bundle = sign_dual_sig_bundle(
        _SAMPLE_MANIFEST,
        ed25519_secret_key=ed_sk,
        slh_dsa_secret_key=slh_sk1,
        slh_dsa_alg=DEFAULT_PQC_ALG,
        deterministic=True,
    )
    ds_receipt = verify_certificate_dual_sig_migration(
        cert,
        bundle=bundle,
        policy_mode=POLICY_DUAL_REQUIRED,
        ed25519_public_key=ed_pk,
        slh_dsa_public_key=slh_pk1,
        manifest=_SAMPLE_MANIFEST,
    )
    assert ds_receipt.valid is True
    assert verify_proof_certificate(
        cert,
        manifest=_SAMPLE_MANIFEST,
        key=_TEST_HMAC_KEY,
        dual_sig_bundle=bundle,
        dual_sig_policy_mode=POLICY_DUAL_REQUIRED,
        dual_sig_ed25519_public_key=ed_pk,
        dual_sig_slh_dsa_public_key=slh_pk1,
    )

    crucible_receipt = certify_lifecycle_crucible(
        pack_id="demo/cert-cells-crucible",
        key_id="key-cells-v1",
        seed=b"ss-sing-31-2-crucible-seed",
    )
    assert crucible_receipt.all_passed is True
    assert len(crucible_receipt.payload_sha384) == 96


def test_verification_exports_slh_dsa_archive_verifier_lazily() -> None:
    """slh_dsa_archive_verifier is re-exported lazily from smartscript_depot.verification."""
    src_dir = _REPO_ROOT / "src"
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else str(src_dir)
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import json, sys, smartscript_depot.verification as v; "
                "print(json.dumps({'loaded': 'smartscript_depot.verification.slh_dsa_archive_verifier' in sys.modules, "
                "'exported': 'verify_slh_dsa_archive' in v.__all__}))"
            ),
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
        env=env,
    )
    info = json.loads(proc.stdout)
    assert info["loaded"] is False
    assert info["exported"] is True

    for name in archive_mod.__all__:
        assert name in verification.__all__, f"Missing {name} in verification.__all__"
        assert getattr(verification, name) is getattr(archive_mod, name)

    pk, sk = slh_dsa_generate_keypair(
        alg="SLH-DSA-SHA2-256f",
        sk_seed=b"\x21" * 32,
        sk_prf=b"\x22" * 32,
        pk_seed=b"\x23" * 32,
    )
    payload = b"ss-sing-31-2-archive-payload"
    envelope = verification.sign_slh_dsa_archive(
        payload,
        secret_key=sk,
        public_key=pk,
        parameter_set="SLH-DSA-SHA2-256f",
        archive_id="archive-557",
        deterministic=True,
    )
    assert envelope.payload_sha384 == verification.compute_archive_sha384(payload)
    assert len(envelope.payload_sha384) == verification.SHA384_HEX_LENGTH

    ok_receipt = verification.verify_slh_dsa_archive(payload, envelope, public_key=pk)
    assert ok_receipt.verified is True
    assert ok_receipt.reason_codes == ()

    bad_receipt = verification.verify_slh_dsa_archive(payload + b"!", envelope, public_key=pk)
    assert bad_receipt.verified is False
    assert verification.REASON_PAYLOAD_DIGEST_MISMATCH in bad_receipt.reason_codes
