"""Certificate integrity, quorum, revocation transparency, dual-sig, and crucible verification."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from smartscript_depot.core.canonical import verify_hmac
from smartscript_depot.security.revocation_transparency_log import (
    TransparencyLogCheckpoint,
    TransparencyLogError,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from smartscript_depot.security.verify_signature_gate import verify_signature_gate
from smartscript_depot.verification._certificate_cells.schema import (
    CERTIFICATE_SCHEMA_VERSION,
    StaticProofCertificateV1,
    _manifest_to_mapping,
)
from smartscript_depot.verification._certificate_cells.signing import (
    _fast_canonical_bytes,
    _resolve_cert_hmac_key,
    _resolve_signature_source,
    compute_manifest_sha256,
)
from smartscript_depot.verification.key_rotation_audit_trail import verify_key_audit_chain
from smartscript_depot.verification.krl_lockfile_verifier import verify_krl_and_lockfile
from smartscript_depot.verification.lifecycle_crucible import (
    LifecycleCrucibleReceipt,
    run_pqc_krl_lifecycle_crucible,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    POLICY_DUAL_REQUIRED,
    DualSigBundle,
    DualSigMigrationReceipt,
    verify_dual_sig_migration,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PackEnvelopeV2,
)
from smartscript_depot.verification.pqc_quorum_verifier import (
    PqcQuorumReport,
    verify_pqc_quorum,
)

if TYPE_CHECKING:
    from smartscript_depot.core.dag import DagManifest


def verify_certificate_integrity(
    cert: StaticProofCertificateV1,
    *,
    manifest: Mapping[str, Any] | DagManifest | None = None,
    key: str | bytes | None = None,
    expected_policy_digest: str | None = None,
    allow_insecure_default_key: bool = False,
    krl: Mapping[str, Any] | None = None,
    lockfile: Mapping[str, Any] | None = None,
    key_id: str | None = None,
    pack_sha384: str | None = None,
    quorum_envelopes: Iterable[PackEnvelopeV2 | Mapping[str, Any]] | None = None,
    quorum_trusted_public_keys: Mapping[str, bytes] | None = None,
    quorum_threshold_m: int | None = None,
    pqc_strict: bool = True,
    key_audit_chain: Any = None,
    dual_sig_bundle: DualSigBundle | Mapping[str, Any] | None = None,
    dual_sig_policy_mode: str | None = None,
    dual_sig_ed25519_public_key: bytes | None = None,
    dual_sig_slh_dsa_public_key: bytes | None = None,
    revocation_log_checkpoint: TransparencyLogCheckpoint | Mapping[str, Any] | None = None,
    revocation_log_previous_checkpoint: (
        TransparencyLogCheckpoint | Mapping[str, Any] | None
    ) = None,
    revocation_log_consistency_proof: Sequence[str] | None = None,
    revocation_log_inclusion_leaf: bytes | str | Mapping[str, Any] | None = None,
    revocation_log_inclusion_index: int | None = None,
    revocation_log_inclusion_proof: Sequence[str] | None = None,
    require_signature: bool = False,
    signature_public_key: bytes | None = None,
    signature_trusted_keys: Mapping[str, bytes] | None = None,
    signature_envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None,
    raw_pack_bytes: bytes | None = None,
    signature_source_manifest: Mapping[str, Any] | None = None,
) -> bool:
    """Verify schema, digests, HMAC signature, internal consistency, and policy/manifest bindings."""
    if cert.schema_version != CERTIFICATE_SCHEMA_VERSION:
        return False
    if (
        not isinstance(cert.manifest_sha256, str)
        or not cert.manifest_sha256
        or not isinstance(cert.certificate_sha256, str)
        or not cert.certificate_sha256
        or not isinstance(cert.hmac_signature, str)
        or not cert.hmac_signature
    ):
        return False

    if expected_policy_digest is not None:
        if (
            not isinstance(expected_policy_digest, str)
            or not expected_policy_digest
            or not isinstance(cert.policy_digest, str)
            or not cert.policy_digest
        ):
            return False
        if not hmac.compare_digest(expected_policy_digest, cert.policy_digest):
            return False

    try:
        resolved_key = _resolve_cert_hmac_key(
            key,
            allow_insecure_default_key=allow_insecure_default_key,
        )
        unsigned = cert.unsigned_payload()
        canonical_bytes = _fast_canonical_bytes(unsigned)
    except (ValueError, TypeError):
        return False

    expected_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
    if not hmac.compare_digest(expected_sha256, cert.certificate_sha256):
        return False

    if not verify_hmac(
        canonical_bytes, cert.hmac_signature, key=resolved_key, allow_default=False
    ):
        return False

    expected_verified = bool(
        cert.effect_ok and cert.taint_ok and cert.bounds_ok and len(cert.violations) == 0
    )
    if cert.verified != expected_verified:
        return False

    expected_verdict = "ALIGNED" if cert.verified else "VIOLATION"
    if cert.verdict != expected_verdict:
        return False

    if manifest is not None:
        try:
            expected_manifest_sha = compute_manifest_sha256(manifest)
        except (ValueError, TypeError):
            return False
        if not hmac.compare_digest(expected_manifest_sha, cert.manifest_sha256):
            return False

    if (
        manifest is not None
        or require_signature
        or signature_envelope is not None
        or signature_source_manifest is not None
    ):
        if manifest is None and signature_source_manifest is None:
            return False
        sig_source, sig_raw_bytes = _resolve_signature_source(
            manifest if manifest is not None else signature_source_manifest,  # type: ignore[arg-type]
            signature_source_manifest,
            raw_pack_bytes,
        )
        sig_gate = verify_signature_gate(
            sig_source,
            raw_bytes=sig_raw_bytes,
            envelope=signature_envelope,
            public_key=signature_public_key,
            trusted_keys=signature_trusted_keys,
            require_signature=require_signature,
            pqc_strict=pqc_strict,
        )
        if not sig_gate.ok:
            return False

    quorum_requested = (
        quorum_envelopes is not None
        or quorum_trusted_public_keys is not None
        or quorum_threshold_m is not None
    )
    if quorum_requested:
        if (
            quorum_envelopes is None
            or quorum_trusted_public_keys is None
            or quorum_threshold_m is None
        ):
            return False
        quorum_payload: Mapping[str, Any] = (
            _manifest_to_mapping(manifest) if manifest is not None else cert.to_dict()
        )
        quorum_report = verify_pqc_quorum(
            quorum_payload,
            quorum_envelopes,
            quorum_trusted_public_keys,
            quorum_threshold_m,
            krl=krl,
            pqc_strict=pqc_strict,
        )
        if not quorum_report.ok:
            return False

    run_single_krl = krl is not None and (not quorum_requested or key_id is not None)
    if run_single_krl or lockfile is not None:
        krl_lock_result = verify_krl_and_lockfile(
            pack_id=cert.manifest_id,
            krl=krl if run_single_krl else None,
            key_id=key_id,
            lockfile=lockfile,
            expected_sha256=cert.manifest_sha256 if lockfile is not None else None,
            expected_sha384=pack_sha384,
        )
        if not krl_lock_result.valid:
            return False

    if key_audit_chain is not None:
        audit_result = verify_key_audit_chain(key_audit_chain)
        if not audit_result.chain_valid:
            return False

    dual_sig_requested = (
        dual_sig_bundle is not None
        or dual_sig_policy_mode is not None
        or dual_sig_ed25519_public_key is not None
        or dual_sig_slh_dsa_public_key is not None
    )
    if dual_sig_requested:
        if dual_sig_bundle is None:
            return False
        dual_sig_payload: Mapping[str, Any] = (
            _manifest_to_mapping(manifest) if manifest is not None else cert.to_dict()
        )
        dual_sig_receipt = verify_dual_sig_migration(
            dual_sig_payload,
            dual_sig_bundle,
            policy_mode=(
                dual_sig_policy_mode
                if dual_sig_policy_mode is not None
                else POLICY_DUAL_REQUIRED
            ),
            ed25519_public_key=dual_sig_ed25519_public_key,
            slh_dsa_public_key=dual_sig_slh_dsa_public_key,
        )
        if not dual_sig_receipt.valid:
            return False

    if any(
        arg is not None
        for arg in (
            revocation_log_checkpoint,
            revocation_log_previous_checkpoint,
            revocation_log_consistency_proof,
            revocation_log_inclusion_leaf,
            revocation_log_inclusion_index,
            revocation_log_inclusion_proof,
        )
    ):
        return verify_certificate_revocation_transparency(
            revocation_log_checkpoint=revocation_log_checkpoint,
            revocation_log_previous_checkpoint=revocation_log_previous_checkpoint,
            revocation_log_consistency_proof=revocation_log_consistency_proof,
            revocation_log_inclusion_leaf=revocation_log_inclusion_leaf,
            revocation_log_inclusion_index=revocation_log_inclusion_index,
            revocation_log_inclusion_proof=revocation_log_inclusion_proof,
        )

    return True


def verify_proof_certificate(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
    *,
    manifest: Mapping[str, Any] | DagManifest | None = None,
    key: str | bytes | None = None,
    expected_policy_digest: str | None = None,
    allow_insecure_default_key: bool = False,
    krl: Mapping[str, Any] | None = None,
    lockfile: Mapping[str, Any] | None = None,
    key_id: str | None = None,
    pack_sha384: str | None = None,
    quorum_envelopes: Iterable[PackEnvelopeV2 | Mapping[str, Any]] | None = None,
    quorum_trusted_public_keys: Mapping[str, bytes] | None = None,
    quorum_threshold_m: int | None = None,
    pqc_strict: bool = True,
    key_audit_chain: Any = None,
    dual_sig_bundle: DualSigBundle | Mapping[str, Any] | None = None,
    dual_sig_policy_mode: str | None = None,
    dual_sig_ed25519_public_key: bytes | None = None,
    dual_sig_slh_dsa_public_key: bytes | None = None,
    revocation_log_checkpoint: TransparencyLogCheckpoint | Mapping[str, Any] | None = None,
    revocation_log_previous_checkpoint: (
        TransparencyLogCheckpoint | Mapping[str, Any] | None
    ) = None,
    revocation_log_consistency_proof: Sequence[str] | None = None,
    revocation_log_inclusion_leaf: bytes | str | Mapping[str, Any] | None = None,
    revocation_log_inclusion_index: int | None = None,
    revocation_log_inclusion_proof: Sequence[str] | None = None,
    require_signature: bool = False,
    signature_public_key: bytes | None = None,
    signature_trusted_keys: Mapping[str, bytes] | None = None,
    signature_envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None,
    raw_pack_bytes: bytes | None = None,
    signature_source_manifest: Mapping[str, Any] | None = None,
) -> bool:
    """Verify a ``StaticProofCertificateV1`` instance or serialized dict, failing closed."""
    if isinstance(cert, StaticProofCertificateV1):
        obj = cert
    else:
        try:
            obj = StaticProofCertificateV1.from_dict(cert)
        except (ValueError, TypeError):
            return False
    return obj.verify_integrity(
        manifest=manifest,
        key=key,
        expected_policy_digest=expected_policy_digest,
        allow_insecure_default_key=allow_insecure_default_key,
        krl=krl,
        lockfile=lockfile,
        key_id=key_id,
        pack_sha384=pack_sha384,
        quorum_envelopes=quorum_envelopes,
        quorum_trusted_public_keys=quorum_trusted_public_keys,
        quorum_threshold_m=quorum_threshold_m,
        pqc_strict=pqc_strict,
        key_audit_chain=key_audit_chain,
        dual_sig_bundle=dual_sig_bundle,
        dual_sig_policy_mode=dual_sig_policy_mode,
        dual_sig_ed25519_public_key=dual_sig_ed25519_public_key,
        dual_sig_slh_dsa_public_key=dual_sig_slh_dsa_public_key,
        revocation_log_checkpoint=revocation_log_checkpoint,
        revocation_log_previous_checkpoint=revocation_log_previous_checkpoint,
        revocation_log_consistency_proof=revocation_log_consistency_proof,
        revocation_log_inclusion_leaf=revocation_log_inclusion_leaf,
        revocation_log_inclusion_index=revocation_log_inclusion_index,
        revocation_log_inclusion_proof=revocation_log_inclusion_proof,
        require_signature=require_signature,
        signature_public_key=signature_public_key,
        signature_trusted_keys=signature_trusted_keys,
        signature_envelope=signature_envelope,
        raw_pack_bytes=raw_pack_bytes,
        signature_source_manifest=signature_source_manifest,
    )


def verify_certificate_quorum(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
    *,
    envelopes: Iterable[PackEnvelopeV2 | Mapping[str, Any]],
    trusted_public_keys: Mapping[str, bytes],
    threshold_m: int,
    manifest: Mapping[str, Any] | DagManifest | None = None,
    krl: Mapping[str, Any] | None = None,
    pqc_strict: bool = True,
) -> PqcQuorumReport:
    """Verify an M-of-N PQC quorum against a certificate or its bound manifest."""
    if manifest is not None:
        payload: Mapping[str, Any] = _manifest_to_mapping(manifest)
    elif isinstance(cert, StaticProofCertificateV1):
        payload = cert.to_dict()
    else:
        payload = cert
    return verify_pqc_quorum(
        payload,
        envelopes,
        trusted_public_keys,
        threshold_m,
        krl=krl,
        pqc_strict=pqc_strict,
    )


def verify_certificate_revocation_transparency(
    *,
    revocation_log_checkpoint: TransparencyLogCheckpoint | Mapping[str, Any] | None = None,
    revocation_log_previous_checkpoint: (
        TransparencyLogCheckpoint | Mapping[str, Any] | None
    ) = None,
    revocation_log_consistency_proof: Sequence[str] | None = None,
    revocation_log_inclusion_leaf: bytes | str | Mapping[str, Any] | None = None,
    revocation_log_inclusion_index: int | None = None,
    revocation_log_inclusion_proof: Sequence[str] | None = None,
    require_signature: bool = False,
    signature_public_key: bytes | None = None,
    signature_trusted_keys: Mapping[str, bytes] | None = None,
    signature_envelope: PackEnvelopeV2 | Mapping[str, Any] | None = None,
    raw_pack_bytes: bytes | None = None,
    signature_source_manifest: Mapping[str, Any] | None = None,
) -> bool:
    """Verify optional revocation transparency log consistency and inclusion proofs."""
    try:
        checkpoint: TransparencyLogCheckpoint | None = None
        if revocation_log_checkpoint is not None:
            if isinstance(revocation_log_checkpoint, TransparencyLogCheckpoint):
                checkpoint = revocation_log_checkpoint
            elif isinstance(revocation_log_checkpoint, Mapping):
                checkpoint = TransparencyLogCheckpoint.from_dict(revocation_log_checkpoint)
            else:
                return False

        consistency_requested = (
            revocation_log_previous_checkpoint is not None
            or revocation_log_consistency_proof is not None
        )
        if consistency_requested:
            if (
                revocation_log_previous_checkpoint is None
                or checkpoint is None
                or revocation_log_consistency_proof is None
            ):
                return False
            verify_consistency_proof(
                revocation_log_previous_checkpoint,
                checkpoint,
                revocation_log_consistency_proof,
                raise_on_error=True,
            )

        inclusion_requested = (
            revocation_log_inclusion_leaf is not None
            or revocation_log_inclusion_index is not None
            or revocation_log_inclusion_proof is not None
        )
        if inclusion_requested:
            if (
                revocation_log_inclusion_leaf is None
                or revocation_log_inclusion_index is None
                or revocation_log_inclusion_proof is None
                or checkpoint is None
            ):
                return False
            verify_inclusion_proof(
                revocation_log_inclusion_leaf,
                revocation_log_inclusion_index,
                checkpoint.tree_size,
                revocation_log_inclusion_proof,
                checkpoint.root_hash,
                raise_on_error=True,
            )
    except (TransparencyLogError, ValueError, TypeError):
        return False
    return True


def verify_certificate_dual_sig_migration(
    cert: StaticProofCertificateV1 | Mapping[str, Any],
    *,
    bundle: DualSigBundle | Mapping[str, Any],
    policy_mode: str = POLICY_DUAL_REQUIRED,
    ed25519_public_key: bytes | None = None,
    slh_dsa_public_key: bytes | None = None,
    manifest: Mapping[str, Any] | DagManifest | None = None,
) -> DualSigMigrationReceipt:
    """Verify a dual-signature migration bundle against a certificate or its bound manifest."""
    if manifest is not None:
        payload: Mapping[str, Any] = _manifest_to_mapping(manifest)
    elif isinstance(cert, StaticProofCertificateV1):
        payload = cert.to_dict()
    else:
        payload = cert
    return verify_dual_sig_migration(
        payload,
        bundle,
        policy_mode=policy_mode,
        ed25519_public_key=ed25519_public_key,
        slh_dsa_public_key=slh_dsa_public_key,
    )


def certify_lifecycle_crucible(
    *,
    pack_id: str = "demo/lifecycle-crucible",
    key_id: str = "key-crucible-v1",
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    repo_root: Path | str | None = None,
    seed: bytes | None = None,
    deterministic: bool = True,
) -> LifecycleCrucibleReceipt:
    """Run and return the PQC + KRL + lockfile lifecycle crucible certification receipt."""
    return run_pqc_krl_lifecycle_crucible(
        pack_id=pack_id,
        key_id=key_id,
        alg=alg,
        digest_alg=digest_alg,
        repo_root=repo_root,
        seed=seed,
        deterministic=deterministic,
    )
