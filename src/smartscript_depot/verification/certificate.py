"""Canonical SHA-256 and HMAC-signed static proof certificates (StaticProofCertificateV1).

Reuses deterministic canonical JSON serialization and HMAC-SHA256 primitives
from ``smartscript_depot.core.verdicts``. Implementation is decomposed into
pure-stdlib internal cells under ``_certificate_cells/``.
"""

from __future__ import annotations

from smartscript_depot.security.revocation_transparency_log import (
    ConsistencyProofError,
    InclusionProofError,
    TransparencyLogCheckpoint,
    TransparencyLogError,
    verify_consistency_proof,
    verify_inclusion_proof,
)
from smartscript_depot.verification._certificate_cells.chain import (
    certify_lifecycle_crucible,
    verify_certificate_dual_sig_migration,
    verify_certificate_integrity,  # noqa: F401
    verify_certificate_quorum,
    verify_certificate_revocation_transparency,
    verify_proof_certificate,
)
from smartscript_depot.verification._certificate_cells.schema import (  # noqa: F401
    _REQUIRED_CERT_KEYS,
    CERTIFICATE_SCHEMA_VERSION,
    StaticProofCertificateV1,
    _get_attr_or_key,
    _manifest_to_mapping,
    _require_bool,
    _require_finite_float,
    _require_int,
    _require_str,
    _require_str_tuple,
    _require_violations_tuple,
    _serialize_violation,
)
from smartscript_depot.verification._certificate_cells.signing import (  # noqa: F401
    _fast_canonical_bytes,
    _is_plain_json_tree,
    _resolve_cert_hmac_key,
    _resolve_signature_source,
    compute_manifest_sha256,
    compute_policy_digest,
    seal_proof_certificate,
)
from smartscript_depot.verification.key_rotation_audit_trail import (
    GENESIS_PREV_SHA384,
    KeyAuditVerificationResult,
    KeyLifecycleEvent,
    KeyRotationAuditTrail,
    SecretMaterialError,
    verify_key_audit_chain,
)
from smartscript_depot.verification.lifecycle_crucible import (
    LifecycleCrucibleReceipt,
    LifecycleStageReceipt,
    run_pqc_krl_lifecycle_crucible,
)
from smartscript_depot.verification.pqc_dual_sig_migrator import (
    POLICY_DUAL_OPTIONAL,
    POLICY_DUAL_REQUIRED,
    POLICY_PQC_ONLY,
    SUPPORTED_MIGRATION_POLICIES,
    DualSigBundle,
    DualSigMigrationReceipt,
    sign_dual_sig_bundle,
    verify_dual_sig_migration,
)
from smartscript_depot.verification.pqc_quorum_verifier import (
    PqcQuorumReport,
    verify_pqc_quorum,
)

__all__ = [
    "CERTIFICATE_SCHEMA_VERSION",
    "GENESIS_PREV_SHA384",
    "POLICY_DUAL_OPTIONAL",
    "POLICY_DUAL_REQUIRED",
    "POLICY_PQC_ONLY",
    "SUPPORTED_MIGRATION_POLICIES",
    "ConsistencyProofError",
    "DualSigBundle",
    "DualSigMigrationReceipt",
    "InclusionProofError",
    "KeyAuditVerificationResult",
    "KeyLifecycleEvent",
    "KeyRotationAuditTrail",
    "LifecycleCrucibleReceipt",
    "LifecycleStageReceipt",
    "PqcQuorumReport",
    "SecretMaterialError",
    "StaticProofCertificateV1",
    "TransparencyLogCheckpoint",
    "TransparencyLogError",
    "certify_lifecycle_crucible",
    "compute_manifest_sha256",
    "compute_policy_digest",
    "run_pqc_krl_lifecycle_crucible",
    "seal_proof_certificate",
    "sign_dual_sig_bundle",
    "verify_certificate_dual_sig_migration",
    "verify_certificate_quorum",
    "verify_certificate_revocation_transparency",
    "verify_consistency_proof",
    "verify_dual_sig_migration",
    "verify_inclusion_proof",
    "verify_key_audit_chain",
    "verify_pqc_quorum",
    "verify_proof_certificate",
]
