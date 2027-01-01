"""Air-gapped mirror Merkle tree verifier with post-quantum signatures.

Builds and verifies domain-separated SHA-384 Merkle manifests over air-gapped
mirror directories, bound by NIST FIPS 205 SLH-DSA or FIPS 204 ML-DSA-87
signatures. Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from smartscript_depot.verification import pqc_slh_dsa

if TYPE_CHECKING:
    from smartscript_depot.mirror.mirror_integrity_healer import MirrorHealReceipt

AIRGAP_MERKLE_SCHEMA_VERSION = "airgap_merkle_manifest.v1"
DEFAULT_MERKLE_DIGEST_ALG = "sha384"
DEFAULT_PQC_ALG = "slh-dsa-shake-256f"
SUPPORTED_SLH_DSA_ALGS: frozenset[str] = frozenset({"slh-dsa-shake-256f", "slh-dsa-sha2-256f"})
SUPPORTED_PQC_ALGS: frozenset[str] = frozenset(
    {"slh-dsa-shake-256f", "slh-dsa-sha2-256f", "ml-dsa-87"}
)
LEAF_DOMAIN_PREFIX = b"\x00"
INTERNAL_DOMAIN_PREFIX = b"\x01"
EMPTY_TREE_DOMAIN_INPUT = b"\x02empty"
EMPTY_MERKLE_ROOT = hashlib.sha384(EMPTY_TREE_DOMAIN_INPUT).hexdigest()

_PQC_DOMAIN_CONTEXT = b"smartscript-depot:airgap-merkle:v1"
_HASH_CHUNK_SIZE = 65536
_DRIVE_LETTER_RE = re.compile(r"^[A-Za-z]:")
_SHA384_HEX_LEN = 96


class AirgapMirrorError(ValueError):
    """Base error for air-gapped mirror Merkle verification failures."""


class MerkleRootMismatchError(AirgapMirrorError):
    """Raised when the computed Merkle root or leaf set does not match the manifest."""


class PqcManifestSignatureError(AirgapMirrorError):
    """Raised when a manifest PQC signature is missing, invalid, or uses a disallowed algorithm."""


class PathHygieneError(AirgapMirrorError):
    """Raised when a relative path or symlink violates mirror directory confinement."""


@dataclass(frozen=True)
class MerkleLeaf:
    """Single file leaf in the air-gapped mirror Merkle tree."""

    path: str
    file_sha384: str
    leaf_hash: str

    def to_dict(self) -> dict[str, str]:
        return {
            "path": self.path,
            "file_sha384": self.file_sha384,
            "leaf_hash": self.leaf_hash,
        }


@dataclass(frozen=True)
class MerkleProofStep:
    """One sibling step along a Merkle inclusion proof path."""

    sibling_hash: str
    side: Literal["left", "right"]

    def to_dict(self) -> dict[str, str]:
        return {
            "sibling_hash": self.sibling_hash,
            "side": self.side,
        }


@dataclass(frozen=True)
class MerkleInclusionProof:
    """Merkle inclusion proof binding a leaf path and hash to a tree root."""

    path: str
    leaf_hash: str
    steps: tuple[MerkleProofStep, ...]
    root: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "leaf_hash": self.leaf_hash,
            "steps": [step.to_dict() for step in self.steps],
            "root": self.root,
        }


@dataclass(frozen=True)
class AirgapMerkleVerificationReceipt:
    """Structured result of verifying an air-gapped mirror directory against a manifest."""

    ok: bool
    merkle_valid: bool
    pqc_valid: bool
    computed_merkle_root: str
    expected_merkle_root: str
    verified_leaf_count: int
    inclusion_proofs: dict[str, MerkleInclusionProof]
    pqc_algorithm: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "merkle_valid": self.merkle_valid,
            "pqc_valid": self.pqc_valid,
            "computed_merkle_root": self.computed_merkle_root,
            "expected_merkle_root": self.expected_merkle_root,
            "verified_leaf_count": self.verified_leaf_count,
            "inclusion_proofs": {
                path: proof.to_dict() for path, proof in self.inclusion_proofs.items()
            },
            "pqc_algorithm": self.pqc_algorithm,
            "errors": list(self.errors),
        }


def validate_relative_posix_path(raw_path: Any) -> str:
    """Validate and return a safe relative POSIX path string."""
    if not isinstance(raw_path, str):
        raise PathHygieneError(f"Path must be a string, got {type(raw_path).__name__}")
    if not raw_path:
        raise PathHygieneError("Path must not be empty")
    if "\x00" in raw_path:
        raise PathHygieneError("Path must not contain null bytes")
    if "\\" in raw_path:
        raise PathHygieneError(f"Path must use POSIX separators only: {raw_path!r}")
    if raw_path.startswith("/"):
        raise PathHygieneError(f"Path must be relative, not absolute: {raw_path!r}")
    if _DRIVE_LETTER_RE.match(raw_path):
        raise PathHygieneError(f"Path must not include a drive letter: {raw_path!r}")
    parts = raw_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PathHygieneError(f"Path contains unsafe or empty segment: {raw_path!r}")
    return raw_path


def compute_leaf_hash(relative_posix_path: str, file_sha384: str) -> str:
    """Compute domain-separated SHA-384 Merkle leaf hash."""
    clean_path = validate_relative_posix_path(relative_posix_path)
    digest_input = LEAF_DOMAIN_PREFIX + f"{clean_path}\n{file_sha384}".encode()
    return hashlib.sha384(digest_input).hexdigest()


def compute_internal_hash(left_hex: str, right_hex: str) -> str:
    """Compute domain-separated SHA-384 Merkle internal node hash."""
    left_bytes = bytes.fromhex(left_hex)
    right_bytes = bytes.fromhex(right_hex)
    return hashlib.sha384(INTERNAL_DOMAIN_PREFIX + left_bytes + right_bytes).hexdigest()


def _sha384_file(file_path: Path) -> str:
    hasher = hashlib.sha384()
    with file_path.open("rb") as handle:
        while chunk := handle.read(_HASH_CHUNK_SIZE):
            hasher.update(chunk)
    return hasher.hexdigest()


def _leaf_hash_of(item: MerkleLeaf | str) -> str:
    return item.leaf_hash if isinstance(item, MerkleLeaf) else item


def _canonical_signing_bytes(payload: Mapping[str, Any]) -> bytes:
    canonical = {
        "schema_version": payload["schema_version"],
        "digest_alg": payload["digest_alg"],
        "merkle_root": payload["merkle_root"],
        "pack_count": payload["pack_count"],
        "generated_utc": payload["generated_utc"],
        "alg": payload["alg"],
        "key_id": payload["key_id"],
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _normalize_pqc_alg(raw_alg: Any) -> str:
    if not isinstance(raw_alg, str) or not raw_alg.strip():
        return ""
    return raw_alg.strip().lower()


def _is_valid_sha384_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != _SHA384_HEX_LEN:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def scan_mirror_leaves(
    mirror_dir: Path | str,
    *,
    exclude_names: frozenset[str] = frozenset(),
) -> tuple[MerkleLeaf, ...]:
    """Recursively scan ``mirror_dir`` and return sorted Merkle leaves.

    Blocks symlink escapes outside ``mirror_dir`` with ``PathHygieneError``.
    Skips files whose relative POSIX path or basename is in ``exclude_names``.
    """
    root = Path(mirror_dir).resolve()
    if not root.is_dir():
        raise AirgapMirrorError(f"Mirror directory does not exist: {mirror_dir}")

    leaves: list[MerkleLeaf] = []
    for entry in root.rglob("*"):
        if entry.is_dir() and not entry.is_symlink():
            continue
        resolved = entry.resolve()
        if not resolved.is_relative_to(root):
            raise PathHygieneError(f"Symlink escapes mirror root: {entry.name}")
        if not resolved.is_file():
            continue
        rel_posix = validate_relative_posix_path(entry.relative_to(root).as_posix())
        if rel_posix in exclude_names or entry.name in exclude_names:
            continue
        file_sha384 = _sha384_file(resolved)
        leaf_hash = compute_leaf_hash(rel_posix, file_sha384)
        leaves.append(MerkleLeaf(path=rel_posix, file_sha384=file_sha384, leaf_hash=leaf_hash))

    leaves.sort(key=lambda leaf: leaf.path)
    return tuple(leaves)


def compute_merkle_root(leaves: Sequence[MerkleLeaf | str]) -> str:
    """Compute the SHA-384 Merkle root over ``leaves``.

    An empty sequence returns ``EMPTY_MERKLE_ROOT``. Odd levels duplicate the last node.
    """
    if not leaves:
        return EMPTY_MERKLE_ROOT

    level = [_leaf_hash_of(item) for item in leaves]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            next_level.append(compute_internal_hash(level[idx], level[idx + 1]))
        level = next_level
    return level[0]


def generate_inclusion_proof(
    leaves: Sequence[MerkleLeaf],
    target_path: str,
) -> MerkleInclusionProof:
    """Generate a Merkle inclusion proof for ``target_path`` in ``leaves``."""
    clean_target = validate_relative_posix_path(target_path)
    target_index: int | None = None
    for idx, leaf in enumerate(leaves):
        if leaf.path == clean_target:
            target_index = idx
            break
    if target_index is None:
        raise AirgapMirrorError(f"Target path not found in leaves: {clean_target!r}")

    level = [leaf.leaf_hash for leaf in leaves]
    index = target_index
    steps: list[MerkleProofStep] = []

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        if index % 2 == 0:
            steps.append(MerkleProofStep(sibling_hash=level[index + 1], side="right"))
        else:
            steps.append(MerkleProofStep(sibling_hash=level[index - 1], side="left"))
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            next_level.append(compute_internal_hash(level[idx], level[idx + 1]))
        level = next_level
        index //= 2

    target_leaf = leaves[target_index]
    return MerkleInclusionProof(
        path=target_leaf.path,
        leaf_hash=target_leaf.leaf_hash,
        steps=tuple(steps),
        root=level[0],
    )


def verify_inclusion_proof(
    leaf_hash: str,
    proof: MerkleInclusionProof | Sequence[MerkleProofStep],
    expected_root: str,
) -> bool:
    """Verify a Merkle inclusion proof statelessly using constant-time comparison."""
    if not _is_valid_sha384_hex(leaf_hash) or not _is_valid_sha384_hex(expected_root):
        return False

    steps = proof.steps if isinstance(proof, MerkleInclusionProof) else proof
    current = leaf_hash
    for step in steps:
        if not _is_valid_sha384_hex(step.sibling_hash):
            return False
        if step.side == "left":
            current = compute_internal_hash(step.sibling_hash, current)
        elif step.side == "right":
            current = compute_internal_hash(current, step.sibling_hash)
        else:
            return False

    return hmac.compare_digest(current, expected_root)


def _sign_manifest_payload(
    alg: str,
    signing_bytes: bytes,
    *,
    secret_key: bytes | None,
    mldsa_signer: Callable[[bytes], bytes] | None,
) -> bytes:
    if alg in SUPPORTED_SLH_DSA_ALGS:
        if secret_key is None:
            raise PqcManifestSignatureError(f"secret_key is required for {alg}")
        return pqc_slh_dsa.sign(
            secret_key,
            signing_bytes,
            alg=alg,
            context=_PQC_DOMAIN_CONTEXT,
        )
    if alg == "ml-dsa-87":
        if mldsa_signer is None:
            raise PqcManifestSignatureError("mldsa_signer is required for ml-dsa-87")
        return mldsa_signer(signing_bytes)
    raise PqcManifestSignatureError(f"Unsupported PQC algorithm: {alg!r}")


def build_airgap_merkle_manifest(
    mirror_dir: Path | str,
    *,
    pqc_alg: str = DEFAULT_PQC_ALG,
    secret_key: bytes | None = None,
    mldsa_signer: Callable[[bytes], bytes] | None = None,
    key_id: str = "",
    generated_utc: str | None = None,
    exclude_names: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Build and PQC-sign a canonical air-gapped mirror Merkle manifest."""
    alg = _normalize_pqc_alg(pqc_alg)
    if alg not in SUPPORTED_PQC_ALGS:
        raise PqcManifestSignatureError(f"Unsupported or disallowed PQC algorithm: {pqc_alg!r}")

    leaves = scan_mirror_leaves(mirror_dir, exclude_names=exclude_names)
    merkle_root = compute_merkle_root(leaves)
    timestamp = generated_utc or datetime.now(UTC).isoformat()

    manifest: dict[str, Any] = {
        "schema_version": AIRGAP_MERKLE_SCHEMA_VERSION,
        "digest_alg": DEFAULT_MERKLE_DIGEST_ALG,
        "merkle_root": merkle_root,
        "pack_count": len(leaves),
        "generated_utc": timestamp,
        "alg": alg,
        "key_id": key_id,
        "leaves": [leaf.to_dict() for leaf in leaves],
    }
    signing_bytes = _canonical_signing_bytes(manifest)
    sig_bytes = _sign_manifest_payload(
        alg,
        signing_bytes,
        secret_key=secret_key,
        mldsa_signer=mldsa_signer,
    )
    manifest["signature_b64"] = base64.b64encode(sig_bytes).decode("ascii")
    return manifest


def _validate_manifest_leaves(
    manifest_leaves: Any,
    scanned_leaves: tuple[MerkleLeaf, ...],
) -> list[str]:
    if not isinstance(manifest_leaves, list):
        return ["MANIFEST_LEAVES_INVALID"]
    errors: list[str] = []
    if len(manifest_leaves) != len(scanned_leaves):
        errors.append("MANIFEST_LEAF_COUNT_MISMATCH")
        return errors
    for idx, (entry, scanned) in enumerate(zip(manifest_leaves, scanned_leaves, strict=True)):
        if not isinstance(entry, Mapping):
            errors.append(f"MANIFEST_LEAF_INVALID:{idx}")
            continue
        if entry.get("path") != scanned.path:
            errors.append(f"LEAF_PATH_MISMATCH:{scanned.path}")
        if entry.get("file_sha384") != scanned.file_sha384:
            errors.append(f"LEAF_SHA384_MISMATCH:{scanned.path}")
        if entry.get("leaf_hash") != scanned.leaf_hash:
            errors.append(f"LEAF_HASH_MISMATCH:{scanned.path}")
    return errors


def _validate_merkle_fields(
    manifest: Mapping[str, Any],
    scanned_leaves: tuple[MerkleLeaf, ...],
    computed_root: str,
) -> tuple[bool, str, list[str]]:
    errors: list[str] = []
    digest_alg = manifest.get("digest_alg")
    if digest_alg != DEFAULT_MERKLE_DIGEST_ALG:
        errors.append(f"UNSUPPORTED_DIGEST_ALG:{digest_alg!r}")

    expected_root_raw = manifest.get("merkle_root")
    expected_root = expected_root_raw if isinstance(expected_root_raw, str) else ""
    if not _is_valid_sha384_hex(expected_root) or not hmac.compare_digest(
        computed_root, expected_root
    ):
        errors.append("MERKLE_ROOT_MISMATCH")

    pack_count = manifest.get("pack_count")
    if pack_count != len(scanned_leaves):
        errors.append("PACK_COUNT_MISMATCH")

    if "leaves" in manifest:
        errors.extend(_validate_manifest_leaves(manifest["leaves"], scanned_leaves))

    return (len(errors) == 0, expected_root, errors)


def _verify_pqc_signature(
    manifest: Mapping[str, Any],
    *,
    public_key: bytes | None,
    mldsa_verifier: Callable[[bytes, bytes], bool] | None,
) -> tuple[bool, str, list[str]]:
    alg = _normalize_pqc_alg(manifest.get("alg"))
    if alg not in SUPPORTED_PQC_ALGS:
        return (False, alg, [f"UNSUPPORTED_PQC_ALG:{alg!r}"])

    sig_b64 = manifest.get("signature_b64")
    if not isinstance(sig_b64, str) or not sig_b64:
        return (False, alg, ["MISSING_PQC_SIGNATURE"])
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError):
        return (False, alg, ["MALFORMED_PQC_SIGNATURE"])

    try:
        signing_bytes = _canonical_signing_bytes(manifest)
    except KeyError as exc:
        return (False, alg, [f"MISSING_SIGNED_FIELD:{exc.args[0]}"])

    if alg in SUPPORTED_SLH_DSA_ALGS:
        if public_key is None:
            return (False, alg, ["MISSING_PQC_PUBLIC_KEY"])
        ok = pqc_slh_dsa.verify(
            public_key,
            signing_bytes,
            sig_bytes,
            alg=alg,
            context=_PQC_DOMAIN_CONTEXT,
        )
        return (ok, alg, [] if ok else ["INVALID_PQC_SIGNATURE"])

    if mldsa_verifier is None:
        return (False, alg, ["UNVERIFIABLE_PQC_ALG:ml-dsa-87"])
    ok = bool(mldsa_verifier(signing_bytes, sig_bytes))
    return (ok, alg, [] if ok else ["INVALID_PQC_SIGNATURE"])


def verify_airgap_mirror_directory(
    mirror_dir: Path | str,
    manifest: Mapping[str, Any],
    *,
    public_key: bytes | None = None,
    mldsa_verifier: Callable[[bytes, bytes], bool] | None = None,
    require_pqc: bool = True,
    raise_on_error: bool = True,
    exclude_names: frozenset[str] = frozenset(),
) -> AirgapMerkleVerificationReceipt:
    """Verify an air-gapped mirror directory against a signed Merkle manifest."""
    scanned_leaves = scan_mirror_leaves(mirror_dir, exclude_names=exclude_names)
    computed_root = compute_merkle_root(scanned_leaves)

    merkle_valid, expected_root, merkle_errors = _validate_merkle_fields(
        manifest, scanned_leaves, computed_root
    )
    pqc_valid, pqc_alg, pqc_errors = _verify_pqc_signature(
        manifest, public_key=public_key, mldsa_verifier=mldsa_verifier
    )

    errors = tuple(merkle_errors + (pqc_errors if require_pqc else []))
    ok = merkle_valid and (pqc_valid or not require_pqc)

    inclusion_proofs: dict[str, MerkleInclusionProof] = (
        {leaf.path: generate_inclusion_proof(scanned_leaves, leaf.path) for leaf in scanned_leaves}
        if merkle_valid
        else {}
    )

    if raise_on_error and not ok:
        if not merkle_valid:
            raise MerkleRootMismatchError(
                f"Air-gap mirror Merkle verification failed: {', '.join(merkle_errors)}"
            )
        raise PqcManifestSignatureError(
            f"Air-gap mirror PQC signature verification failed: {', '.join(pqc_errors)}"
        )

    return AirgapMerkleVerificationReceipt(
        ok=ok,
        merkle_valid=merkle_valid,
        pqc_valid=pqc_valid,
        computed_merkle_root=computed_root,
        expected_merkle_root=expected_root,
        verified_leaf_count=len(scanned_leaves),
        inclusion_proofs=inclusion_proofs,
        pqc_algorithm=pqc_alg,
        errors=errors,
    )


@dataclass(frozen=True)
class AirgapVerifyAndHealResult:
    """Combined verification and deterministic integrity healing result."""

    verification: AirgapMerkleVerificationReceipt
    heal_receipt: MirrorHealReceipt | None
    healed: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "verification": self.verification.to_dict(),
            "heal_receipt": self.heal_receipt.to_dict() if self.heal_receipt is not None else None,
            "healed": self.healed,
        }


def verify_and_heal_airgap_mirror_directory(
    mirror_dir: Path | str,
    manifest: Mapping[str, Any],
    *,
    replica_dirs: Sequence[Path | str] = (),
    quarantine_dir: Path | str | None = None,
    public_key: bytes | None = None,
    mldsa_verifier: Callable[[bytes, bytes], bool] | None = None,
    require_pqc: bool = True,
    dry_run: bool = False,
    raise_on_error: bool = False,
    exclude_names: frozenset[str] = frozenset(),
) -> AirgapVerifyAndHealResult:
    """Verify an air-gapped mirror directory, healing Merkle drift from replicas if needed."""
    initial = verify_airgap_mirror_directory(
        mirror_dir,
        manifest,
        public_key=public_key,
        mldsa_verifier=mldsa_verifier,
        require_pqc=require_pqc,
        raise_on_error=False,
        exclude_names=exclude_names,
    )
    heal_receipt: MirrorHealReceipt | None = None
    final = initial

    if not initial.merkle_valid:
        from smartscript_depot.mirror.mirror_integrity_healer import heal_offline_mirror_integrity

        heal_receipt = heal_offline_mirror_integrity(
            mirror_dir,
            manifest,
            replica_dirs=replica_dirs,
            quarantine_dir=quarantine_dir,
            dry_run=dry_run,
        )
        final = verify_airgap_mirror_directory(
            mirror_dir,
            manifest,
            public_key=public_key,
            mldsa_verifier=mldsa_verifier,
            require_pqc=require_pqc,
            raise_on_error=False,
            exclude_names=exclude_names,
        )

    if raise_on_error and not final.ok:
        if not final.merkle_valid:
            raise MerkleRootMismatchError(
                f"Air-gap mirror Merkle verification failed: {', '.join(final.errors)}"
            )
        raise PqcManifestSignatureError(
            f"Air-gap mirror PQC signature verification failed: {', '.join(final.errors)}"
        )

    return AirgapVerifyAndHealResult(
        verification=final,
        heal_receipt=heal_receipt,
        healed=bool(heal_receipt is not None and heal_receipt.healed_count > 0),
    )


__all__ = [
    "AIRGAP_MERKLE_SCHEMA_VERSION",
    "DEFAULT_MERKLE_DIGEST_ALG",
    "DEFAULT_PQC_ALG",
    "EMPTY_MERKLE_ROOT",
    "EMPTY_TREE_DOMAIN_INPUT",
    "INTERNAL_DOMAIN_PREFIX",
    "LEAF_DOMAIN_PREFIX",
    "SUPPORTED_PQC_ALGS",
    "SUPPORTED_SLH_DSA_ALGS",
    "AirgapMerkleVerificationReceipt",
    "AirgapMirrorError",
    "AirgapVerifyAndHealResult",
    "MerkleInclusionProof",
    "MerkleLeaf",
    "MerkleProofStep",
    "MerkleRootMismatchError",
    "PathHygieneError",
    "PqcManifestSignatureError",
    "build_airgap_merkle_manifest",
    "compute_internal_hash",
    "compute_leaf_hash",
    "compute_merkle_root",
    "generate_inclusion_proof",
    "scan_mirror_leaves",
    "validate_relative_posix_path",
    "verify_airgap_mirror_directory",
    "verify_and_heal_airgap_mirror_directory",
    "verify_inclusion_proof",
]
