"""Live pure-stdlib PQC + KRL + lockfile end-to-end pack lifecycle crucible.

Executes a 6-stage cryptographic lifecycle inside an isolated temporary
directory using genuine pure-stdlib FIPS 205 SLH-DSA signatures, SHA-384
digests, sharded ``depot_index.v2`` manifests, ``depot.lock.v1`` lockfiles,
and fail-closed KRL revocation checks.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.feed.sharded_index_v2 import (
    build_sharded_depot_index_v2,
    verify_sharded_depot_index_v2,
)
from smartscript_depot.verification.krl_lockfile_verifier import (
    KEY_REVOKED,
    KRL_SCHEMA_VERSION,
    LOCKFILE_SCHEMA_VERSION,
    verify_krl_and_lockfile,
)
from smartscript_depot.verification.pqc_envelope import (
    DEFAULT_DIGEST_ALG,
    DEFAULT_PQC_ALG,
    PackEnvelopeV2,
    sign_pack_envelope,
    verify_pack_envelope,
)
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_DO_ROUTER_MAX_LOC = 250
_REQUIRED_STAGE_COUNT = 6

__all__ = [
    "AirgapCrucibleReceipt",  # noqa: F822
    "LifecycleCrucibleReceipt",
    "LifecycleStageReceipt",
    "run_airgap_install_crucible",  # noqa: F822
    "run_pqc_krl_lifecycle_crucible",
]


def __getattr__(name: str) -> Any:
    """Lazily re-export air-gap install crucible symbols to avoid import cycles."""
    if name in {"AirgapCrucibleReceipt", "run_airgap_install_crucible"}:
        from smartscript_depot.benchmarks import airgap_install_crucible as _airgap

        return getattr(_airgap, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


@dataclass(frozen=True)
class LifecycleStageReceipt:
    """Immutable receipt for a single lifecycle crucible stage."""

    stage: str
    ok: bool
    detail: str
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize stage receipt to a JSON-compatible dictionary."""
        return {
            "stage": self.stage,
            "ok": self.ok,
            "detail": self.detail,
            "error_code": self.error_code,
        }


@dataclass(frozen=True)
class LifecycleCrucibleReceipt:
    """Immutable end-to-end receipt for the 6-stage PQC + KRL + lockfile crucible."""

    all_passed: bool
    verify_ok: bool
    tamper_blocked: bool
    revoked_blocked: bool
    stages: tuple[LifecycleStageReceipt, ...]
    do_router_loc: int
    pack_id: str
    key_id: str
    alg: str
    digest_alg: str
    payload_sha256: str
    payload_sha384: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize crucible receipt to a JSON-compatible dictionary."""
        return {
            "all_passed": self.all_passed,
            "verify_ok": self.verify_ok,
            "tamper_blocked": self.tamper_blocked,
            "revoked_blocked": self.revoked_blocked,
            "stages": [stage.to_dict() for stage in self.stages],
            "do_router_loc": self.do_router_loc,
            "pack_id": self.pack_id,
            "key_id": self.key_id,
            "alg": self.alg,
            "digest_alg": self.digest_alg,
            "payload_sha256": self.payload_sha256,
            "payload_sha384": self.payload_sha384,
        }


def _count_do_router_loc(repo_root: Path | str | None) -> int:
    """Count lines in ``src/smartscript_depot/meta/do_router.py`` fail-closed."""
    if repo_root is not None:
        router_path = Path(repo_root) / "src" / "smartscript_depot" / "meta" / "do_router.py"
    else:
        router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    try:
        if not router_path.is_file():
            return 0
        return len(router_path.read_text(encoding="utf-8").splitlines())
    except OSError:
        return 0


def _derive_seed_triplet(seed: bytes | None) -> tuple[bytes | None, bytes | None, bytes | None]:
    """Derive 32-byte SLH-DSA keypair seeds from an optional caller seed."""
    if seed is None:
        return None, None, None
    sk_seed = hashlib.sha256(seed + b":sk_seed").digest()
    sk_prf = hashlib.sha256(seed + b":sk_prf").digest()
    pk_seed = hashlib.sha256(seed + b":pk_seed").digest()
    return sk_seed, sk_prf, pk_seed


def _build_pack_payload(pack_id: str) -> dict[str, Any]:
    """Construct a clean Bucket-A-hygienic SmartScript pack payload."""
    return {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "version": "1.0.0",
        "trust_tier": "official",
        "abilities": ["verify", "sign"],
        "steps": [{"id": "s0", "kind": "noop"}],
    }


def _stage_sign(
    *,
    temp_root: Path,
    pack_id: str,
    key_id: str,
    alg: str,
    digest_alg: str,
    seed: bytes | None,
    deterministic: bool,
) -> tuple[
    LifecycleStageReceipt,
    bytes,
    bytes,
    PackEnvelopeV2 | None,
    str,
    str,
]:
    """Stage 1: generate SLH-DSA keypair, write pack payload, sign PackEnvelopeV2."""
    try:
        sk_seed, sk_prf, pk_seed = _derive_seed_triplet(seed)
        public_key, secret_key = generate_keypair(
            alg=alg,
            sk_seed=sk_seed,
            sk_prf=sk_prf,
            pk_seed=pk_seed,
        )
        payload_obj = _build_pack_payload(pack_id)
        payload_bytes = json.dumps(
            payload_obj,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

        rel_parts = [part for part in pack_id.split("/") if part and part not in {".", ".."}]
        if not rel_parts:
            rel_parts = ["demo", "lifecycle-crucible"]
        pack_file = temp_root / "packs" / Path(*rel_parts[:-1]) / f"{rel_parts[-1]}.smartscript.json"
        pack_file.parent.mkdir(parents=True, exist_ok=True)
        pack_file.write_bytes(payload_bytes)

        envelope = sign_pack_envelope(
            payload_bytes,
            secret_key=secret_key,
            key_id=key_id,
            alg=alg,
            digest_alg=digest_alg,
            deterministic=deterministic,
        )
        sha256_hex = hashlib.sha256(payload_bytes).hexdigest()
        sha384_hex = hashlib.sha384(payload_bytes).hexdigest()
        receipt = LifecycleStageReceipt(
            stage="sign",
            ok=True,
            detail=f"Signed {pack_id} with {envelope.alg} ({envelope.digest_alg})",
        )
    except Exception as exc:  # noqa: BLE001
        return (
            LifecycleStageReceipt(
                stage="sign",
                ok=False,
                detail=f"Sign stage failed: {exc}",
                error_code="SIGN_FAILED",
            ),
            b"",
            b"",
            None,
            "",
            "",
        )
    return receipt, public_key, payload_bytes, envelope, sha256_hex, sha384_hex


def _stage_build_catalog(temp_root: Path, *, prior_ok: bool) -> LifecycleStageReceipt:
    """Stage 2: build and verify sharded depot_index.v2 catalog."""
    if not prior_ok:
        return LifecycleStageReceipt(
            stage="build_catalog",
            ok=False,
            detail="Skipped because sign stage failed",
            error_code="PRIOR_STAGE_FAILED",
        )
    try:
        packs_dir = temp_root / "packs"
        manifest = build_sharded_depot_index_v2(packs_dir)
        report = verify_sharded_depot_index_v2(manifest)
        if not report.ok or report.pack_count < 1:
            err_msg = "; ".join(report.errors) if report.errors else "no packs indexed"
            return LifecycleStageReceipt(
                stage="build_catalog",
                ok=False,
                detail=f"Sharded depot_index.v2 verification failed: {err_msg}",
                error_code="CATALOG_VERIFY_FAILED",
            )
        return LifecycleStageReceipt(
            stage="build_catalog",
            ok=True,
            detail=f"Built and verified depot_index.v2 ({report.shard_count} shard, {report.pack_count} pack)",
        )
    except Exception as exc:  # noqa: BLE001
        return LifecycleStageReceipt(
            stage="build_catalog",
            ok=False,
            detail=f"Catalog stage failed: {exc}",
            error_code="CATALOG_BUILD_FAILED",
        )


def _stage_pin_lockfile(
    *,
    temp_root: Path,
    pack_id: str,
    key_id: str,
    sha256_hex: str,
    sha384_hex: str,
    prior_ok: bool,
) -> tuple[LifecycleStageReceipt, dict[str, Any] | None]:
    """Stage 3: write depot.lock.v1 lockfile pinning sha256, sha384, and key_id."""
    if not prior_ok:
        return (
            LifecycleStageReceipt(
                stage="pin_lockfile",
                ok=False,
                detail="Skipped because prior stage failed",
                error_code="PRIOR_STAGE_FAILED",
            ),
            None,
        )
    try:
        lockfile: dict[str, Any] = {
            "schema_version": LOCKFILE_SCHEMA_VERSION,
            "entries": {
                pack_id: {
                    "sha256": sha256_hex,
                    "sha384": sha384_hex,
                    "key_id": key_id,
                },
            },
        }
        lock_path = temp_root / "depot.lock.json"
        lock_path.write_text(
            json.dumps(lockfile, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
            encoding="utf-8",
        )
        receipt = LifecycleStageReceipt(
            stage="pin_lockfile",
            ok=True,
            detail=f"Pinned {pack_id} in {LOCKFILE_SCHEMA_VERSION}",
        )
    except Exception as exc:  # noqa: BLE001
        return (
            LifecycleStageReceipt(
                stage="pin_lockfile",
                ok=False,
                detail=f"Lockfile pin stage failed: {exc}",
                error_code="LOCKFILE_PIN_FAILED",
            ),
            None,
        )
    return receipt, lockfile


def _stage_verify_ok(
    *,
    pack_id: str,
    key_id: str,
    payload_bytes: bytes,
    envelope: PackEnvelopeV2 | None,
    public_key: bytes,
    lockfile: dict[str, Any] | None,
) -> tuple[LifecycleStageReceipt, bool]:
    """Stage 4: verify PackEnvelopeV2 (pqc_strict=True) and KRL + lockfile."""
    if envelope is None or lockfile is None:
        return (
            LifecycleStageReceipt(
                stage="verify_ok",
                ok=False,
                detail="Skipped because prior stage failed",
                error_code="PRIOR_STAGE_FAILED",
            ),
            False,
        )
    try:
        env_res = verify_pack_envelope(
            payload_bytes,
            envelope,
            public_key=public_key,
            pqc_strict=True,
        )
        if not env_res.ok:
            return (
                LifecycleStageReceipt(
                    stage="verify_ok",
                    ok=False,
                    detail=f"PackEnvelopeV2 verification failed: {env_res.error}",
                    error_code=env_res.error or "ENVELOPE_VERIFY_FAILED",
                ),
                False,
            )
        empty_krl = {
            "schema_version": KRL_SCHEMA_VERSION,
            "revoked_key_ids": [],
        }
        krl_lock_res = verify_krl_and_lockfile(
            pack_id=pack_id,
            krl=empty_krl,
            key_id=key_id,
            lockfile=lockfile,
            payload_bytes=payload_bytes,
        )
        if not krl_lock_res.valid:
            return (
                LifecycleStageReceipt(
                    stage="verify_ok",
                    ok=False,
                    detail=f"KRL/lockfile verification failed: {krl_lock_res.reason}",
                    error_code=krl_lock_res.error_code or "KRL_LOCKFILE_VERIFY_FAILED",
                ),
                False,
            )
        return (
            LifecycleStageReceipt(
                stage="verify_ok",
                ok=True,
                detail="PackEnvelopeV2 and KRL/lockfile verified cleanly",
            ),
            True,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            LifecycleStageReceipt(
                stage="verify_ok",
                ok=False,
                detail=f"Verification stage raised: {exc}",
                error_code="VERIFY_EXCEPTION",
            ),
            False,
        )


def _stage_tamper_1_byte_blocked(
    *,
    pack_id: str,
    key_id: str,
    payload_bytes: bytes,
    envelope: PackEnvelopeV2 | None,
    public_key: bytes,
    lockfile: dict[str, Any] | None,
) -> tuple[LifecycleStageReceipt, bool]:
    """Stage 5: flip 1 byte of payload and prove both envelope and lockfile fail closed."""
    if envelope is None or lockfile is None or not payload_bytes:
        return (
            LifecycleStageReceipt(
                stage="tamper_1_byte_blocked",
                ok=False,
                detail="Skipped because prior stage failed",
                error_code="PRIOR_STAGE_FAILED",
            ),
            False,
        )
    try:
        tampered = bytearray(payload_bytes)
        tampered[-1] ^= 0x01
        tampered_bytes = bytes(tampered)

        env_res = verify_pack_envelope(
            tampered_bytes,
            envelope,
            public_key=public_key,
            pqc_strict=True,
        )
        empty_krl = {
            "schema_version": KRL_SCHEMA_VERSION,
            "revoked_key_ids": [],
        }
        lock_res = verify_krl_and_lockfile(
            pack_id=pack_id,
            krl=empty_krl,
            key_id=key_id,
            lockfile=lockfile,
            payload_bytes=tampered_bytes,
        )
        if env_res.ok:
            return (
                LifecycleStageReceipt(
                    stage="tamper_1_byte_blocked",
                    ok=False,
                    detail="PackEnvelopeV2 unexpectedly accepted 1-byte tampered payload",
                    error_code="TAMPER_NOT_BLOCKED_ENVELOPE",
                ),
                False,
            )
        if lock_res.valid:
            return (
                LifecycleStageReceipt(
                    stage="tamper_1_byte_blocked",
                    ok=False,
                    detail="Lockfile verifier unexpectedly accepted 1-byte tampered payload",
                    error_code="TAMPER_NOT_BLOCKED_LOCKFILE",
                ),
                False,
            )
        return (
            LifecycleStageReceipt(
                stage="tamper_1_byte_blocked",
                ok=True,
                detail=f"1-byte tamper blocked by envelope ({env_res.error}) and lockfile ({lock_res.error_code})",
            ),
            True,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            LifecycleStageReceipt(
                stage="tamper_1_byte_blocked",
                ok=False,
                detail=f"Tamper stage raised: {exc}",
                error_code="TAMPER_STAGE_EXCEPTION",
            ),
            False,
        )


def _stage_revoke_key_blocked(
    *,
    pack_id: str,
    key_id: str,
    payload_bytes: bytes,
    lockfile: dict[str, Any] | None,
) -> tuple[LifecycleStageReceipt, bool]:
    """Stage 6: revoke signing key_id in KRL and prove fail-closed KEY_REVOKED."""
    if lockfile is None or not payload_bytes:
        return (
            LifecycleStageReceipt(
                stage="revoke_key_blocked",
                ok=False,
                detail="Skipped because prior stage failed",
                error_code="PRIOR_STAGE_FAILED",
            ),
            False,
        )
    try:
        revoked_krl = {
            "schema_version": KRL_SCHEMA_VERSION,
            "revoked_key_ids": [key_id],
        }
        krl_res = verify_krl_and_lockfile(
            pack_id=pack_id,
            krl=revoked_krl,
            key_id=key_id,
            lockfile=lockfile,
            payload_bytes=payload_bytes,
        )
        if krl_res.valid or krl_res.error_code != KEY_REVOKED:
            return (
                LifecycleStageReceipt(
                    stage="revoke_key_blocked",
                    ok=False,
                    detail=f"Expected KEY_REVOKED, got valid={krl_res.valid} error_code={krl_res.error_code!r}",
                    error_code="REVOCATION_NOT_BLOCKED",
                ),
                False,
            )
        return (
            LifecycleStageReceipt(
                stage="revoke_key_blocked",
                ok=True,
                detail=f"Revoked key {key_id!r} blocked with {krl_res.error_code}",
            ),
            True,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            LifecycleStageReceipt(
                stage="revoke_key_blocked",
                ok=False,
                detail=f"Revocation stage raised: {exc}",
                error_code="REVOKE_STAGE_EXCEPTION",
            ),
            False,
        )


def run_pqc_krl_lifecycle_crucible(
    *,
    pack_id: str = "demo/lifecycle-crucible",
    key_id: str = "key-crucible-v1",
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    repo_root: Path | str | None = None,
    seed: bytes | None = None,
    deterministic: bool = True,
) -> LifecycleCrucibleReceipt:
    """Run the 6-stage pure-stdlib PQC + KRL + lockfile lifecycle crucible.

    Fails closed on any stage error or exception and always returns a
    structured :class:`LifecycleCrucibleReceipt`.
    """
    do_router_loc = _count_do_router_loc(repo_root)

    with tempfile.TemporaryDirectory(prefix="ssdepot_crucible_") as tmp_dir:
        temp_root = Path(tmp_dir)

        s1, public_key, payload_bytes, envelope, sha256_hex, sha384_hex = _stage_sign(
            temp_root=temp_root,
            pack_id=pack_id,
            key_id=key_id,
            alg=alg,
            digest_alg=digest_alg,
            seed=seed,
            deterministic=deterministic,
        )
        s2 = _stage_build_catalog(temp_root, prior_ok=s1.ok)
        s3, lockfile = _stage_pin_lockfile(
            temp_root=temp_root,
            pack_id=pack_id,
            key_id=key_id,
            sha256_hex=sha256_hex,
            sha384_hex=sha384_hex,
            prior_ok=s1.ok and s2.ok,
        )
        s4, verify_ok = _stage_verify_ok(
            pack_id=pack_id,
            key_id=key_id,
            payload_bytes=payload_bytes,
            envelope=envelope,
            public_key=public_key,
            lockfile=lockfile,
        )
        s5, tamper_blocked = _stage_tamper_1_byte_blocked(
            pack_id=pack_id,
            key_id=key_id,
            payload_bytes=payload_bytes,
            envelope=envelope,
            public_key=public_key,
            lockfile=lockfile,
        )
        s6, revoked_blocked = _stage_revoke_key_blocked(
            pack_id=pack_id,
            key_id=key_id,
            payload_bytes=payload_bytes,
            lockfile=lockfile,
        )

    stages = (s1, s2, s3, s4, s5, s6)
    all_passed = (
        len(stages) == _REQUIRED_STAGE_COUNT
        and all(stage.ok for stage in stages)
        and verify_ok
        and tamper_blocked
        and revoked_blocked
        and 0 < do_router_loc <= _DO_ROUTER_MAX_LOC
    )
    return LifecycleCrucibleReceipt(
        all_passed=all_passed,
        verify_ok=verify_ok,
        tamper_blocked=tamper_blocked,
        revoked_blocked=revoked_blocked,
        stages=stages,
        do_router_loc=do_router_loc,
        pack_id=pack_id,
        key_id=key_id,
        alg=envelope.alg if envelope is not None else alg,
        digest_alg=envelope.digest_alg if envelope is not None else digest_alg,
        payload_sha256=sha256_hex,
        payload_sha384=sha384_hex,
    )
