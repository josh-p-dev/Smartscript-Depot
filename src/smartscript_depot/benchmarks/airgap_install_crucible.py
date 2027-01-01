"""End-to-end air-gap enterprise mirror-to-install crucible.

Proves the 4-stage offline enterprise lifecycle inside isolated directories
using pure Python 3.11+ stdlib cryptography and policy engines:

1. Offline mirror bundle ingest / sync.
2. PQC digest (``SHA-384``) and signature / KRL / quorum verification.
3. Capability policy admission evaluation (default-deny, ``DENY > AUDIT > ALLOW``).
4. Deterministic hash-verified pack install into a target directory (fail-closed:
   target directory remains clean if any prior stage fails).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.security.capability_policy_engine import (
    CapabilityPolicy,
    CapabilityPolicyRule,
    PolicyAction,
    evaluate_capability_policy,
)
from smartscript_depot.verification.krl_lockfile_verifier import (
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
from smartscript_depot.verification.pqc_quorum_verifier import verify_pqc_quorum
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair

_DO_ROUTER_MAX_LOC = 250
_REQUIRED_STAGE_COUNT = 4
_BUNDLE_SCHEMA_VERSION = "airgap.bundle.v1"

__all__ = [
    "AirgapCrucibleReceipt",
    "AirgapCrucibleStageReceipt",
    "build_signed_airgap_bundle",
    "default_airgap_policy",
    "run_airgap_install_crucible",
]


@dataclass(frozen=True)
class AirgapCrucibleStageReceipt:
    """Immutable receipt for a single air-gap install crucible stage."""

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
class AirgapCrucibleReceipt:
    """Immutable end-to-end receipt for the air-gap mirror-to-install crucible."""

    passed: bool
    stages: tuple[AirgapCrucibleStageReceipt, ...]
    installed_pack_hashes: dict[str, str]
    policy_decision: str
    do_router_loc: int
    timestamp_utc: str
    bundle_id: str = ""
    pack_ids: tuple[str, ...] = ()
    quorum_met: bool = False
    error_code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize crucible receipt to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "stages": [stage.to_dict() for stage in self.stages],
            "installed_pack_hashes": dict(self.installed_pack_hashes),
            "policy_decision": self.policy_decision,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "bundle_id": self.bundle_id,
            "pack_ids": list(self.pack_ids),
            "quorum_met": self.quorum_met,
            "error_code": self.error_code,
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


def _derive_seed_triplet(seed: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive deterministic 32-byte SLH-DSA keypair seeds from *seed*."""
    sk_seed = hashlib.sha256(seed + b":sk_seed").digest()
    sk_prf = hashlib.sha256(seed + b":sk_prf").digest()
    pk_seed = hashlib.sha256(seed + b":pk_seed").digest()
    return sk_seed, sk_prf, pk_seed


def _safe_pack_filename(pack_id: str) -> str:
    """Map a pack identifier to a deterministic flat filename."""
    cleaned = pack_id.strip().replace("\\", "/").strip("/")
    parts = [part for part in cleaned.split("/") if part and part not in {".", ".."}]
    if not parts:
        raise ValueError(f"Invalid pack_id: {pack_id!r}")
    return "__".join(parts) + ".smartscript.json"


def default_airgap_policy() -> CapabilityPolicy:
    """Return the default enterprise air-gap capability admission policy."""
    return CapabilityPolicy(
        policy_id="airgap-enterprise-default",
        default_action=PolicyAction.DENY,
        rules=(
            CapabilityPolicyRule(
                rule_id="allow-safe-core",
                action=PolicyAction.ALLOW,
                capabilities=("verify", "sign", "read", "hash", "inspect"),
                reason="Safe read-only and cryptographic verification capabilities",
            ),
            CapabilityPolicyRule(
                rule_id="deny-dangerous-exec",
                action=PolicyAction.DENY,
                capabilities=("exec", "shell", "net_raw", "fs_write_root", "subprocess"),
                reason="Blocked in air-gap enterprise mode",
            ),
        ),
    )


def build_signed_airgap_bundle(
    bundle_dir: Path,
    *,
    bundle_id: str = "airgap-bundle-v1",
    packs: Sequence[Mapping[str, Any]] | None = None,
    signer_ids: Sequence[str] = ("signer-alpha", "signer-beta"),
    threshold_m: int = 1,
    revoked_key_ids: Sequence[str] = (),
    alg: str = DEFAULT_PQC_ALG,
    digest_alg: str = DEFAULT_DIGEST_ALG,
    seed: bytes = b"ssdepot-airgap-crucible-seed",
) -> dict[str, Any]:
    """Create a signed offline air-gap mirror bundle on disk for verification."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    packs_dir = bundle_dir / "packs"
    packs_dir.mkdir(parents=True, exist_ok=True)

    pack_list = list(packs) if packs is not None else [
        {
            "schema_version": "smartscript.v2",
            "id": "enterprise/offline-verifier",
            "version": "1.0.0",
            "trust_tier": "official",
            "abilities": ["verify", "sign"],
            "steps": [{"id": "s0", "kind": "noop"}],
        }
    ]

    trusted_keys: dict[str, bytes] = {}
    signer_secrets: dict[str, bytes] = {}
    for signer_id in signer_ids:
        sk_seed, sk_prf, pk_seed = _derive_seed_triplet(seed + b":" + signer_id.encode("utf-8"))
        pub_key, sec_key = generate_keypair(
            alg=alg,
            sk_seed=sk_seed,
            sk_prf=sk_prf,
            pk_seed=pk_seed,
        )
        trusted_keys[signer_id] = pub_key
        signer_secrets[signer_id] = sec_key

    primary_signer = signer_ids[0]
    manifest_packs: list[dict[str, Any]] = []
    lock_entries: dict[str, dict[str, str]] = {}

    for pack_obj in pack_list:
        pack_id = str(pack_obj["id"])
        payload_bytes = json.dumps(
            dict(pack_obj),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        filename = _safe_pack_filename(pack_id)
        (packs_dir / filename).write_bytes(payload_bytes)

        sha256_hex = hashlib.sha256(payload_bytes).hexdigest()
        sha384_hex = hashlib.sha384(payload_bytes).hexdigest()

        envelopes = [
            sign_pack_envelope(
                payload_bytes,
                secret_key=signer_secrets[sid],
                key_id=sid,
                alg=alg,
                digest_alg=digest_alg,
                deterministic=True,
            ).to_dict()
            for sid in signer_ids
        ]

        manifest_packs.append(
            {
                "pack_id": pack_id,
                "filename": filename,
                "sha256": sha256_hex,
                "sha384": sha384_hex,
                "key_id": primary_signer,
                "abilities": list(pack_obj.get("abilities", ())),
                "envelope": envelopes[0],
                "quorum_envelopes": envelopes,
            }
        )
        lock_entries[pack_id] = {
            "sha256": sha256_hex,
            "sha384": sha384_hex,
            "key_id": primary_signer,
        }

    lockfile = {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": lock_entries,
    }
    krl = {
        "schema_version": KRL_SCHEMA_VERSION,
        "revoked_key_ids": list(revoked_key_ids),
    }
    manifest = {
        "schema_version": _BUNDLE_SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "threshold_m": threshold_m,
        "trusted_public_keys_hex": {sid: pk.hex() for sid, pk in trusted_keys.items()},
        "packs": manifest_packs,
    }

    (bundle_dir / "manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        encoding="utf-8",
    )
    (bundle_dir / "depot.lock.json").write_text(
        json.dumps(lockfile, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        encoding="utf-8",
    )
    (bundle_dir / "depot.krl.json").write_text(
        json.dumps(krl, sort_keys=True, separators=(",", ":"), ensure_ascii=True),
        encoding="utf-8",
    )
    return {
        "bundle_dir": bundle_dir,
        "manifest": manifest,
        "lockfile": lockfile,
        "krl": krl,
        "trusted_public_keys": trusted_keys,
    }


def _stage_ingest_bundle(
    bundle_dir: Path,
) -> tuple[AirgapCrucibleStageReceipt, dict[str, Any] | None]:
    """Stage 1: ingest and validate offline mirror bundle structure."""
    try:
        manifest_path = bundle_dir / "manifest.json"
        lock_path = bundle_dir / "depot.lock.json"
        krl_path = bundle_dir / "depot.krl.json"
        packs_dir = bundle_dir / "packs"
        if not manifest_path.is_file() or not lock_path.is_file() or not krl_path.is_file():
            return (
                AirgapCrucibleStageReceipt(
                    stage="ingest_bundle",
                    ok=False,
                    detail="Bundle is missing manifest.json, depot.lock.json, or depot.krl.json",
                    error_code="BUNDLE_MISSING_FILES",
                ),
                None,
            )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        lockfile = json.loads(lock_path.read_text(encoding="utf-8"))
        krl = json.loads(krl_path.read_text(encoding="utf-8"))
        packs_raw = manifest.get("packs")
        if not isinstance(packs_raw, list) or not packs_raw:
            return (
                AirgapCrucibleStageReceipt(
                    stage="ingest_bundle",
                    ok=False,
                    detail="Bundle manifest contains no packs",
                    error_code="BUNDLE_EMPTY_PACKS",
                ),
                None,
            )
        trusted_hex = manifest.get("trusted_public_keys_hex")
        if not isinstance(trusted_hex, Mapping) or not trusted_hex:
            return (
                AirgapCrucibleStageReceipt(
                    stage="ingest_bundle",
                    ok=False,
                    detail="Bundle manifest is missing trusted_public_keys_hex",
                    error_code="BUNDLE_MISSING_KEYS",
                ),
                None,
            )
        trusted_public_keys = {
            str(k): bytes.fromhex(str(v)) for k, v in trusted_hex.items()
        }
        loaded_packs: list[dict[str, Any]] = []
        for entry in packs_raw:
            filename = str(entry["filename"])
            pack_path = packs_dir / filename
            if not pack_path.is_file():
                return (
                    AirgapCrucibleStageReceipt(
                        stage="ingest_bundle",
                        ok=False,
                        detail=f"Missing pack blob: {filename}",
                        error_code="PACK_BLOB_MISSING",
                    ),
                    None,
                )
            loaded_packs.append({**entry, "payload_bytes": pack_path.read_bytes()})

        return (
            AirgapCrucibleStageReceipt(
                stage="ingest_bundle",
                ok=True,
                detail=f"Ingested {len(loaded_packs)} pack(s) from offline bundle",
            ),
            {
                "bundle_id": str(manifest.get("bundle_id", "")),
                "threshold_m": int(manifest.get("threshold_m", 1)),
                "trusted_public_keys": trusted_public_keys,
                "lockfile": lockfile,
                "krl": krl,
                "packs": loaded_packs,
            },
        )
    except Exception as exc:  # noqa: BLE001
        return (
            AirgapCrucibleStageReceipt(
                stage="ingest_bundle",
                ok=False,
                detail=f"Bundle ingest failed: {exc}",
                error_code="BUNDLE_INGEST_FAILED",
            ),
            None,
        )


def _stage_verify_pqc_and_quorum(
    bundle_data: dict[str, Any] | None,
) -> tuple[AirgapCrucibleStageReceipt, bool]:
    """Stage 2: verify SHA-384 digests, SLH-DSA envelopes, KRL/lockfile, and quorum."""
    if bundle_data is None:
        return (
            AirgapCrucibleStageReceipt(
                stage="verify_pqc_quorum",
                ok=False,
                detail="Skipped because ingest_bundle failed",
                error_code="PRIOR_STAGE_FAILED",
            ),
            False,
        )
    try:
        trusted_keys: dict[str, bytes] = bundle_data["trusted_public_keys"]
        lockfile: dict[str, Any] = bundle_data["lockfile"]
        krl: dict[str, Any] = bundle_data["krl"]
        threshold_m: int = bundle_data["threshold_m"]

        for entry in bundle_data["packs"]:
            pack_id = str(entry["pack_id"])
            payload_bytes: bytes = entry["payload_bytes"]
            expected_sha384 = str(entry["sha384"]).strip().lower()
            actual_sha384 = hashlib.sha384(payload_bytes).hexdigest()
            if not hmac.compare_digest(actual_sha384, expected_sha384):
                return (
                    AirgapCrucibleStageReceipt(
                        stage="verify_pqc_quorum",
                        ok=False,
                        detail=f"SHA-384 digest mismatch for {pack_id}",
                        error_code="DIGEST_MISMATCH",
                    ),
                    False,
                )

            key_id = str(entry["key_id"])
            pub_key = trusted_keys.get(key_id)
            if pub_key is None:
                return (
                    AirgapCrucibleStageReceipt(
                        stage="verify_pqc_quorum",
                        ok=False,
                        detail=f"Unknown signer key_id {key_id!r} for {pack_id}",
                        error_code="UNKNOWN_SIGNER",
                    ),
                    False,
                )

            envelope = PackEnvelopeV2.from_dict(entry["envelope"])
            env_res = verify_pack_envelope(
                payload_bytes,
                envelope,
                public_key=pub_key,
                pqc_strict=True,
            )
            if not env_res.ok:
                return (
                    AirgapCrucibleStageReceipt(
                        stage="verify_pqc_quorum",
                        ok=False,
                        detail=f"PQC envelope failed for {pack_id}: {env_res.error}",
                        error_code=env_res.error or "ENVELOPE_VERIFY_FAILED",
                    ),
                    False,
                )

            krl_lock_res = verify_krl_and_lockfile(
                pack_id=pack_id,
                krl=krl,
                key_id=key_id,
                lockfile=lockfile,
                payload_bytes=payload_bytes,
            )
            if not krl_lock_res.valid:
                return (
                    AirgapCrucibleStageReceipt(
                        stage="verify_pqc_quorum",
                        ok=False,
                        detail=f"KRL/lockfile failed for {pack_id}: {krl_lock_res.reason}",
                        error_code=krl_lock_res.error_code or "KRL_LOCKFILE_FAILED",
                    ),
                    False,
                )

            quorum_envelopes = entry.get("quorum_envelopes", [])
            quorum_res = verify_pqc_quorum(
                payload_bytes,
                quorum_envelopes,
                trusted_public_keys=trusted_keys,
                threshold_m=threshold_m,
                krl=krl,
            )
            if not quorum_res.ok:
                return (
                    AirgapCrucibleStageReceipt(
                        stage="verify_pqc_quorum",
                        ok=False,
                        detail=f"Quorum failed for {pack_id}: {quorum_res.reason}",
                        error_code=quorum_res.error_code or "QUORUM_NOT_MET",
                    ),
                    False,
                )

        return (
            AirgapCrucibleStageReceipt(
                stage="verify_pqc_quorum",
                ok=True,
                detail=f"Verified SHA-384, SLH-DSA, KRL/lockfile, and {threshold_m}-of-{len(trusted_keys)} quorum",
            ),
            True,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            AirgapCrucibleStageReceipt(
                stage="verify_pqc_quorum",
                ok=False,
                detail=f"Verification raised: {exc}",
                error_code="VERIFY_EXCEPTION",
            ),
            False,
        )


def _stage_policy_admission(
    bundle_data: dict[str, Any] | None,
    *,
    policy: CapabilityPolicy,
    prior_ok: bool,
) -> tuple[AirgapCrucibleStageReceipt, str]:
    """Stage 3: evaluate capability policy admission for every pack in the bundle."""
    if not prior_ok or bundle_data is None:
        return (
            AirgapCrucibleStageReceipt(
                stage="policy_admission",
                ok=False,
                detail="Skipped because prior stage failed",
                error_code="PRIOR_STAGE_FAILED",
            ),
            "NOT_EVALUATED",
        )
    try:
        overall_decision = PolicyAction.ALLOW.value
        for entry in bundle_data["packs"]:
            pack_id = str(entry["pack_id"])
            abilities = list(entry.get("abilities", ()))
            verdict = evaluate_capability_policy(
                abilities,
                policy,
                pack_id=pack_id,
            )
            if verdict.verdict == PolicyAction.DENY:
                reasons = "; ".join(verdict.denied_reasons) if verdict.denied_reasons else "policy denied"
                return (
                    AirgapCrucibleStageReceipt(
                        stage="policy_admission",
                        ok=False,
                        detail=f"Policy denied pack {pack_id}: {reasons}",
                        error_code="POLICY_DENIED",
                    ),
                    PolicyAction.DENY.value,
                )
            if verdict.verdict == PolicyAction.AUDIT:
                overall_decision = PolicyAction.AUDIT.value

        return (
            AirgapCrucibleStageReceipt(
                stage="policy_admission",
                ok=True,
                detail=f"All {len(bundle_data['packs'])} pack(s) admitted ({overall_decision})",
            ),
            overall_decision,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            AirgapCrucibleStageReceipt(
                stage="policy_admission",
                ok=False,
                detail=f"Policy admission raised: {exc}",
                error_code="POLICY_EXCEPTION",
            ),
            "DENY",
        )


def _stage_atomic_install(
    bundle_data: dict[str, Any] | None,
    *,
    target_dir: Path,
    prior_ok: bool,
) -> tuple[AirgapCrucibleStageReceipt, dict[str, str]]:
    """Stage 4: atomically install hash-verified packs into *target_dir*."""
    if not prior_ok or bundle_data is None:
        return (
            AirgapCrucibleStageReceipt(
                stage="atomic_install",
                ok=False,
                detail="Skipped because prior stage failed; target_dir left clean",
                error_code="PRIOR_STAGE_FAILED",
            ),
            {},
        )
    staging_dir: Path | None = None
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        staging_dir = Path(tempfile.mkdtemp(prefix="ssdepot_stage_"))
        installed_hashes: dict[str, str] = {}
        staged_files: list[tuple[Path, str]] = []

        for entry in bundle_data["packs"]:
            pack_id = str(entry["pack_id"])
            filename = _safe_pack_filename(pack_id)
            payload_bytes: bytes = entry["payload_bytes"]
            expected_sha384 = str(entry["sha384"]).strip().lower()

            staged_path = staging_dir / filename
            staged_path.write_bytes(payload_bytes)
            written_sha384 = hashlib.sha384(staged_path.read_bytes()).hexdigest()
            if not hmac.compare_digest(written_sha384, expected_sha384):
                return (
                    AirgapCrucibleStageReceipt(
                        stage="atomic_install",
                        ok=False,
                        detail=f"Post-write SHA-384 mismatch for {pack_id}",
                        error_code="INSTALL_HASH_MISMATCH",
                    ),
                    {},
                )
            staged_files.append((staged_path, filename))
            installed_hashes[pack_id] = written_sha384

        for staged_path, filename in staged_files:
            shutil.copy2(staged_path, target_dir / filename)

        return (
            AirgapCrucibleStageReceipt(
                stage="atomic_install",
                ok=True,
                detail=f"Installed {len(installed_hashes)} hash-verified pack(s) to target_dir",
            ),
            installed_hashes,
        )
    except Exception as exc:  # noqa: BLE001
        return (
            AirgapCrucibleStageReceipt(
                stage="atomic_install",
                ok=False,
                detail=f"Atomic install failed: {exc}",
                error_code="INSTALL_EXCEPTION",
            ),
            {},
        )
    finally:
        if staging_dir is not None and staging_dir.exists():
            shutil.rmtree(staging_dir, ignore_errors=True)


def run_airgap_install_crucible(
    bundle_dir: Path | str,
    target_dir: Path | str,
    *,
    policy: CapabilityPolicy | None = None,
    repo_root: Path | str | None = None,
) -> AirgapCrucibleReceipt:
    """Execute the 4-stage air-gap enterprise mirror-to-install crucible.

    Guarantees fail-closed behavior: if any stage fails, ``target_dir`` is not
    populated with partial artifacts and ``passed`` is ``False``.
    """
    bundle_path = Path(bundle_dir)
    install_path = Path(target_dir)
    active_policy = policy if policy is not None else default_airgap_policy()
    do_router_loc = _count_do_router_loc(repo_root)
    timestamp_utc = datetime.now(UTC).isoformat()

    s1, bundle_data = _stage_ingest_bundle(bundle_path)
    s2, quorum_met = _stage_verify_pqc_and_quorum(bundle_data)
    s3, policy_decision = _stage_policy_admission(
        bundle_data,
        policy=active_policy,
        prior_ok=s1.ok and s2.ok,
    )
    s4, installed_hashes = _stage_atomic_install(
        bundle_data,
        target_dir=install_path,
        prior_ok=s1.ok and s2.ok and s3.ok,
    )

    stages = (s1, s2, s3, s4)
    first_error = next((s.error_code for s in stages if not s.ok and s.error_code), None)
    passed = (
        len(stages) == _REQUIRED_STAGE_COUNT
        and all(stage.ok for stage in stages)
        and quorum_met
        and 0 < do_router_loc <= _DO_ROUTER_MAX_LOC
    )
    pack_ids = tuple(str(p["pack_id"]) for p in bundle_data["packs"]) if bundle_data else ()
    bundle_id = str(bundle_data.get("bundle_id", "")) if bundle_data else ""

    return AirgapCrucibleReceipt(
        passed=passed,
        stages=stages,
        installed_pack_hashes=installed_hashes,
        policy_decision=policy_decision,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        bundle_id=bundle_id,
        pack_ids=pack_ids,
        quorum_met=quorum_met,
        error_code=None if passed else first_error,
    )
