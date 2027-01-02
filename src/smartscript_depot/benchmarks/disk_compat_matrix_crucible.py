"""Real on-disk multi-org compatibility matrix and scale resolution crucible.

Pure Python 3.11+ stdlib benchmark crucible that:
1. Writes real multi-org compatibility manifest JSON files and deprecation advisory
   files (each sealed with canonical SHA-384 digests) to temporary disk storage.
2. Resolves Python 3.11/3.12/3.13 compatibility matrices concurrently via
   :class:`concurrent.futures.ThreadPoolExecutor` while measuring peak Python heap
   allocation with :mod:`tracemalloc`.
3. Executes adversarial fail-closed probes on real disk copies for:
   - conflicting Python version floors below ``min_python_floor``,
   - unsatisfiable cross-org dependency version ranges, and
   - single-byte manifest tampering (SHA-384 verification rejection).

No artificial concurrency ceilings are imposed; callers may supply any positive
``worker_threads`` value, defaulting to ``os.cpu_count() or 4``.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import tempfile
import tracemalloc
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.registry.compat_matrix_verifier import (
    CompatMatrixReport,
    verify_compatibility_matrix_from_disk,
)

__all__ = [
    "DEFAULT_TARGET_RUNTIMES",
    "DO_ROUTER_MAX_LOC",
    "VERIFICATION_TIER",
    "DiskCompatMatrixCrucibleReceipt",
    "run_disk_compat_matrix_crucible",
]

VERIFICATION_TIER = "live_verified_disk_crucible"
DO_ROUTER_MAX_LOC = 250
DEFAULT_TARGET_RUNTIMES: tuple[tuple[int, int], ...] = ((3, 11), (3, 12), (3, 13))
_FIXED_GENERATED_UTC = "2027-01-01T00:00:00+00:00"


@dataclass(frozen=True)
class DiskCompatMatrixCrucibleReceipt:
    """Immutable receipt emitted by :func:`run_disk_compat_matrix_crucible`."""

    passed: bool
    verification_tier: str
    orgs_written: int
    packs_verified: int
    advisories_written: int
    runtimes_verified: tuple[str, ...]
    compatible_runtimes: tuple[str, ...]
    manifest_digest_sha384: str
    peak_memory_bytes: int
    memory_bound_bytes: int
    python_floor_conflict_rejected: bool
    unsatisfiable_range_rejected: bool
    tampered_manifest_rejected: bool
    do_router_loc: int
    worker_threads: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain JSON-compatible dictionary."""
        data = asdict(self)
        data["runtimes_verified"] = list(self.runtimes_verified)
        data["compatible_runtimes"] = list(self.compatible_runtimes)
        return data


def _measure_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    if not router_path.is_file():
        return 0
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _canonical_sha384(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha384(canonical).hexdigest()


def _write_sealed_json(path: Path, payload: dict[str, Any]) -> str:
    digest = _canonical_sha384(payload)
    sealed = dict(payload)
    sealed["sha384"] = digest
    path.write_text(
        json.dumps(sealed, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    return digest


def _write_multi_org_corpus(
    manifests_dir: Path,
    advisories_dir: Path,
    *,
    orgs: int,
    packs_per_org: int,
) -> tuple[int, int, str]:
    manifests_dir.mkdir(parents=True, exist_ok=True)
    advisories_dir.mkdir(parents=True, exist_ok=True)
    all_digests: list[str] = []
    total_packs = 0
    total_advisories = 0

    for org_idx in range(orgs):
        org_id = f"org_{org_idx:03d}"
        neighbor_org = f"org_{(org_idx + 1) % orgs:03d}"
        packs: list[dict[str, Any]] = []
        for pack_idx in range(packs_per_org):
            deps: dict[str, str] = {}
            if pack_idx > 0:
                deps[f"{org_id}/pack_0000"] = ">=1.0.0,<2.0.0"
            if orgs > 1 and pack_idx % 2 == 1:
                deps[f"{neighbor_org}/pack_0000"] = ">=1.0.0,<2.0.0"
            packs.append(
                {
                    "org": org_id,
                    "name": f"pack_{pack_idx:04d}",
                    "version": f"1.{org_idx % 10}.{pack_idx}",
                    "requires_python": ">=3.11",
                    "dependencies": deps,
                }
            )
        total_packs += len(packs)
        manifest_digest = _write_sealed_json(
            manifests_dir / f"{org_id}.compat.json",
            {
                "schema_version": "smartscript.compat_manifest.v1",
                "org": org_id,
                "generated_utc": _FIXED_GENERATED_UTC,
                "packs": packs,
            },
        )
        all_digests.append(f"manifest:{org_id}:{manifest_digest}")

        advisories = [
            {
                "pack_uri": f"{org_id}/legacy_pack_{org_idx:03d}",
                "state": "deprecated",
                "replacement_uri": f"{org_id}/pack_0000",
                "reason": "Superseded by v1 compatible pack",
                "sunset_at": "2028-01-01T00:00:00+00:00",
            }
        ]
        total_advisories += len(advisories)
        advisory_digest = _write_sealed_json(
            advisories_dir / f"{org_id}.advisories.json",
            {
                "schema_version": "smartscript.deprecation_advisories.v1",
                "org": org_id,
                "generated_utc": _FIXED_GENERATED_UTC,
                "advisories": advisories,
            },
        )
        all_digests.append(f"advisory:{org_id}:{advisory_digest}")

    aggregate_digest = hashlib.sha384("\n".join(sorted(all_digests)).encode("utf-8")).hexdigest()
    return total_packs, total_advisories, aggregate_digest


def _resolve_runtimes_concurrently(
    manifests_dir: Path,
    runtimes: tuple[tuple[int, int], ...],
    *,
    min_python_floor: tuple[int, int],
    worker_threads: int,
) -> list[CompatMatrixReport]:
    def _check_runtime(rt: tuple[int, int]) -> CompatMatrixReport:
        return verify_compatibility_matrix_from_disk(
            manifests_dir,
            target_runtimes=(rt,),
            min_python_floor=min_python_floor,
            verify_digest=True,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_threads) as executor:
        return list(executor.map(_check_runtime, runtimes))


def _verify_python_floor_conflict_rejected(
    probe_root: Path,
    runtimes: tuple[tuple[int, int], ...],
    min_python_floor: tuple[int, int],
) -> bool:
    floor_dir = probe_root / "probe_python_floor"
    floor_dir.mkdir(parents=True, exist_ok=True)
    _write_sealed_json(
        floor_dir / "bad_floor.compat.json",
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "bad_org",
            "generated_utc": _FIXED_GENERATED_UTC,
            "packs": [
                {
                    "org": "bad_org",
                    "name": "legacy_py",
                    "version": "1.0.0",
                    "requires_python": ">=3.9",
                    "dependencies": {},
                }
            ],
        },
    )
    report = verify_compatibility_matrix_from_disk(
        floor_dir,
        target_runtimes=((3, 9), *runtimes),
        min_python_floor=min_python_floor,
        verify_digest=True,
    )
    return not report.compatible and any(issue.kind == "python_version_floor" for issue in report.issues)


def _verify_unsatisfiable_range_rejected(
    probe_root: Path,
    runtimes: tuple[tuple[int, int], ...],
    min_python_floor: tuple[int, int],
) -> bool:
    conflict_dir = probe_root / "probe_unsatisfiable_range"
    conflict_dir.mkdir(parents=True, exist_ok=True)
    _write_sealed_json(
        conflict_dir / "provider.compat.json",
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "core_org",
            "generated_utc": _FIXED_GENERATED_UTC,
            "packs": [
                {
                    "org": "core_org",
                    "name": "shared_lib",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {},
                }
            ],
        },
    )
    _write_sealed_json(
        conflict_dir / "consumers.compat.json",
        {
            "schema_version": "smartscript.compat_manifest.v1",
            "org": "edge_org",
            "generated_utc": _FIXED_GENERATED_UTC,
            "packs": [
                {
                    "org": "edge_org",
                    "name": "consumer_a",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {"core_org/shared_lib": ">=2.0.0"},
                },
                {
                    "org": "edge_org",
                    "name": "consumer_b",
                    "version": "1.0.0",
                    "requires_python": ">=3.11",
                    "dependencies": {"core_org/shared_lib": "<1.5.0"},
                },
            ],
        },
    )
    report = verify_compatibility_matrix_from_disk(
        conflict_dir,
        target_runtimes=runtimes,
        min_python_floor=min_python_floor,
        verify_digest=True,
    )
    return not report.compatible and any(
        issue.kind == "cross_org_version_conflict" for issue in report.issues
    )


def _verify_tampered_manifest_rejected(
    manifests_dir: Path,
    runtimes: tuple[tuple[int, int], ...],
    min_python_floor: tuple[int, int],
) -> bool:
    manifest_files = sorted(manifests_dir.glob("*.json"))
    if not manifest_files:
        return False
    target = manifest_files[0]
    raw = bytearray(target.read_bytes())
    idx = raw.find(b'"1.0.')
    if idx != -1 and idx + 1 < len(raw):
        raw[idx + 1] = ord("2")
    else:
        raw[len(raw) // 2] ^= 0x01
    target.write_bytes(bytes(raw))
    try:
        verify_compatibility_matrix_from_disk(
            manifests_dir,
            target_runtimes=runtimes,
            min_python_floor=min_python_floor,
            verify_digest=True,
        )
    except ValueError:
        return True
    return False


def _validate_args(
    *,
    orgs: int,
    packs_per_org: int,
    runtimes: tuple[tuple[int, int], ...],
    resolved_workers: int,
    memory_bound_bytes: int,
) -> None:
    if orgs < 1:
        msg = "orgs must be >= 1"
        raise ValueError(msg)
    if packs_per_org < 1:
        msg = "packs_per_org must be >= 1"
        raise ValueError(msg)
    if not runtimes:
        msg = "target_runtimes must be non-empty"
        raise ValueError(msg)
    if resolved_workers < 1:
        msg = "worker_threads must be >= 1"
        raise ValueError(msg)
    if memory_bound_bytes < 1:
        msg = "memory_bound_bytes must be >= 1"
        raise ValueError(msg)


def run_disk_compat_matrix_crucible(
    *,
    orgs: int = 8,
    packs_per_org: int = 12,
    target_runtimes: Sequence[tuple[int, int]] = DEFAULT_TARGET_RUNTIMES,
    min_python_floor: tuple[int, int] = (3, 11),
    worker_threads: int | None = None,
    memory_bound_bytes: int = 64 * 1024 * 1024,
) -> DiskCompatMatrixCrucibleReceipt:
    """Execute the real on-disk multi-org compatibility matrix resolution crucible."""
    runtimes = tuple((int(maj), int(minor)) for maj, minor in target_runtimes)
    resolved_workers = worker_threads if worker_threads is not None else (os.cpu_count() or 4)
    _validate_args(
        orgs=orgs,
        packs_per_org=packs_per_org,
        runtimes=runtimes,
        resolved_workers=resolved_workers,
        memory_bound_bytes=memory_bound_bytes,
    )
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _measure_do_router_loc()
    runtime_labels = tuple(f"{maj}.{minor}" for maj, minor in runtimes)

    with tempfile.TemporaryDirectory(prefix="ssdepot-disk-compat-matrix-") as tmp_root:
        root = Path(tmp_root)
        manifests_dir = root / "manifests"
        advisories_dir = root / "advisories"
        total_packs, total_advisories, aggregate_digest = _write_multi_org_corpus(
            manifests_dir,
            advisories_dir,
            orgs=orgs,
            packs_per_org=packs_per_org,
        )

        started_tracing = False
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            started_tracing = True
        else:
            tracemalloc.reset_peak()

        try:
            runtime_reports = _resolve_runtimes_concurrently(
                manifests_dir,
                runtimes,
                min_python_floor=min_python_floor,
                worker_threads=resolved_workers,
            )
            combined_report = verify_compatibility_matrix_from_disk(
                manifests_dir,
                target_runtimes=runtimes,
                min_python_floor=min_python_floor,
                verify_digest=True,
            )
            _, peak_memory_bytes = tracemalloc.get_traced_memory()
        finally:
            if started_tracing:
                tracemalloc.stop()

        floor_rejected = _verify_python_floor_conflict_rejected(root, runtimes, min_python_floor)
        range_rejected = _verify_unsatisfiable_range_rejected(root, runtimes, min_python_floor)
        tamper_rejected = _verify_tampered_manifest_rejected(manifests_dir, runtimes, min_python_floor)

    compatible_labels = tuple(f"{maj}.{minor}" for maj, minor in combined_report.compatible_runtimes)
    failure_reasons: list[str] = []
    if not combined_report.compatible:
        failure_reasons.append(f"combined matrix incompatible: {len(combined_report.issues)} issue(s)")
    if any(not report.compatible for report in runtime_reports):
        failure_reasons.append("one or more concurrent runtime matrix checks failed")
    if len(combined_report.checked_packs) != total_packs:
        failure_reasons.append(f"unexpected checked_packs: {len(combined_report.checked_packs)}")
    if peak_memory_bytes > memory_bound_bytes:
        failure_reasons.append(f"peak_memory_bytes exceeded bound: {peak_memory_bytes}")
    if not floor_rejected:
        failure_reasons.append("conflicting Python floor was not rejected fail-closed")
    if not range_rejected:
        failure_reasons.append("unsatisfiable dependency range was not rejected fail-closed")
    if not tamper_rejected:
        failure_reasons.append("tampered manifest was not rejected fail-closed")
    if not (0 < do_router_loc <= DO_ROUTER_MAX_LOC):
        failure_reasons.append(f"do_router.py LOC invariant violated: {do_router_loc}")

    return DiskCompatMatrixCrucibleReceipt(
        passed=not failure_reasons,
        verification_tier=VERIFICATION_TIER,
        orgs_written=orgs,
        packs_verified=len(combined_report.checked_packs),
        advisories_written=total_advisories,
        runtimes_verified=runtime_labels,
        compatible_runtimes=compatible_labels,
        manifest_digest_sha384=aggregate_digest,
        peak_memory_bytes=peak_memory_bytes,
        memory_bound_bytes=memory_bound_bytes,
        python_floor_conflict_rejected=floor_rejected,
        unsatisfiable_range_rejected=range_rejected,
        tampered_manifest_rejected=tamper_rejected,
        do_router_loc=do_router_loc,
        worker_threads=resolved_workers,
        timestamp_utc=timestamp_utc,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )
