"""Real on-disk sharded catalog build and concurrent multi-thread query crucible.

Pure Python 3.11+ stdlib benchmark crucible that:
1. Writes real ``.smartscript.json`` packs across multiple namespaces on disk.
2. Builds a real sharded ``depot_index.v2`` catalog via :func:`build_sharded_catalog_v2`.
3. Runs concurrent multi-threaded lookups via :class:`concurrent.futures.ThreadPoolExecutor`
   while measuring peak Python heap allocation via :mod:`tracemalloc`.
4. Verifies 100% lookup accuracy, bounded peak memory, and fail-closed rejection
   when a single byte of an on-disk shard is tampered.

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
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.feed.catalog_builder_v2 import (
    build_sharded_catalog_v2,
    query_sharded_catalog_v2,
)

__all__ = [
    "DO_ROUTER_MAX_LOC",
    "VERIFICATION_TIER",
    "DiskCatalogScaleCrucibleReceipt",
    "run_disk_catalog_scale_crucible",
]

VERIFICATION_TIER = "live_verified_disk_crucible"
DO_ROUTER_MAX_LOC = 250
_FIXED_UPDATED_UTC = "2027-01-01T00:00:00Z"


@dataclass(frozen=True)
class DiskCatalogScaleCrucibleReceipt:
    """Immutable receipt emitted by :func:`run_disk_catalog_scale_crucible`."""

    passed: bool
    verification_tier: str
    packs_indexed: int
    shards_written: int
    queries_executed: int
    lookup_accuracy: float
    peak_memory_bytes: int
    corrupt_shard_rejected: bool
    do_router_loc: int
    timestamp_utc: str
    worker_threads: int = 0
    misses: int = 0
    memory_bound_bytes: int = 0
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain JSON-compatible dictionary."""
        return asdict(self)


def _measure_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    if not router_path.is_file():
        return 0
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _generate_pack_corpus(
    packs_dir: Path,
    *,
    namespaces: int,
    packs_per_namespace: int,
) -> list[tuple[str, str]]:
    expected: list[tuple[str, str]] = []
    for ns_idx in range(namespaces):
        ns = f"ns_{ns_idx:03d}"
        ns_dir = packs_dir / ns
        ns_dir.mkdir(parents=True, exist_ok=True)
        for pack_idx in range(packs_per_namespace):
            pack_id = f"{ns}_pack_{pack_idx:04d}"
            payload = {
                "id": pack_id,
                "version": f"1.{ns_idx}.{pack_idx}",
                "schema_version": "smartscript.v1",
                "trust_tier": "official",
                "abilities": [f"cap.{ns}", f"cap.slot_{pack_idx % 4}"],
                "updated_utc": _FIXED_UPDATED_UTC,
                "steps": [
                    {
                        "step": f"s{step_idx:02d}",
                        "op": "emit",
                        "digest": hashlib.sha384(f"{pack_id}:{step_idx}".encode()).hexdigest(),
                    }
                    for step_idx in range(2)
                ],
            }
            pack_path = ns_dir / f"{pack_id}.smartscript.json"
            pack_path.write_text(
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
            )
            expected.append((ns, pack_id))
    return expected


def _run_concurrent_lookups(
    catalog_dir: Path,
    query_plan: list[tuple[str, str]],
    *,
    worker_threads: int,
) -> int:
    def _lookup(item: tuple[str, str]) -> bool:
        ns, pack_id = item
        matches = query_sharded_catalog_v2(catalog_dir, namespace=ns, pack_id=pack_id)
        return len(matches) == 1 and matches[0].get("pack_id") == pack_id

    misses = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_threads) as executor:
        for matched in executor.map(_lookup, query_plan):
            if not matched:
                misses += 1
    return misses


def _tamper_single_byte_in_shard(shard_path: Path) -> None:
    raw = bytearray(shard_path.read_bytes())
    target_idx = raw.find(b'"1.')
    if target_idx != -1 and target_idx + 1 < len(raw):
        raw[target_idx + 1] = ord("2")
    else:
        raw[len(raw) // 2] ^= 0x01
    shard_path.write_bytes(bytes(raw))


def _verify_corrupt_shard_rejected(
    catalog_dir: Path,
    shard_rel_path: str,
    target_ns: str,
    target_pack_id: str,
) -> bool:
    shard_path = catalog_dir / shard_rel_path
    _tamper_single_byte_in_shard(shard_path)
    try:
        query_sharded_catalog_v2(catalog_dir, namespace=target_ns, pack_id=target_pack_id)
    except ValueError:
        return True
    return False


def _validate_args(
    *,
    namespaces: int,
    packs_per_namespace: int,
    queries_per_pack: int,
    resolved_workers: int,
    memory_bound_bytes: int,
) -> None:
    if namespaces < 1:
        msg = "namespaces must be >= 1"
        raise ValueError(msg)
    if packs_per_namespace < 1:
        msg = "packs_per_namespace must be >= 1"
        raise ValueError(msg)
    if queries_per_pack < 1:
        msg = "queries_per_pack must be >= 1"
        raise ValueError(msg)
    if resolved_workers < 1:
        msg = "worker_threads must be >= 1"
        raise ValueError(msg)
    if memory_bound_bytes < 1:
        msg = "memory_bound_bytes must be >= 1"
        raise ValueError(msg)


def run_disk_catalog_scale_crucible(
    *,
    namespaces: int = 8,
    packs_per_namespace: int = 16,
    queries_per_pack: int = 2,
    worker_threads: int | None = None,
    memory_bound_bytes: int = 64 * 1024 * 1024,
) -> DiskCatalogScaleCrucibleReceipt:
    """Execute the real on-disk sharded catalog build and concurrent query crucible."""
    resolved_workers = worker_threads if worker_threads is not None else (os.cpu_count() or 4)
    _validate_args(
        namespaces=namespaces,
        packs_per_namespace=packs_per_namespace,
        queries_per_pack=queries_per_pack,
        resolved_workers=resolved_workers,
        memory_bound_bytes=memory_bound_bytes,
    )
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _measure_do_router_loc()

    with tempfile.TemporaryDirectory(prefix="ssdepot-disk-catalog-crucible-") as tmp_root:
        root = Path(tmp_root)
        packs_dir = root / "packs"
        catalog_dir = root / "catalog"
        expected = _generate_pack_corpus(
            packs_dir,
            namespaces=namespaces,
            packs_per_namespace=packs_per_namespace,
        )
        query_plan = expected * queries_per_pack
        queries_executed = len(query_plan)

        started_tracing = False
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            started_tracing = True
        else:
            tracemalloc.reset_peak()

        try:
            build_receipt = build_sharded_catalog_v2(
                packs_dir,
                catalog_dir,
                generated_utc=_FIXED_UPDATED_UTC,
                verify_consent_bindings=True,
                strict_hygiene=True,
            )
            misses = _run_concurrent_lookups(
                catalog_dir,
                query_plan,
                worker_threads=resolved_workers,
            )
            _, peak_memory_bytes = tracemalloc.get_traced_memory()
        finally:
            if started_tracing:
                tracemalloc.stop()

        target_ns, target_pack_id = expected[0]
        corrupt_shard_rejected = _verify_corrupt_shard_rejected(
            catalog_dir,
            build_receipt.shards_written[0],
            target_ns,
            target_pack_id,
        )

    lookup_accuracy = (queries_executed - misses) / queries_executed if queries_executed else 0.0
    failure_reasons: list[str] = []
    if build_receipt.packs_indexed != namespaces * packs_per_namespace:
        failure_reasons.append(f"unexpected packs_indexed: {build_receipt.packs_indexed}")
    if len(build_receipt.shards_written) != namespaces:
        failure_reasons.append(f"unexpected shards_written: {len(build_receipt.shards_written)}")
    if misses != 0:
        failure_reasons.append(f"concurrent lookup misses: {misses}")
    if peak_memory_bytes > memory_bound_bytes:
        failure_reasons.append(f"peak_memory_bytes exceeded bound: {peak_memory_bytes}")
    if not corrupt_shard_rejected:
        failure_reasons.append("corrupt shard was not rejected fail-closed")
    if not (0 < do_router_loc <= DO_ROUTER_MAX_LOC):
        failure_reasons.append(f"do_router.py LOC invariant violated: {do_router_loc}")

    return DiskCatalogScaleCrucibleReceipt(
        passed=not failure_reasons,
        verification_tier=VERIFICATION_TIER,
        packs_indexed=build_receipt.packs_indexed,
        shards_written=len(build_receipt.shards_written),
        queries_executed=queries_executed,
        lookup_accuracy=lookup_accuracy,
        peak_memory_bytes=peak_memory_bytes,
        corrupt_shard_rejected=corrupt_shard_rejected,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        worker_threads=resolved_workers,
        misses=misses,
        memory_bound_bytes=memory_bound_bytes,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )
