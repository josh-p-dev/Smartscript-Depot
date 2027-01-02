"""Real on-disk sharded ``depot_index.v2`` scale, delta, and integrity crucible.

Pure Python 3.11+ stdlib benchmark crucible that exercises
:mod:`smartscript_depot.feed.sharded_index_v2` against real ``.smartscript.json``
pack files and persisted ``index.v2.json`` + ``shards/<ns>.index.v2.json``
manifests on disk:

1. Deterministic namespace routing via :func:`namespace_for_rel_path` and full
   :func:`verify_sharded_depot_index_v2` + ``SHA-384`` canonical digest checks.
2. Incremental single-namespace mutation, rebuild, and :func:`compute_shard_delta`
   proving only the mutated shard and root manifest change while every untouched
   shard manifest remains byte-for-byte identical on disk.
3. Concurrent single-shard loading via :func:`load_single_shard_v2` under
   :class:`concurrent.futures.ThreadPoolExecutor` with :mod:`tracemalloc` peak
   memory measurement and :func:`profile_sharded_index_cold_start`.
4. Fail-closed detection of single-byte bit-flip corruption in both an on-disk
   shard manifest and the on-disk root manifest via ``SHA-384`` verification.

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

from smartscript_depot.feed.sharded_index_v2 import (
    build_sharded_depot_index_v2,
    compute_shard_delta,
    load_single_shard_v2,
    namespace_for_rel_path,
    profile_sharded_index_cold_start,
    sha384_canonical,
    verify_shard_manifest,
    verify_sharded_depot_index_v2,
    write_sharded_depot_index_v2,
)

__all__ = [
    "DO_ROUTER_MAX_LOC",
    "VERIFICATION_TIER",
    "DiskShardedIndexV2CrucibleReceipt",
    "run_disk_sharded_index_v2_crucible",
]

VERIFICATION_TIER = "live_verified_disk_crucible"
DO_ROUTER_MAX_LOC = 250
_FIXED_GENERATED_UTC = "2027-01-01T00:00:00Z"


@dataclass(frozen=True)
class DiskShardedIndexV2CrucibleReceipt:
    """Immutable receipt emitted by :func:`run_disk_sharded_index_v2_crucible`."""

    passed: bool
    verification_tier: str
    packs_indexed: int
    shards_written: int
    routing_verified: bool
    untouched_shards_byte_identical: bool
    changed_shards_detected: int
    corrupt_shard_rejected: bool
    corrupt_root_rejected: bool
    concurrent_loads_executed: int
    concurrent_load_failures: int
    peak_memory_bytes: int
    do_router_loc: int
    timestamp_utc: str
    worker_threads: int = 0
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


def _write_pack_file(
    pack_path: Path,
    *,
    pack_id: str,
    version: str,
    namespace: str,
    pack_idx: int,
) -> None:
    payload = {
        "id": pack_id,
        "version": version,
        "schema_version": "smartscript.v1",
        "trust_tier": "official",
        "abilities": [f"cap.{namespace}", f"cap.slot_{pack_idx % 4}"],
        "updated_utc": _FIXED_GENERATED_UTC,
        "steps": [
            {
                "step": f"s{step_idx:02d}",
                "op": "emit",
                "digest": hashlib.sha384(f"{pack_id}:{version}:{step_idx}".encode()).hexdigest(),
            }
            for step_idx in range(2)
        ],
    }
    pack_path.write_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )


def _generate_pack_corpus(
    packs_dir: Path,
    *,
    namespaces: int,
    packs_per_namespace: int,
) -> list[tuple[str, str, str]]:
    """Write real pack files across *namespaces* and return ``(ns, pack_id, rel_posix)``."""
    records: list[tuple[str, str, str]] = []
    for ns_idx in range(namespaces):
        ns = f"ns_{ns_idx:03d}"
        ns_dir = packs_dir / ns
        ns_dir.mkdir(parents=True, exist_ok=True)
        for pack_idx in range(packs_per_namespace):
            pack_id = f"{ns}_pack_{pack_idx:04d}"
            pack_path = ns_dir / f"{pack_id}.smartscript.json"
            _write_pack_file(
                pack_path,
                pack_id=pack_id,
                version=f"1.{ns_idx}.{pack_idx}",
                namespace=ns,
                pack_idx=pack_idx,
            )
            rel_posix = f"{ns}/{pack_id}.smartscript.json"
            records.append((ns, pack_id, rel_posix))
    return records


def _verify_routing(records: list[tuple[str, str, str]], manifest: dict[str, Any]) -> bool:
    shards = manifest.get("shards", {})
    shard_manifests = manifest.get("shard_manifests", {})
    for expected_ns, pack_id, rel_posix in records:
        if namespace_for_rel_path(rel_posix) != expected_ns:
            return False
        if expected_ns not in shards or expected_ns not in shard_manifests:
            return False
        shard_pack_ids = {p["pack_id"] for p in shard_manifests[expected_ns]["packs"]}
        if pack_id not in shard_pack_ids:
            return False
    return namespace_for_rel_path("standalone.smartscript.json") == "root"


def _snapshot_shard_bytes(index_dir: Path, namespaces: list[str]) -> dict[str, bytes]:
    return {
        ns: (index_dir / "shards" / f"{ns}.index.v2.json").read_bytes()
        for ns in namespaces
    }


def _run_concurrent_shard_loads(
    index_dir: Path,
    load_plan: list[str],
    expected_sha384_by_ns: dict[str, str],
    *,
    worker_threads: int,
) -> int:
    def _load_and_verify(ns: str) -> bool:
        _, shard_manifest = load_single_shard_v2(index_dir, ns)
        report = verify_shard_manifest(shard_manifest)
        return report.ok and shard_manifest.get("sha384_canonical") == expected_sha384_by_ns[ns]

    failures = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_threads) as executor:
        for ok in executor.map(_load_and_verify, load_plan):
            if not ok:
                failures += 1
    return failures


def _flip_single_byte_in_json_file(file_path: Path, marker: bytes) -> None:
    """Flip a single byte inside a JSON string value so JSON parses but digest fails."""
    raw = bytearray(file_path.read_bytes())
    idx = raw.find(marker)
    if idx != -1 and idx + len(marker) < len(raw):
        pos = idx + len(marker)
        raw[pos] = ord("9") if raw[pos] != ord("9") else ord("8")
    else:
        raw[len(raw) // 2] ^= 0x01
    file_path.write_bytes(bytes(raw))


def _verify_corrupt_shard_rejected(index_dir: Path, target_ns: str) -> bool:
    shard_path = index_dir / "shards" / f"{target_ns}.index.v2.json"
    original_bytes = shard_path.read_bytes()
    try:
        _flip_single_byte_in_json_file(shard_path, b'"version":"')
        _, tampered_shard = load_single_shard_v2(index_dir, target_ns)
        report = verify_shard_manifest(tampered_shard)
        return not report.ok and any("sha384_canonical" in err for err in report.errors)
    finally:
        shard_path.write_bytes(original_bytes)


def _verify_corrupt_root_rejected(
    index_dir: Path,
    shard_manifests: dict[str, dict[str, Any]],
) -> bool:
    root_path = index_dir / "index.v2.json"
    original_bytes = root_path.read_bytes()
    try:
        _flip_single_byte_in_json_file(root_path, b'"depot_version":"')
        tampered_root = json.loads(root_path.read_text(encoding="utf-8"))
        tampered_root["shard_manifests"] = shard_manifests
        report = verify_sharded_depot_index_v2(tampered_root)
        return not report.ok and any("sha384_canonical" in err for err in report.errors)
    finally:
        root_path.write_bytes(original_bytes)


def _validate_args(
    *,
    namespaces: int,
    packs_per_namespace: int,
    loads_per_shard: int,
    resolved_workers: int,
    memory_bound_bytes: int,
) -> None:
    if namespaces < 2:
        msg = "namespaces must be >= 2 to verify untouched shard isolation"
        raise ValueError(msg)
    if packs_per_namespace < 1:
        msg = "packs_per_namespace must be >= 1"
        raise ValueError(msg)
    if loads_per_shard < 1:
        msg = "loads_per_shard must be >= 1"
        raise ValueError(msg)
    if resolved_workers < 1:
        msg = "worker_threads must be >= 1"
        raise ValueError(msg)
    if memory_bound_bytes < 1:
        msg = "memory_bound_bytes must be >= 1"
        raise ValueError(msg)


def _collect_failures(
    *,
    expected_packs: int,
    actual_packs: int,
    expected_shards: int,
    actual_shards: int,
    routing_verified: bool,
    initial_ok: bool,
    updated_ok: bool,
    untouched_identical: bool,
    changed_shards_detected: int,
    concurrent_load_failures: int,
    peak_memory_bytes: int,
    memory_bound_bytes: int,
    corrupt_shard_rejected: bool,
    corrupt_root_rejected: bool,
    do_router_loc: int,
) -> list[str]:
    reasons: list[str] = []
    if actual_packs != expected_packs:
        reasons.append(f"unexpected packs_indexed: {actual_packs}")
    if actual_shards != expected_shards:
        reasons.append(f"unexpected shards_written: {actual_shards}")
    if not routing_verified:
        reasons.append("deterministic shard routing verification failed")
    if not initial_ok:
        reasons.append("initial sharded index verification failed")
    if not updated_ok:
        reasons.append("updated sharded index verification failed")
    if not untouched_identical:
        reasons.append("untouched shard manifests were not byte-for-byte identical")
    if changed_shards_detected != 1:
        reasons.append(f"expected 1 changed shard, detected {changed_shards_detected}")
    if concurrent_load_failures != 0:
        reasons.append(f"concurrent shard load failures: {concurrent_load_failures}")
    if peak_memory_bytes > memory_bound_bytes:
        reasons.append(f"peak_memory_bytes exceeded bound: {peak_memory_bytes}")
    if not corrupt_shard_rejected:
        reasons.append("corrupt shard manifest was not rejected via SHA-384")
    if not corrupt_root_rejected:
        reasons.append("corrupt root manifest was not rejected via SHA-384")
    if not (0 < do_router_loc <= DO_ROUTER_MAX_LOC):
        reasons.append(f"do_router.py LOC invariant violated: {do_router_loc}")
    return reasons


def run_disk_sharded_index_v2_crucible(
    *,
    namespaces: int = 8,
    packs_per_namespace: int = 16,
    loads_per_shard: int = 4,
    worker_threads: int | None = None,
    memory_bound_bytes: int = 64 * 1024 * 1024,
) -> DiskShardedIndexV2CrucibleReceipt:
    """Execute the real on-disk ``depot_index.v2`` sharded index scale crucible."""
    resolved_workers = worker_threads if worker_threads is not None else (os.cpu_count() or 4)
    _validate_args(
        namespaces=namespaces,
        packs_per_namespace=packs_per_namespace,
        loads_per_shard=loads_per_shard,
        resolved_workers=resolved_workers,
        memory_bound_bytes=memory_bound_bytes,
    )
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _measure_do_router_loc()

    with tempfile.TemporaryDirectory(prefix="ssdepot-sharded-v2-crucible-") as tmp_root:
        root = Path(tmp_root)
        packs_dir = root / "packs"
        index_dir = root / "index"
        records = _generate_pack_corpus(
            packs_dir,
            namespaces=namespaces,
            packs_per_namespace=packs_per_namespace,
        )
        ns_list = sorted({ns for ns, _, _ in records})
        mutated_ns = ns_list[0]
        mutated_pack_id = f"{mutated_ns}_pack_0000"

        # 1. Build, persist, and verify initial sharded depot_index.v2
        initial_manifest = build_sharded_depot_index_v2(
            packs_dir,
            generated_utc=_FIXED_GENERATED_UTC,
        )
        write_sharded_depot_index_v2(initial_manifest, index_dir)
        routing_verified = _verify_routing(records, initial_manifest)
        initial_report = verify_sharded_depot_index_v2(initial_manifest)
        initial_shard_bytes = _snapshot_shard_bytes(index_dir, ns_list)
        local_etags = {
            ns: str(desc["etag"]) for ns, desc in initial_manifest["shards"].items()
        }

        # 2. Mutate a single namespace on disk, rebuild, and prove shard isolation
        _write_pack_file(
            packs_dir / mutated_ns / f"{mutated_pack_id}.smartscript.json",
            pack_id=mutated_pack_id,
            version="2.0.0",
            namespace=mutated_ns,
            pack_idx=0,
        )
        updated_manifest = build_sharded_depot_index_v2(
            packs_dir,
            generated_utc=_FIXED_GENERATED_UTC,
        )
        write_sharded_depot_index_v2(updated_manifest, index_dir)
        updated_report = verify_sharded_depot_index_v2(updated_manifest)
        delta = compute_shard_delta(local_etags, updated_manifest)
        updated_shard_bytes = _snapshot_shard_bytes(index_dir, ns_list)

        untouched_identical = (
            updated_shard_bytes[mutated_ns] != initial_shard_bytes[mutated_ns]
            and updated_manifest["sha384_canonical"] != initial_manifest["sha384_canonical"]
            and all(
                updated_shard_bytes[ns] == initial_shard_bytes[ns]
                for ns in ns_list
                if ns != mutated_ns
            )
            and delta.changed == (mutated_ns,)
            and delta.new == ()
            and delta.removed == ()
            and delta.unchanged_shards_skipped == len(ns_list) - 1
        )

        # 3. Concurrent single-shard loading + cold-start profiling under tracemalloc
        expected_sha384_by_ns = {
            ns: sha384_canonical(
                {
                    k: v
                    for k, v in updated_manifest["shard_manifests"][ns].items()
                    if k not in {"sha256_canonical", "sha384_canonical", "signature"}
                }
            )
            for ns in ns_list
        }
        load_plan = ns_list * loads_per_shard

        started_tracing = False
        if not tracemalloc.is_tracing():
            tracemalloc.start()
            started_tracing = True
        else:
            tracemalloc.reset_peak()

        try:
            concurrent_load_failures = _run_concurrent_shard_loads(
                index_dir,
                load_plan,
                expected_sha384_by_ns,
                worker_threads=resolved_workers,
            )
            profile_sharded_index_cold_start(
                index_dir,
                target_namespace=mutated_ns,
                target_pack_id=mutated_pack_id,
            )
            _, peak_memory_bytes = tracemalloc.get_traced_memory()
        finally:
            if started_tracing:
                tracemalloc.stop()

        # 4. Injected bit-flip corruption detection (shard + root)
        corrupt_shard_rejected = _verify_corrupt_shard_rejected(index_dir, mutated_ns)
        corrupt_root_rejected = _verify_corrupt_root_rejected(
            index_dir,
            updated_manifest["shard_manifests"],
        )

    failure_reasons = _collect_failures(
        expected_packs=namespaces * packs_per_namespace,
        actual_packs=updated_report.pack_count,
        expected_shards=namespaces,
        actual_shards=updated_report.shard_count,
        routing_verified=routing_verified,
        initial_ok=initial_report.ok,
        updated_ok=updated_report.ok,
        untouched_identical=untouched_identical,
        changed_shards_detected=len(delta.changed),
        concurrent_load_failures=concurrent_load_failures,
        peak_memory_bytes=peak_memory_bytes,
        memory_bound_bytes=memory_bound_bytes,
        corrupt_shard_rejected=corrupt_shard_rejected,
        corrupt_root_rejected=corrupt_root_rejected,
        do_router_loc=do_router_loc,
    )

    return DiskShardedIndexV2CrucibleReceipt(
        passed=not failure_reasons,
        verification_tier=VERIFICATION_TIER,
        packs_indexed=updated_report.pack_count,
        shards_written=updated_report.shard_count,
        routing_verified=routing_verified,
        untouched_shards_byte_identical=untouched_identical,
        changed_shards_detected=len(delta.changed),
        corrupt_shard_rejected=corrupt_shard_rejected,
        corrupt_root_rejected=corrupt_root_rejected,
        concurrent_loads_executed=len(load_plan),
        concurrent_load_failures=concurrent_load_failures,
        peak_memory_bytes=peak_memory_bytes,
        do_router_loc=do_router_loc,
        timestamp_utc=timestamp_utc,
        worker_threads=resolved_workers,
        memory_bound_bytes=memory_bound_bytes,
        failure_reason="; ".join(failure_reasons) if failure_reasons else None,
    )
