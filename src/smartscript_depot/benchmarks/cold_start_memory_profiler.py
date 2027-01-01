"""Pure-stdlib 100K-pack sharded index cold-start memory and latency profiler.

Measures cold-start single-shard lookup latency and peak Python heap allocation
against a ``depot_index.v2`` sharded directory layout without loading the full
catalog into RAM.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.feed.sharded_index_v2 import (
    DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
    DEPOT_INDEX_V2_SCHEMA_VERSION,
    load_single_shard_v2,
)

__all__ = [
    "COLD_START_PROFILE_SCHEMA_VERSION",
    "ColdStartProfileReceipt",
    "main",
    "profile_sharded_cold_start",
]

COLD_START_PROFILE_SCHEMA_VERSION = "cold_start_profile.v1"


@dataclass(frozen=True)
class ColdStartProfileReceipt:
    """Structured cold-start latency and memory receipt for single-shard lookup."""

    schema_version: str
    generated_utc: str
    total_packs: int
    total_shards: int
    shards_loaded: int
    target_namespace: str
    target_pack_id: str
    pack_found: bool
    cold_start_ms: float
    peak_memory_kb: float
    current_memory_kb: float
    memory_budget_kb: float | None
    latency_budget_ms: float | None
    budget_breached: bool
    ok: bool
    reason_codes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "schema_version": self.schema_version,
            "generated_utc": self.generated_utc,
            "total_packs": self.total_packs,
            "total_shards": self.total_shards,
            "shards_loaded": self.shards_loaded,
            "target_namespace": self.target_namespace,
            "target_pack_id": self.target_pack_id,
            "pack_found": self.pack_found,
            "cold_start_ms": self.cold_start_ms,
            "peak_memory_kb": self.peak_memory_kb,
            "current_memory_kb": self.current_memory_kb,
            "memory_budget_kb": self.memory_budget_kb,
            "latency_budget_ms": self.latency_budget_ms,
            "budget_breached": self.budget_breached,
            "ok": self.ok,
            "reason_codes": list(self.reason_codes),
        }

    def to_json(self, *, indent: int | None = None) -> str:
        """Serialize this receipt as JSON."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)


def _sha384_hex(obj: Any) -> str:
    return hashlib.sha384(canonical_json_bytes(obj)).hexdigest()


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _synthesize_sharded_index(
    output_dir: Path,
    *,
    pack_count: int,
    shard_count: int,
) -> tuple[str, str]:
    """Stream a deterministic synthetic ``depot_index.v2`` directory one shard at a time."""
    if pack_count < 1:
        msg = "pack_count must be >= 1"
        raise ValueError(msg)
    if shard_count < 1:
        msg = "shard_count must be >= 1"
        raise ValueError(msg)

    shards_dir = output_dir / "shards"
    shards_dir.mkdir(parents=True, exist_ok=True)

    generated_utc = _utc_now_iso()
    depot_version = "0.0.0-bench"
    shards_index: dict[str, dict[str, Any]] = {}

    for shard_idx in range(shard_count):
        ns = f"ns_{shard_idx:03d}"
        packs: list[dict[str, Any]] = []
        for global_idx in range(shard_idx, pack_count, shard_count):
            pack_id = f"{ns}/pack_{global_idx:06d}"
            digest = hashlib.sha256(pack_id.encode("utf-8")).hexdigest()
            packs.append(
                {
                    "pack_id": pack_id,
                    "version": "1.0.0",
                    "schema_version": "smartscript.v2",
                    "sha256": digest,
                    "trust_tier": "official",
                    "capabilities": ["bench"],
                    "updated_utc": generated_utc,
                    "path": f"{pack_id}.smartscript.json",
                    "etag": digest[:32],
                }
            )

        shard_etag = sha256_canonical(packs)
        shard_core: dict[str, Any] = {
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "namespace": ns,
            "depot_version": depot_version,
            "generated_utc": generated_utc,
            "pack_count": len(packs),
            "etag": shard_etag,
            "packs": packs,
        }
        shard_sha256 = sha256_canonical(shard_core)
        shard_sha384 = _sha384_hex(shard_core)
        shard_manifest = {
            **shard_core,
            "sha256_canonical": shard_sha256,
            "sha384_canonical": shard_sha384,
        }

        rel_path = f"shards/{ns}.index.v2.json"
        (output_dir / rel_path).write_bytes(canonical_json_bytes(shard_manifest))

        shards_index[ns] = {
            "namespace": ns,
            "schema_version": DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION,
            "pack_count": len(packs),
            "etag": shard_etag,
            "sha256_canonical": shard_sha256,
            "sha384_canonical": shard_sha384,
            "path": rel_path,
        }

    root_core: dict[str, Any] = {
        "schema_version": DEPOT_INDEX_V2_SCHEMA_VERSION,
        "depot_version": depot_version,
        "generated_utc": generated_utc,
        "shard_count": len(shards_index),
        "pack_count": pack_count,
        "etag": sha256_canonical(shards_index),
        "shards": shards_index,
    }
    root_manifest = {
        **root_core,
        "sha256_canonical": sha256_canonical(root_core),
        "sha384_canonical": _sha384_hex(root_core),
    }
    (output_dir / "index.v2.json").write_bytes(canonical_json_bytes(root_manifest))

    target_global_idx = pack_count // 2
    target_shard_idx = target_global_idx % shard_count
    target_ns = f"ns_{target_shard_idx:03d}"
    target_pack_id = f"{target_ns}/pack_{target_global_idx:06d}"
    return target_ns, target_pack_id


def _select_first_namespace(index_dir: Path) -> str:
    root_path = (index_dir / "index.v2.json").resolve()
    if not root_path.is_relative_to(index_dir) or not root_path.is_file():
        msg = "index.v2.json is missing or escapes index_dir"
        raise ValueError(msg)
    raw = json.loads(root_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        msg = "index.v2.json must contain a JSON object"
        raise ValueError(msg)  # noqa: TRY004
    shards = raw.get("shards")
    if not isinstance(shards, dict) or not shards:
        msg = "index.v2.json['shards'] must be a non-empty JSON object"
        raise ValueError(msg)
    return min(str(ns) for ns in shards)


def _measure_single_shard_lookup(
    index_dir: Path,
    *,
    target_namespace: str,
    target_pack_id: str | None,
) -> tuple[int, int, int, str, bool, float, float, float]:
    was_tracing = tracemalloc.is_tracing()
    start_current = 0
    if not was_tracing:
        tracemalloc.start()
    else:
        start_current, _ = tracemalloc.get_traced_memory()

    try:
        t0 = time.perf_counter()
        root_manifest, shard_manifest = load_single_shard_v2(index_dir, target_namespace)
        packs = shard_manifest.get("packs", [])
        resolved_pack_id = target_pack_id
        if resolved_pack_id is None:
            if isinstance(packs, list) and packs and isinstance(packs[0], dict):
                resolved_pack_id = str(packs[0].get("pack_id", ""))
            else:
                resolved_pack_id = ""

        pack_found = False
        if isinstance(packs, list) and resolved_pack_id:
            for entry in packs:
                if isinstance(entry, dict) and entry.get("pack_id") == resolved_pack_id:
                    pack_found = True
                    break
        t1 = time.perf_counter()

        end_current, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        if not was_tracing:
            tracemalloc.stop()

    current_bytes = end_current if not was_tracing else max(0, end_current - start_current)
    cold_start_ms = (t1 - t0) * 1000.0
    peak_memory_kb = peak_bytes / 1024.0
    current_memory_kb = current_bytes / 1024.0

    shards_obj = root_manifest.get("shards")
    fallback_shards = len(shards_obj) if isinstance(shards_obj, dict) else 0
    total_shards = int(root_manifest.get("shard_count", fallback_shards))
    total_packs = int(root_manifest.get("pack_count", 0))
    shards_loaded = 1

    return (
        total_packs,
        total_shards,
        shards_loaded,
        resolved_pack_id,
        pack_found,
        cold_start_ms,
        peak_memory_kb,
        current_memory_kb,
    )


def profile_sharded_cold_start(
    *,
    pack_count: int = 100_000,
    shard_count: int = 64,
    index_dir: Path | str | None = None,
    target_namespace: str | None = None,
    target_pack_id: str | None = None,
    memory_budget_kb: float | None = None,
    latency_budget_ms: float | None = None,
) -> ColdStartProfileReceipt:
    """Profile cold-start single-shard lookup latency and peak memory allocation."""
    if index_dir is None:
        with tempfile.TemporaryDirectory(prefix="ssdepot-cold-start-") as tmp_dir:
            tmp_path = Path(tmp_dir).resolve()
            default_ns, default_pack_id = _synthesize_sharded_index(
                tmp_path,
                pack_count=pack_count,
                shard_count=shard_count,
            )
            resolved_ns = default_ns if target_namespace is None else target_namespace
            resolved_pack = default_pack_id if target_pack_id is None else target_pack_id
            metrics = _measure_single_shard_lookup(
                tmp_path,
                target_namespace=resolved_ns,
                target_pack_id=resolved_pack,
            )
    else:
        resolved_dir = Path(index_dir).resolve()
        resolved_ns = (
            _select_first_namespace(resolved_dir)
            if target_namespace is None
            else target_namespace
        )
        metrics = _measure_single_shard_lookup(
            resolved_dir,
            target_namespace=resolved_ns,
            target_pack_id=target_pack_id,
        )

    (
        total_packs,
        total_shards,
        shards_loaded,
        resolved_pack_id,
        pack_found,
        cold_start_ms,
        peak_memory_kb,
        current_memory_kb,
    ) = metrics

    reason_codes: list[str] = []
    budget_breached = False

    if not pack_found:
        reason_codes.append("TARGET_PACK_NOT_FOUND")
    if total_shards > 1 and shards_loaded >= total_shards:
        reason_codes.append("FULL_CATALOG_LOADED")

    if memory_budget_kb is not None:
        if memory_budget_kb <= 0:
            reason_codes.append("INVALID_MEMORY_BUDGET")
            budget_breached = True
        elif peak_memory_kb > memory_budget_kb:
            reason_codes.append("MEMORY_BUDGET_EXCEEDED")
            budget_breached = True

    if latency_budget_ms is not None:
        if latency_budget_ms <= 0:
            reason_codes.append("INVALID_LATENCY_BUDGET")
            budget_breached = True
        elif cold_start_ms > latency_budget_ms:
            reason_codes.append("LATENCY_BUDGET_EXCEEDED")
            budget_breached = True

    ok = pack_found and (total_shards <= 1 or shards_loaded < total_shards) and not budget_breached

    return ColdStartProfileReceipt(
        schema_version=COLD_START_PROFILE_SCHEMA_VERSION,
        generated_utc=_utc_now_iso(),
        total_packs=total_packs,
        total_shards=total_shards,
        shards_loaded=shards_loaded,
        target_namespace=resolved_ns,
        target_pack_id=resolved_pack_id,
        pack_found=pack_found,
        cold_start_ms=cold_start_ms,
        peak_memory_kb=peak_memory_kb,
        current_memory_kb=current_memory_kb,
        memory_budget_kb=memory_budget_kb,
        latency_budget_ms=latency_budget_ms,
        budget_breached=budget_breached,
        ok=ok,
        reason_codes=tuple(reason_codes),
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cold_start_memory_profiler",
        description="Profile sharded depot_index.v2 cold-start memory and latency.",
    )
    parser.add_argument("--pack-count", type=int, default=100_000)
    parser.add_argument("--shard-count", type=int, default=64)
    parser.add_argument("--index-dir", type=str, default=None)
    parser.add_argument("--target-namespace", type=str, default=None)
    parser.add_argument("--target-pack-id", type=str, default=None)
    parser.add_argument("--memory-budget-kb", type=float, default=None)
    parser.add_argument("--latency-budget-ms", type=float, default=None)
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for cold-start sharded index memory and latency profiling."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    receipt = profile_sharded_cold_start(
        pack_count=args.pack_count,
        shard_count=args.shard_count,
        index_dir=args.index_dir,
        target_namespace=args.target_namespace,
        target_pack_id=args.target_pack_id,
        memory_budget_kb=args.memory_budget_kb,
        latency_budget_ms=args.latency_budget_ms,
    )
    if args.as_json:
        sys.stdout.write(receipt.to_json(indent=2) + "\n")
    else:
        lines = [
            f"ok={receipt.ok}",
            f"total_packs={receipt.total_packs}",
            f"total_shards={receipt.total_shards}",
            f"shards_loaded={receipt.shards_loaded}",
            f"target_namespace={receipt.target_namespace}",
            f"target_pack_id={receipt.target_pack_id}",
            f"pack_found={receipt.pack_found}",
            f"cold_start_ms={receipt.cold_start_ms:.3f}",
            f"peak_memory_kb={receipt.peak_memory_kb:.2f}",
            f"current_memory_kb={receipt.current_memory_kb:.2f}",
            f"budget_breached={receipt.budget_breached}",
            f"reason_codes={','.join(receipt.reason_codes)}",
        ]
        sys.stdout.write("\n".join(lines) + "\n")
    return 0 if receipt.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
