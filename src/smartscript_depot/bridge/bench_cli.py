"""Standalone pure-stdlib latency profiler CLI for SmartScript packs.

Measures real ``time.perf_counter()`` millisecond latency breakdowns across:
cold load, warm load, PQC verification & SHA-384 digest, and dry-run plan
preparation. Emits a plain-English table or deterministic JSON
(``schema_version: "depot.bench.v1"``). Never executes pack steps, subprocesses,
or network calls.
"""

from __future__ import annotations

import argparse
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    airlock_and_resolve,
    build_cli_parser,
    build_registry,
    emit_error,
    emit_json_or_text,
    normalize_argv,
    resolve_raw_metadata,
    sha384_bytes,
    utc_now_iso,
)
from smartscript_depot.bridge.plan_cli import TRUST_STATUS_REVOKED, evaluate_pack_trust
from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    TrustStoreError,
    load_revocation_state,
    load_trust_store,
)
from smartscript_depot.core.dag import (
    DagManifest,
    DagValidationError,
    load_manifest_from_file,
    resolve_manifest_inheritance,
    topological_sort_steps,
)
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
)
from smartscript_depot.explain import build_dry_run_plan
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    TransparencyLogError,
)

BENCH_SCHEMA_VERSION = "depot.bench.v1"
DEFAULT_ITERATIONS = 5
DEFAULT_WARMUP = 1
_PERCENTILE_P50, _PERCENTILE_P95 = 0.50, 0.95
_MS_PER_SEC, _ROUND_DIGITS = 1000.0, 4
_MIN_ITERATIONS, _MIN_WARMUP = 1, 0

__all__ = [
    "BENCH_SCHEMA_VERSION",
    "DEFAULT_ITERATIONS",
    "DEFAULT_WARMUP",
    "bench_pack",
    "compute_phase_stats",
    "format_bench_report",
    "main",
]


def _load_and_validate_manifest(target: str, registry: PackRegistry) -> tuple[Path, DagManifest, list[dict[str, Any]]]:
    pack_path = airlock_and_resolve(target, registry)
    manifest = load_manifest_from_file(pack_path)
    registry._airlock_manifest_refs(manifest, pack_root=pack_path.parent)
    if manifest.extends:
        def _load_parent(ref: str) -> DagManifest:
            p = airlock_and_resolve(ref, registry)
            pm = load_manifest_from_file(p)
            registry._airlock_manifest_refs(pm, pack_root=p.parent)
            return pm

        manifest = resolve_manifest_inheritance(manifest, _load_parent)
    return pack_path, manifest, [node.to_dict() for node in topological_sort_steps(manifest.steps)]


def _load_explicit_revocations(
    revocation_log_path: str | Path | None,
    trust_store_path: str | Path | None,
) -> tuple[set[str], set[str]]:
    if revocation_log_path is None:
        return set(), set()
    log_path = Path(revocation_log_path)
    if not log_path.is_file():
        msg = f"Revocation log file not found: {log_path}"
        raise TrustStoreError(msg)
    reg_id = DEFAULT_REGISTRY_ID
    if trust_store_path is not None and Path(trust_store_path).is_file():
        reg_id = str(load_trust_store(Path(trust_store_path)).get("registry_id", DEFAULT_REGISTRY_ID))
    entries, _log, _ckpt = load_revocation_state(log_path, log_path.parent / "revocation_checkpoint.json", registry_id=reg_id)
    revoked_ids = {k for e in entries if (k := str(e.get("key_id", "")).strip())}
    revoked_digests = {d for e in entries if (d := str(e.get("root_sha384", "")).strip().lower())}
    return revoked_ids, revoked_digests


def _apply_explicit_revocations(
    trust_summary: dict[str, Any],
    *,
    registry: PackRegistry,
    revoked_key_ids: set[str],
    revoked_digests: set[str],
) -> dict[str, Any]:
    if not revoked_key_ids and not revoked_digests:
        return trust_summary
    key_id = str(trust_summary.get("key_id") or "").strip()
    if key_id and key_id in revoked_key_ids:
        return {**trust_summary, "status": TRUST_STATUS_REVOKED, "revoked": True, "reason": f"Signer key_id {key_id!r} is revoked in the specified revocation log."}
    public_key = getattr(registry, "_trusted_keys", {}).get(key_id) if key_id else None
    if public_key is not None and sha384_bytes(public_key) in revoked_digests:
        return {**trust_summary, "status": TRUST_STATUS_REVOKED, "revoked": True, "reason": f"Signer key_id {key_id!r} public key digest is revoked in the specified revocation log."}
    return trust_summary


def _percentile(sorted_values: Sequence[float], quantile: float) -> float:
    count = len(sorted_values)
    if count == 1:
        return sorted_values[0]
    rank = quantile * (count - 1)
    lower, upper = int(rank), min(int(rank) + 1, count - 1)
    return sorted_values[lower] * (1.0 - (rank - lower)) + sorted_values[upper] * (rank - lower)


def compute_phase_stats(samples_ms: Sequence[float]) -> dict[str, Any]:
    """Compute deterministic latency summary stats for a non-empty sample series."""
    if not samples_ms:
        msg = "Cannot compute phase stats from an empty sample series."
        raise ValueError(msg)
    ordered = sorted(float(val) for val in samples_ms)
    return {
        "min_ms": round(ordered[0], _ROUND_DIGITS),
        "p50_ms": round(_percentile(ordered, _PERCENTILE_P50), _ROUND_DIGITS),
        "p95_ms": round(_percentile(ordered, _PERCENTILE_P95), _ROUND_DIGITS),
        "max_ms": round(ordered[-1], _ROUND_DIGITS),
        "mean_ms": round(sum(ordered) / len(ordered), _ROUND_DIGITS),
        "samples": [round(float(val), _ROUND_DIGITS) for val in samples_ms],
    }


def _measure_ms(fn: Any) -> tuple[float, Any]:
    t0 = time.perf_counter()
    result = fn()
    return (time.perf_counter() - t0) * _MS_PER_SEC, result


def _validate_counts(*, iterations: int, warmup: int) -> None:
    if isinstance(iterations, bool) or iterations < _MIN_ITERATIONS:
        msg = f"--iterations must be an integer >= {_MIN_ITERATIONS}; got {iterations!r}"
        raise ValueError(msg)
    if isinstance(warmup, bool) or warmup < _MIN_WARMUP:
        msg = f"--warmup must be an integer >= {_MIN_WARMUP}; got {warmup!r}"
        raise ValueError(msg)


def bench_pack(
    target: str,
    *,
    iterations: int = DEFAULT_ITERATIONS,
    warmup: int = DEFAULT_WARMUP,
    trust_store_path: str | Path | None = None,
    trust_store_dir: str | Path | None = None,
    revocation_log_path: str | Path | None = None,
    registry_roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Profile cold load, warm load, PQC verification, and dry-run plan latency for *target*."""
    _validate_counts(iterations=iterations, warmup=warmup)
    revoked_key_ids, revoked_digests = _load_explicit_revocations(revocation_log_path, trust_store_path)

    def _do_cold_load() -> tuple[PackRegistry, Path, DagManifest, list[dict[str, Any]]]:
        reg = build_registry(registry_roots, trust_store_dir=trust_store_dir)
        path, manifest, ordered = _load_and_validate_manifest(target, reg)
        return reg, path, manifest, ordered

    cold_elapsed, (warm_registry, pack_path, manifest, ordered_steps) = _measure_ms(_do_cold_load)
    for _ in range(warmup):
        _load_and_validate_manifest(target, warm_registry)

    warm_samples = [_measure_ms(lambda: _load_and_validate_manifest(target, warm_registry))[0] for _ in range(iterations)]

    def _do_pqc_verify() -> dict[str, Any]:
        trust = evaluate_pack_trust(pack_path, registry=warm_registry, trust_store_path=trust_store_path)
        return _apply_explicit_revocations(trust, registry=warm_registry, revoked_key_ids=revoked_key_ids, revoked_digests=revoked_digests)

    pqc_samples: list[float] = []
    trust_summary: dict[str, Any] = {}
    for _ in range(iterations):
        elapsed, trust_summary = _measure_ms(_do_pqc_verify)
        pqc_samples.append(elapsed)

    merged_raw = resolve_raw_metadata(pack_path, warm_registry)
    plan_manifest = manifest.to_dict()
    for field in ("uri", "description", "input_schema", "output_schema", "abilities", "effect_row", "effects"):
        if field in merged_raw and merged_raw[field] is not None:
            plan_manifest[field] = merged_raw[field]
    if target.startswith("depot://") and not plan_manifest.get("uri"):
        plan_manifest["uri"] = target.split("#", 1)[0]

    plan_samples = [
        _measure_ms(lambda: build_dry_run_plan(plan_manifest, ordered_steps, trust_summary=trust_summary, source_path=str(pack_path)))[0]
        for _ in range(iterations)
    ]
    phases = {
        "cold_load": compute_phase_stats([cold_elapsed]),
        "warm_load": compute_phase_stats(warm_samples),
        "pqc_verify": compute_phase_stats(pqc_samples),
        "dry_run_plan": compute_phase_stats(plan_samples),
    }
    return {
        "schema_version": BENCH_SCHEMA_VERSION,
        "benchmarked_utc": utc_now_iso(),
        "pack": {
            "target": target,
            "uri": plan_manifest.get("uri") or "",
            "name": manifest.name,
            "version": manifest.version,
            "source_path": str(pack_path),
            "step_count": len(ordered_steps),
            "sha384": str(trust_summary.get("payload_sha384", "")),
        },
        "trust": trust_summary,
        "config": {"iterations": iterations, "warmup": warmup},
        "phases": phases,
        "total_mean_ms": round(sum(float(stats["mean_ms"]) for stats in phases.values()), _ROUND_DIGITS),
    }


def format_bench_report(report: Mapping[str, Any]) -> str:
    """Format a structured benchmark receipt as a plain-English latency summary."""
    pack, trust, config, phases = report["pack"], report["trust"], report["config"], report["phases"]
    digest = str(pack.get("sha384", ""))
    short_digest = f"{digest[:16]}..." if len(digest) > 16 else digest
    lines = [
        f"Smartscript-Depot Pack Latency Profile ({report['schema_version']})",
        f"Benchmarked: {report['benchmarked_utc']}",
        f"Pack: {pack['name']} v{pack['version']} ({pack['source_path']})",
        f"SHA-384: {short_digest} | Steps: {pack['step_count']}",
        f"Trust: {trust['status']} (revoked={trust['revoked']}, key_id={trust.get('key_id') or 'none'})",
        f"Config: iterations={config['iterations']}, warmup={config['warmup']}",
        "",
        f"{'Phase':<16} {'min_ms':>10} {'p50_ms':>10} {'p95_ms':>10} {'max_ms':>10} {'mean_ms':>10}",
        "-" * 71,
        *(
            f"{name:<16} {s['min_ms']:>10.4f} {s['p50_ms']:>10.4f} {s['p95_ms']:>10.4f} {s['max_ms']:>10.4f} {s['mean_ms']:>10.4f}"
            for name in ("cold_load", "warm_load", "pqc_verify", "dry_run_plan")
            if (s := phases[name])
        ),
        "-" * 71,
        f"Total mean latency (sum of phase means): {report['total_mean_ms']:.4f} ms",
    ]
    return "\n".join(lines)


def _handle_bench(args: argparse.Namespace) -> int:
    as_json = bool(args.json)
    try:
        report = bench_pack(
            args.pack,
            iterations=args.iterations,
            warmup=args.warmup,
            trust_store_path=args.trust_store,
            trust_store_dir=args.trust_store_dir,
            revocation_log_path=args.revocation_log,
            registry_roots=args.registry_root,
        )
    except EntryPointAirlockError as exc:
        return emit_error("entry_point_airlock", str(exc), as_json=as_json)
    except PackNotFoundError as exc:
        return emit_error("pack_not_found", str(exc), as_json=as_json)
    except (PackTrustError, TrustStoreError, TransparencyLogError, CheckpointIntegrityError) as exc:
        return emit_error("trust_error", str(exc), as_json=as_json)
    except (DagValidationError, ValueError, FileNotFoundError, OSError) as exc:
        return emit_error("bench_error", str(exc), as_json=as_json)
    emit_json_or_text(report, as_json=as_json, plain_formatter=format_bench_report)
    return 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-bench",
    description="Live SmartScript pack cold/warm/PQC/dry-run latency profiler (pure Python stdlib).",
    handler=_handle_bench,
    subcommand="bench",
    args=(
        (("pack",), {"help": "Pack URI (depot://<ns>/<name> or depot://<name>) or filesystem manifest path."}),
        (("--iterations",), {"type": int, "default": DEFAULT_ITERATIONS, "help": "Number of measured iterations per phase (must be >= 1; default: %(default)s)."}),
        (("--warmup",), {"type": int, "default": DEFAULT_WARMUP, "help": "Number of unrecorded warmup loads before timing warm phases (must be >= 0; default: %(default)s)."}),
        (("--trust-store",), {"default": None, "help": "Optional trust_cli JSON trust store file (also loads sibling revocation log)."}),
        (("--trust-store-dir",), {"default": None, "help": "Optional directory containing pinned *.pk.json FIPS 205 public keys."}),
        (("--revocation-log",), {"default": None, "help": "Optional explicit SHA-384 revocation log JSON file."}),
    ),
    add_registry_root=True,
    add_json=True,
    json_help="Emit deterministic machine-readable JSON latency report.",
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone SmartScript pack latency profiler CLI."""
    return _handle_bench(build_cli_parser(_CLI_SPEC).parse_args(normalize_argv(argv, "bench")))


if __name__ == "__main__":
    raise SystemExit(main())
