#!/usr/bin/env python3
"""Executable CLI benchmark harness for SmartScript Depot v0.3.0 Federation & Macaroons.

Measures real wall-clock microsecond timings with ``time.perf_counter()`` across:
1. Macaroon mint + 4-hop offline attenuation + serialize/deserialize + verify.
2. Bundle build + HMAC sign + verify + lockfile verification.
3. End-to-end ``PackAdmissionGate.admit_pack`` + receipt integrity verification.

Emits a deterministic JSON receipt (``schema_version: "ssdepot_federation_macaroons_bench.v1"``).

Usage:
    python benchmarks/bench_federation_macaroons.py [--iterations 1000] [--out <file>]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

# Ensure src/ is importable when invoked directly from repo root without editable install.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.federation.admission import PackAdmissionGate  # noqa: E402
from smartscript_depot.federation.bundles import (  # noqa: E402
    LockfileManager,
    build_pack_bundle,
    sign_bundle,
    verify_bundle,
)
from smartscript_depot.federation.macaroons import (  # noqa: E402
    CapabilityMacaroon,
    MacaroonExecutionContext,
    mint_macaroon,
    verify_macaroon,
)

SCHEMA_VERSION = "ssdepot_federation_macaroons_bench.v1"
_PACKS_ROOT = _SRC_DIR / "smartscript_depot" / "packs"
_ADMISSION_PACK_NAME = "pack-admission.smartscript.json"
_FIXED_UTC = "2026-01-15T00:00:00Z"
_EXPIRES_UTC = "2099-01-01T00:00:00Z"
_BUNDLE_ID = "bench-federation-bundle-v1"
_SIGNER_ID = "bench-signer"
_MACAROON_ID = "bench-macaroon-root-001"
_MACAROON_LOCATION = "depot://bench"


def _derive_material(label: bytes) -> bytes:
    """Derive deterministic HMAC byte material for benchmarking without literal secrets."""
    return hashlib.sha256(label).digest()


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Compute percentile via linear interpolation on a non-empty sorted list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (len(sorted_values) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac


def _round_us(value: float) -> float:
    return round(value, 2)


def _summarize_samples(samples_us: list[float], total_s: float) -> dict[str, Any]:
    ordered = sorted(samples_us)
    p50 = _percentile(ordered, 50.0)
    p95 = _percentile(ordered, 95.0)
    p99 = _percentile(ordered, 99.0)
    mean = (sum(ordered) / len(ordered)) if ordered else 0.0
    ops_per_sec = (len(ordered) / total_s) if total_s > 0 else 0.0
    return {
        "count": len(ordered),
        "p50_us": _round_us(p50),
        "p95_us": _round_us(p95),
        "p99_us": _round_us(p99),
        "mean_us": _round_us(mean),
        "ops_per_sec": round(ops_per_sec, 2),
    }


def _load_admission_manifest() -> dict[str, Any]:
    matches = sorted(_PACKS_ROOT.rglob(_ADMISSION_PACK_NAME))
    if not matches:
        msg = f"Missing fixture: {_ADMISSION_PACK_NAME}"
        raise FileNotFoundError(msg)
    loaded = json.loads(matches[0].read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        msg = f"Invalid manifest object: {matches[0].name}"
        raise ValueError(msg)  # noqa: TRY004
    return loaded


def _mint_four_hop_macaroon(
    root_material: bytes,
    uri_prefix: str,
    allowed_effects: tuple[str, ...],
) -> CapabilityMacaroon:
    token = mint_macaroon(
        root_key=root_material,
        identifier=_MACAROON_ID,
        location=_MACAROON_LOCATION,
    )
    return (
        token.add_uri_prefix(uri_prefix, caveat_id="hop1_uri")
        .add_allowed_effects(allowed_effects, caveat_id="hop2_effects")
        .add_max_cost_usd(1.0, caveat_id="hop3_cost")
        .add_expires_utc(_EXPIRES_UTC, caveat_id="hop4_expiry")
    )


def _bench_macaroon_flow(iterations: int, root_material: bytes) -> dict[str, Any]:
    """Benchmark mint + 4-hop offline attenuation + serialize/deserialize + verify."""
    uri_prefix = "depot://bench/packs/"
    effects = ("read_only", "net")
    ctx = MacaroonExecutionContext(
        pack_uri="depot://bench/packs/sample",
        cost_usd=0.05,
        effects=("read_only",),
        depth=1,
        now_utc=_FIXED_UTC,
    )

    def _run_once() -> bool:
        attenuated = _mint_four_hop_macaroon(root_material, uri_prefix, effects)
        wire = attenuated.serialize()
        restored = CapabilityMacaroon.deserialize(wire)
        result = verify_macaroon(restored, root_key=root_material, context=ctx)
        return result.valid

    # Warmup
    _ = _run_once()

    samples_us: list[float] = []
    valid_count = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        ok = _run_once()
        t1 = time.perf_counter()
        samples_us.append((t1 - t0) * 1_000_000.0)
        if ok:
            valid_count += 1

    total_s = sum(samples_us) / 1_000_000.0
    summary = _summarize_samples(samples_us, total_s)
    summary["valid_count"] = valid_count
    return summary


def _bench_bundle_flow(
    iterations: int,
    manifest: dict[str, Any],
    signing_material: bytes,
) -> dict[str, Any]:
    """Benchmark build + sign + verify bundle + lockfile verify."""
    trusted_signers = {_SIGNER_ID: signing_material}
    reference = sign_bundle(
        build_pack_bundle([manifest], bundle_id=_BUNDLE_ID, created_utc=_FIXED_UTC),
        signing_key=signing_material,
        signer_id=_SIGNER_ID,
    )
    lockfile = LockfileManager.generate([reference], generated_utc=_FIXED_UTC)

    def _run_once() -> bool:
        draft = build_pack_bundle([manifest], bundle_id=_BUNDLE_ID, created_utc=_FIXED_UTC)
        signed = sign_bundle(draft, signing_key=signing_material, signer_id=_SIGNER_ID)
        bundle_res = verify_bundle(signed, trusted_signers=trusted_signers)
        lock_res = LockfileManager.verify_bundle_against_lockfile(signed, lockfile)
        return bundle_res.valid and lock_res.valid

    # Warmup
    _ = _run_once()

    samples_us: list[float] = []
    valid_count = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        ok = _run_once()
        t1 = time.perf_counter()
        samples_us.append((t1 - t0) * 1_000_000.0)
        if ok:
            valid_count += 1

    total_s = sum(samples_us) / 1_000_000.0
    summary = _summarize_samples(samples_us, total_s)
    summary["valid_count"] = valid_count
    return summary


def _bench_admission_flow(iterations: int, manifest: dict[str, Any]) -> dict[str, Any]:
    """Benchmark full PackAdmissionGate.admit_pack + receipt integrity verification."""
    root_material = _derive_material(b"ssdepot-bench-macaroon-root")
    signing_material = _derive_material(b"ssdepot-bench-bundle-signer")
    receipt_material = _derive_material(b"ssdepot-bench-receipt-hmac")

    signed_bundle = sign_bundle(
        build_pack_bundle([manifest], bundle_id=_BUNDLE_ID, created_utc=_FIXED_UTC),
        signing_key=signing_material,
        signer_id=_SIGNER_ID,
    )
    entry = signed_bundle.entries[0]
    lockfile = LockfileManager.generate([signed_bundle], generated_utc=_FIXED_UTC)
    macaroon = _mint_four_hop_macaroon(
        root_material,
        entry.pack_uri,
        entry.effect_row,
    ).add_max_depth(32, caveat_id="hop5_depth")
    wire_macaroon = macaroon.serialize()

    gate = PackAdmissionGate(
        macaroon_root_key=root_material,
        trusted_signers={_SIGNER_ID: signing_material},
        lockfile=lockfile,
        require_lockfile=True,
        receipt_hmac_key=receipt_material,
    )

    def _run_once() -> tuple[bool, bool]:
        receipt = gate.admit_pack(
            bundle=signed_bundle,
            pack_uri=entry.pack_uri,
            macaroon=wire_macaroon,
            now_utc=_FIXED_UTC,
            issued_at_utc=_FIXED_UTC,
        )
        integrity_ok = receipt.verify_integrity(receipt_hmac_key=receipt_material)
        return receipt.admitted, integrity_ok

    # Warmup
    _ = _run_once()

    samples_us: list[float] = []
    admitted_count = 0
    integrity_ok_count = 0
    for _ in range(iterations):
        t0 = time.perf_counter()
        admitted, integrity_ok = _run_once()
        t1 = time.perf_counter()
        samples_us.append((t1 - t0) * 1_000_000.0)
        if admitted:
            admitted_count += 1
        if integrity_ok:
            integrity_ok_count += 1

    total_s = sum(samples_us) / 1_000_000.0
    summary = _summarize_samples(samples_us, total_s)
    summary["admitted_count"] = admitted_count
    summary["integrity_ok_count"] = integrity_ok_count
    return summary


def run_benchmarks(iterations: int = 1000) -> dict[str, Any]:
    """Execute the v0.3.0 federation & macaroons benchmark suite."""
    count = int(iterations)
    if count < 1:
        msg = f"iterations must be >= 1, got {count}"
        raise ValueError(msg)

    root_material = _derive_material(b"ssdepot-bench-macaroon-root")
    signing_material = _derive_material(b"ssdepot-bench-bundle-signer")
    manifest = _load_admission_manifest()

    macaroon_summary = _bench_macaroon_flow(count, root_material)
    bundle_summary = _bench_bundle_flow(count, manifest, signing_material)
    admission_summary = _bench_admission_flow(count, manifest)

    return {
        "schema_version": SCHEMA_VERSION,
        "iterations": count,
        "benchmarks": {
            "macaroon_mint_attenuate_verify": macaroon_summary,
            "bundle_sign_verify_lockfile": bundle_summary,
            "admission_gate_end_to_end": admission_summary,
        },
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SmartScript Depot v0.3.0 Federation & Macaroons benchmark suite."
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=1000,
        help="Number of iterations per benchmark suite (default: 1000).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional output file path to write the JSON receipt.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    receipt = run_benchmarks(iterations=args.iterations)
    rendered = json.dumps(receipt, indent=2, sort_keys=False)

    if args.out is not None:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
