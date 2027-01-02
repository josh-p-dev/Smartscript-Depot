"""Real on-disk cross-build reproducible pack tarball and zero-UTF-8-BOM crucible.

Pure Python 3.11+ stdlib module that executes an end-to-end filesystem
verification inside a temporary directory:
1. Build two independent on-disk pack trees with identical logical contents,
   reversed file-creation orders, and distinct mtimes (delta = 99_000_000 s).
2. Run ``verify_cross_build_reproducibility`` to prove bit-for-bit identical
   ``.tar.gz`` archives, matching SHA-384 digests, and zero UTF-8 BOM contamination.
3. Cross-verify ``build_a.tar.gz`` against ``tree_b`` via
   ``verify_reproducible_pack_tarball(..., reject_utf8_bom=True)``.
4. Inject a UTF-8 BOM into a nested file and prove fail-closed rejection on:
   - ``build_reproducible_pack_tarball(..., reject_utf8_bom=True)``
   - ``verify_cross_build_reproducibility(..., reject_utf8_bom=True)``
   - ``verify_tarball_zero_bom(...)`` against a BOM-contaminated tarball.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.packaging.reproducible_pack_builder import (
    UTF8_BOM,
    PackBuildError,
    build_reproducible_pack_tarball,
    verify_cross_build_reproducibility,
    verify_reproducible_pack_tarball,
    verify_tarball_zero_bom,
)

DO_ROUTER_MAX_LOC = 250
VERIFICATION_TIER = "live_verified_disk_crucible"

_DEFAULT_MTIME_A = 1_700_000_000
_DEFAULT_MTIME_B = 1_799_000_000


@dataclass(frozen=True)
class DiskReproduciblePackCrucibleReceipt:
    """Immutable receipt emitted by :func:`run_disk_reproducible_pack_crucible`."""

    passed: bool
    bit_identical: bool
    verification_tier: str
    build_a_sha384: str
    build_b_sha384: str
    archive_size_bytes: int
    file_count: int
    zero_bom_clean_verified: bool
    bom_injection_rejected: bool
    bom_tarball_rejected: bool
    bom_detected_paths: tuple[str, ...]
    mtime_delta_seconds: int
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain JSON-compatible dictionary."""
        return asdict(self)

    def to_json(self, *, indent: int | None = None) -> str:
        """Serialize receipt as canonical JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)


def _measure_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    if not router_path.is_file():
        return 0
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _build_pack_fixtures(pack_file_count: int) -> list[tuple[str, bytes]]:
    base_entries: list[tuple[str, bytes]] = [
        ("README.md", b"# Reproducible Pack Crucible Fixture\n"),
        (
            "manifest.json",
            json.dumps(
                {
                    "schema_version": "smartscript.v2.1",
                    "name": "crucible-repro-pack",
                    "version": "1.0.0",
                },
                sort_keys=True,
                indent=2,
            ).encode("utf-8")
            + b"\n",
        ),
        ("packs/core/alpha.json", b'{"id": "alpha", "gear": "S0"}\n'),
        ("packs/core/beta.json", b'{"id": "beta", "gear": "S1"}\n'),
        ("packs/ext/helper.py", b"def helper() -> int:\n    return 42\n"),
    ]
    idx = 0
    while len(base_entries) < pack_file_count:
        rel_path = f"packs/ext/module_{idx:02d}.py"
        payload = f"MODULE_INDEX = {idx}\n".encode()
        base_entries.append((rel_path, payload))
        idx += 1
    return sorted(base_entries[:pack_file_count], key=lambda item: item[0])


def _write_pack_tree(
    root: Path,
    entries: list[tuple[str, bytes]],
    *,
    mtime_seconds: int,
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for rel_posix, payload in entries:
        target = root / rel_posix
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
    for item in root.rglob("*"):
        os.utime(item, (mtime_seconds, mtime_seconds))


def _is_valid_sha384_hex(value: str) -> bool:
    return len(value) == 96 and all(ch in "0123456789abcdef" for ch in value)


def run_disk_reproducible_pack_crucible(
    *,
    pack_file_count: int = 8,
) -> DiskReproduciblePackCrucibleReceipt:
    """Execute the full on-disk cross-build reproducible pack & zero-BOM crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _measure_do_router_loc()
    mtime_delta_seconds = abs(_DEFAULT_MTIME_B - _DEFAULT_MTIME_A)

    if pack_file_count < 1:
        return DiskReproduciblePackCrucibleReceipt(
            passed=False,
            bit_identical=False,
            verification_tier=VERIFICATION_TIER,
            build_a_sha384="",
            build_b_sha384="",
            archive_size_bytes=0,
            file_count=0,
            zero_bom_clean_verified=False,
            bom_injection_rejected=False,
            bom_tarball_rejected=False,
            bom_detected_paths=(),
            mtime_delta_seconds=mtime_delta_seconds,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason=f"pack_file_count must be >= 1, got {pack_file_count}",
        )

    fixtures = _build_pack_fixtures(pack_file_count)
    bom_target_rel = fixtures[-1][0]

    with tempfile.TemporaryDirectory(prefix="ssdepot-repro-pack-crucible-") as tmp_root:
        root = Path(tmp_root)
        tree_a = root / "tree_a"
        tree_b = root / "tree_b"
        tree_bom = root / "tree_bom"
        out_dir = root / "out"
        bom_out_dir = root / "bom_out"

        _write_pack_tree(tree_a, fixtures, mtime_seconds=_DEFAULT_MTIME_A)
        _write_pack_tree(tree_b, list(reversed(fixtures)), mtime_seconds=_DEFAULT_MTIME_B)

        cross_receipt = verify_cross_build_reproducibility(
            tree_a,
            tree_b,
            out_dir,
            reject_utf8_bom=True,
        )

        cross_verify = verify_reproducible_pack_tarball(
            tree_b,
            out_dir / "build_a.tar.gz",
            expected_sha384=cross_receipt.build_a_sha384,
            reject_utf8_bom=True,
        )

        # Adversarial UTF-8 BOM injection phase
        bom_fixtures = [
            (rel_path, UTF8_BOM + payload if rel_path == bom_target_rel else payload)
            for rel_path, payload in fixtures
        ]
        _write_pack_tree(tree_bom, bom_fixtures, mtime_seconds=_DEFAULT_MTIME_A)

        build_rejected = False
        try:
            build_reproducible_pack_tarball(
                tree_bom,
                bom_out_dir / "should_fail.tar.gz",
                reject_utf8_bom=True,
            )
        except PackBuildError:
            build_rejected = True

        cross_bom_receipt = verify_cross_build_reproducibility(
            tree_a,
            tree_bom,
            bom_out_dir / "cross",
            reject_utf8_bom=True,
        )
        bom_injection_rejected = build_rejected and not cross_bom_receipt.ok

        bom_tarball_path = bom_out_dir / "contaminated.tar.gz"
        build_reproducible_pack_tarball(
            tree_bom,
            bom_tarball_path,
            reject_utf8_bom=False,
        )
        tarball_bom_receipt = verify_tarball_zero_bom(bom_tarball_path)
        bom_tarball_rejected = (
            not tarball_bom_receipt.ok and bom_target_rel in tarball_bom_receipt.bom_paths
        )

        router_ok = 0 < do_router_loc <= DO_ROUTER_MAX_LOC
        sha_valid = (
            _is_valid_sha384_hex(cross_receipt.build_a_sha384)
            and _is_valid_sha384_hex(cross_receipt.build_b_sha384)
            and hmac.compare_digest(
                cross_receipt.build_a_sha384,
                cross_receipt.build_b_sha384,
            )
        )

        failure_reasons: list[str] = []
        if not cross_receipt.ok:
            failure_reasons.append(
                f"cross-build verification failed: {'; '.join(cross_receipt.errors)}"
            )
        if not cross_receipt.bit_identical:
            failure_reasons.append("cross-build archives were not bit-for-bit identical")
        if not sha_valid:
            failure_reasons.append("cross-build SHA-384 digests invalid or mismatched")
        if not cross_verify.ok:
            failure_reasons.append(
                f"cross-verify against tree_b failed: {'; '.join(cross_verify.errors)}"
            )
        if not cross_receipt.zero_bom_verified:
            failure_reasons.append("clean cross-build tarballs failed zero-BOM verification")
        if not bom_injection_rejected:
            failure_reasons.append("UTF-8 BOM injection was not rejected fail-closed during build")
        if not bom_tarball_rejected:
            failure_reasons.append("BOM-contaminated tarball was not rejected by zero-BOM scanner")
        if not router_ok:
            failure_reasons.append(
                f"do_router.py LOC invariant violated: {do_router_loc} (expected 1..{DO_ROUTER_MAX_LOC})"
            )

        passed = not failure_reasons
        return DiskReproduciblePackCrucibleReceipt(
            passed=passed,
            bit_identical=cross_receipt.bit_identical,
            verification_tier=VERIFICATION_TIER,
            build_a_sha384=cross_receipt.build_a_sha384,
            build_b_sha384=cross_receipt.build_b_sha384,
            archive_size_bytes=cross_receipt.archive_size_bytes,
            file_count=cross_receipt.file_count,
            zero_bom_clean_verified=cross_receipt.zero_bom_verified,
            bom_injection_rejected=bom_injection_rejected,
            bom_tarball_rejected=bom_tarball_rejected,
            bom_detected_paths=tarball_bom_receipt.bom_paths,
            mtime_delta_seconds=mtime_delta_seconds,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint emitting the reproducible pack crucible JSON receipt."""
    parser = argparse.ArgumentParser(
        description="Run the real on-disk cross-build reproducible pack & zero-BOM crucible.",
    )
    parser.add_argument("--pack-file-count", type=int, default=8)
    parser.add_argument("--indent", type=int, default=2)
    args = parser.parse_args(argv)

    receipt = run_disk_reproducible_pack_crucible(pack_file_count=args.pack_file_count)
    sys.stdout.write(receipt.to_json(indent=args.indent) + "\n")
    return 0 if receipt.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
