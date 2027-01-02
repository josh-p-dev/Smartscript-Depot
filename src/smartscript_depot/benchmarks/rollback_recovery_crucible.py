"""Real on-disk atomic lockfile rollback and crash-recovery crucible.

Pure Python 3.11+ stdlib module that executes an end-to-end filesystem
lifecycle inside a temporary directory:
1. Write pinned pack blobs and a canonical ``depot.lock.v1`` lockfile.
2. Capture and atomically persist a SHA-384-sealed rollback snapshot.
3. Simulate a mid-write upgrade crash (corrupted lockfile + stray temp files).
4. Recover atomically via ``recover_interrupted_upgrade`` and verify exact
   SHA-384 lockfile parity, pinned blob integrity, and zero stray temp files.
5. Verify fail-closed rejection on both tampered snapshot and tampered blob.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sys
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.registry.pack_rollback_manager import (
    LOCKFILE_SCHEMA_VERSION,
    PACK_DIGEST_MISMATCH,
    SNAPSHOT_DIGEST_MISMATCH,
    capture_rollback_snapshot,
    persist_rollback_snapshot,
    recover_interrupted_upgrade,
)

DO_ROUTER_MAX_LOC = 250
VERIFICATION_TIER = "live_verified_disk_crucible"

_DEFAULT_PACK_BLOBS: dict[str, bytes] = {
    "pack-alpha": b"smartscript-depot-crucible-alpha-v1-blob",
    "pack-beta": b"smartscript-depot-crucible-beta-v1-blob",
    "pack-gamma": b"smartscript-depot-crucible-gamma-v1-blob",
}


@dataclass(frozen=True)
class RollbackRecoveryCrucibleReceipt:
    """Immutable receipt emitted by :func:`run_rollback_recovery_crucible`."""

    passed: bool
    recovered: bool
    verification_tier: str
    stray_temp_files: int
    prior_lockfile_sha384: str
    restored_lockfile_sha384: str
    sha384_exact_match: bool
    verified_pack_count: int
    tampered_snapshot_rejected: bool
    tampered_blob_rejected: bool
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a plain JSON-compatible dictionary."""
        return asdict(self)

    def to_json(self, *, indent: int | None = None) -> str:
        """Serialize receipt as canonical JSON."""
        return json.dumps(self.to_dict(), sort_keys=True, indent=indent)


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _count_tmp_files(*directories: Path) -> int:
    count = 0
    for directory in directories:
        if directory.is_dir():
            count += sum(
                1 for entry in directory.iterdir() if entry.is_file() and entry.name.endswith(".tmp")
            )
    return count


def _measure_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    if not router_path.is_file():
        return 0
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _build_canonical_lockfile(pack_blobs: dict[str, bytes]) -> dict[str, Any]:
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "entries": {
            pack_id: {
                "version": "1.0.0",
                "sha384": _sha384_hex(blob),
            }
            for pack_id, blob in sorted(pack_blobs.items())
        },
    }


def _verify_tampered_snapshot_rejected(
    base_dir: Path,
    snapshot_path: Path,
    blob_dir: Path,
) -> tuple[bool, int]:
    tampered_dir = base_dir / "adversarial_snapshot"
    tampered_dir.mkdir(parents=True, exist_ok=True)
    sentinel_lockfile = tampered_dir / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"keep-untouched-snapshot"}'
    sentinel_lockfile.write_bytes(sentinel_bytes)

    raw_snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    original_digest = str(raw_snapshot["snapshot_digest"])
    flipped_char = "0" if original_digest[0] != "0" else "1"
    raw_snapshot["snapshot_digest"] = flipped_char + original_digest[1:]

    tampered_snapshot_path = tampered_dir / "tampered.rollback.json"
    tampered_snapshot_path.write_text(
        json.dumps(raw_snapshot, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )

    receipt = recover_interrupted_upgrade(
        tampered_snapshot_path,
        sentinel_lockfile,
        blob_dir,
    )
    rejected = (
        receipt.rolled_back is False
        and receipt.error_code == SNAPSHOT_DIGEST_MISMATCH
        and sentinel_lockfile.read_bytes() == sentinel_bytes
    )
    return rejected, _count_tmp_files(tampered_dir)


def _verify_tampered_blob_rejected(
    base_dir: Path,
    snapshot_path: Path,
    pack_blobs: dict[str, bytes],
) -> tuple[bool, int]:
    tampered_dir = base_dir / "adversarial_blob"
    tampered_blobs_dir = tampered_dir / "blobs"
    tampered_blobs_dir.mkdir(parents=True, exist_ok=True)

    sentinel_lockfile = tampered_dir / "depot.lock.json"
    sentinel_bytes = b'{"sentinel":"keep-untouched-blob"}'
    sentinel_lockfile.write_bytes(sentinel_bytes)

    for idx, (pack_id, blob) in enumerate(sorted(pack_blobs.items())):
        if idx == 0:
            mutated = bytes([blob[0] ^ 0xFF]) + blob[1:]
            (tampered_blobs_dir / f"{pack_id}.pack").write_bytes(mutated)
        else:
            (tampered_blobs_dir / f"{pack_id}.pack").write_bytes(blob)

    receipt = recover_interrupted_upgrade(
        snapshot_path,
        sentinel_lockfile,
        tampered_blobs_dir,
    )
    rejected = (
        receipt.rolled_back is False
        and receipt.error_code == PACK_DIGEST_MISMATCH
        and sentinel_lockfile.read_bytes() == sentinel_bytes
    )
    return rejected, _count_tmp_files(tampered_dir, tampered_blobs_dir)


def run_rollback_recovery_crucible(
    *,
    corruption_mode: str = "truncated_json",
    pack_blobs: dict[str, bytes] | None = None,
) -> RollbackRecoveryCrucibleReceipt:
    """Execute the full on-disk lockfile rollback and crash-recovery crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _measure_do_router_loc()
    blobs = dict(_DEFAULT_PACK_BLOBS if pack_blobs is None else pack_blobs)

    if corruption_mode not in {"truncated_json", "wrong_schema_version"}:
        return RollbackRecoveryCrucibleReceipt(
            passed=False,
            recovered=False,
            verification_tier=VERIFICATION_TIER,
            stray_temp_files=0,
            prior_lockfile_sha384="",
            restored_lockfile_sha384="",
            sha384_exact_match=False,
            verified_pack_count=0,
            tampered_snapshot_rejected=False,
            tampered_blob_rejected=False,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason=f"Unsupported corruption_mode: {corruption_mode!r}",
        )

    with tempfile.TemporaryDirectory(prefix="ssdepot-rollback-crucible-") as tmp_root:
        root = Path(tmp_root)
        blob_dir = root / "blobs"
        snapshots_dir = root / "snapshots"
        blob_dir.mkdir(parents=True, exist_ok=True)
        snapshots_dir.mkdir(parents=True, exist_ok=True)

        # 1. Baseline setup
        prior_blob_digests: dict[str, str] = {}
        for pack_id, payload in sorted(blobs.items()):
            (blob_dir / f"{pack_id}.pack").write_bytes(payload)
            prior_blob_digests[pack_id] = _sha384_hex(payload)

        canonical_lockfile = _build_canonical_lockfile(blobs)
        prior_lockfile_bytes = _canonical_json_bytes(canonical_lockfile)
        prior_lockfile_sha384 = _sha384_hex(prior_lockfile_bytes)

        active_lockfile = root / "depot.lock.json"
        active_lockfile.write_bytes(prior_lockfile_bytes)

        # 2. Snapshot capture & atomic persistence
        snapshot = capture_rollback_snapshot(
            active_lockfile,
            snapshot_id="crucible-pre-upgrade-v1",
            created_at=timestamp_utc,
        )
        snapshot_path = persist_rollback_snapshot(
            snapshot,
            snapshots_dir / "pre_upgrade.rollback.json",
        )

        # 3. Simulated mid-write upgrade crash / corruption + stray temp files
        if corruption_mode == "truncated_json":
            active_lockfile.write_bytes(b'{"schema_version":"depot.lock.v1","ent')
        else:
            wrong_lockfile = {
                "schema_version": "depot.lock.v0-corrupted",
                "entries": {"pack-alpha": {"version": "9.9.9", "sha384": "0" * 96}},
            }
            active_lockfile.write_bytes(_canonical_json_bytes(wrong_lockfile))

        (root / ".rollback-lock-interrupted.tmp").write_bytes(b"partial-rollback-bytes")
        (root / ".upgrade-lock-interrupted.tmp").write_bytes(b"partial-upgrade-bytes")

        # 4. Atomic rollback recovery
        recovery_receipt = recover_interrupted_upgrade(
            snapshot_path,
            active_lockfile,
            blob_dir,
            cleanup_temp_files=True,
        )
        restored_bytes = active_lockfile.read_bytes()
        restored_lockfile_sha384 = _sha384_hex(restored_bytes)
        sha384_exact_match = hmac.compare_digest(
            prior_lockfile_sha384,
            restored_lockfile_sha384,
        )

        parsed_ok = False
        try:
            parsed_lockfile = json.loads(restored_bytes.decode("utf-8"))
            parsed_ok = parsed_lockfile == canonical_lockfile
        except (UnicodeDecodeError, json.JSONDecodeError):
            parsed_ok = False

        blobs_intact = all(
            hmac.compare_digest(
                _sha384_hex((blob_dir / f"{pack_id}.pack").read_bytes()),
                expected_digest,
            )
            for pack_id, expected_digest in prior_blob_digests.items()
        )
        stray_after_recovery = _count_tmp_files(root, snapshots_dir)

        # 5. Adversarial tampered-snapshot fail-closed check
        tampered_snapshot_rejected, stray_after_snap = _verify_tampered_snapshot_rejected(
            root,
            snapshot_path,
            blob_dir,
        )

        # 6. Adversarial tampered-blob fail-closed check
        tampered_blob_rejected, stray_after_blob = _verify_tampered_blob_rejected(
            root,
            snapshot_path,
            blobs,
        )

        total_stray = stray_after_recovery + stray_after_snap + stray_after_blob
        router_ok = 0 < do_router_loc <= DO_ROUTER_MAX_LOC

        failure_reasons: list[str] = []
        if not recovery_receipt.rolled_back:
            failure_reasons.append(
                f"recovery failed: {recovery_receipt.error_code}: {recovery_receipt.reason}"
            )
        if not parsed_ok:
            failure_reasons.append("restored lockfile failed JSON parity check")
        if not sha384_exact_match:
            failure_reasons.append("restored lockfile SHA-384 did not match prior lockfile")
        if not blobs_intact:
            failure_reasons.append("pinned pack blob SHA-384 verification failed after recovery")
        if total_stray != 0:
            failure_reasons.append(f"stray temp files remained: {total_stray}")
        if not tampered_snapshot_rejected:
            failure_reasons.append("tampered snapshot was not rejected fail-closed")
        if not tampered_blob_rejected:
            failure_reasons.append("tampered blob was not rejected fail-closed")
        if not router_ok:
            failure_reasons.append(
                f"do_router.py LOC invariant violated: {do_router_loc} (expected 1..{DO_ROUTER_MAX_LOC})"
            )

        passed = not failure_reasons
        return RollbackRecoveryCrucibleReceipt(
            passed=passed,
            recovered=recovery_receipt.rolled_back and parsed_ok and blobs_intact,
            verification_tier=VERIFICATION_TIER,
            stray_temp_files=total_stray,
            prior_lockfile_sha384=prior_lockfile_sha384,
            restored_lockfile_sha384=restored_lockfile_sha384,
            sha384_exact_match=sha384_exact_match,
            verified_pack_count=len(recovery_receipt.verified_pack_ids),
            tampered_snapshot_rejected=tampered_snapshot_rejected,
            tampered_blob_rejected=tampered_blob_rejected,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint emitting the rollback recovery crucible JSON receipt."""
    parser = argparse.ArgumentParser(
        description="Run the real on-disk atomic lockfile rollback & crash-recovery crucible.",
    )
    parser.add_argument(
        "--corruption-mode",
        choices=("truncated_json", "wrong_schema_version"),
        default="truncated_json",
    )
    parser.add_argument("--indent", type=int, default=2)
    args = parser.parse_args(argv)

    receipt = run_rollback_recovery_crucible(corruption_mode=args.corruption_mode)
    sys.stdout.write(receipt.to_json(indent=args.indent) + "\n")
    return 0 if receipt.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
