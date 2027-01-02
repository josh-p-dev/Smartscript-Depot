"""Real on-disk SHA-384 checkpoint and loopback-HTTP split-view detection crucible.

Spins up two ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer``
witnesses and verifies:
1. Honest witness serving an append-only extended checkpoint and valid
   consistency proof passes verification.
2. Split-view witness serving a rewritten history (equivocating root at
   larger tree size) fails closed with explicit split-view detection diagnostics.
3. Corrupted on-disk SHA-384 checkpoint fails closed on load.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import http.server
import json
import tempfile
import threading
import urllib.parse
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    RevocationTransparencyLog,
    SplitViewDetectedError,
    load_checkpoint_from_disk,
    save_checkpoint_to_disk,
    verify_witness_against_checkpoint,
)

VERIFICATION_TIER = "live_verified_disk_and_http"
_FIXED_TIMESTAMP_UTC = "2027-01-01T00:00:00+00:00"
_REGISTRY_ID = "crucible-revocation-registry"


@dataclass(frozen=True)
class LoopbackTransparencyLogCrucibleReceipt:
    """Immutable receipt from a live disk + loopback HTTP transparency log crucible run."""

    passed: bool
    verification_tier: str
    honest_witness_port: int
    split_view_witness_port: int
    honest_verified: bool
    split_view_detected: bool
    corrupt_checkpoint_rejected: bool
    do_router_loc: int
    timestamp_utc: str
    local_tree_size: int = 0
    extended_tree_size: int = 0
    local_root_sha384: str = ""
    honest_remote_root_sha384: str = ""
    split_view_remote_root_sha384: str = ""
    split_view_diagnostic: str = ""
    corrupt_checkpoint_diagnostic: str = ""
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "honest_witness_port": self.honest_witness_port,
            "split_view_witness_port": self.split_view_witness_port,
            "honest_verified": self.honest_verified,
            "split_view_detected": self.split_view_detected,
            "corrupt_checkpoint_rejected": self.corrupt_checkpoint_rejected,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "local_tree_size": self.local_tree_size,
            "extended_tree_size": self.extended_tree_size,
            "local_root_sha384": self.local_root_sha384,
            "honest_remote_root_sha384": self.honest_remote_root_sha384,
            "split_view_remote_root_sha384": self.split_view_remote_root_sha384,
            "split_view_diagnostic": self.split_view_diagnostic,
            "corrupt_checkpoint_diagnostic": self.corrupt_checkpoint_diagnostic,
            "failure_reason": self.failure_reason,
        }


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _make_entry(index: int, *, key_tag: str = "prod") -> dict[str, Any]:
    return {
        "entry_id": f"rev-{index:04d}",
        "key_id": f"{key_tag}-key-{index:04d}",
        "reason": "compromised" if index % 2 == 0 else "rotated",
        "revoked_utc": _FIXED_TIMESTAMP_UTC,
    }


def _make_witness_handler(
    log: RevocationTransparencyLog,
    *,
    checkpoint_id: str,
) -> type[http.server.BaseHTTPRequestHandler]:
    class _WitnessHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/checkpoint":
                self.send_response(404)
                self.end_headers()
                return
            query = urllib.parse.parse_qs(parsed.query)
            raw_old_size = query.get("old_size", ["0"])[0]
            try:
                old_size = int(raw_old_size)
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return
            if old_size < 0 or old_size > log.tree_size:
                self.send_response(400)
                self.end_headers()
                return

            checkpoint = log.checkpoint(
                timestamp_utc=_FIXED_TIMESTAMP_UTC,
                checkpoint_id=checkpoint_id,
            )
            proof = log.consistency_proof(old_size)
            body = json.dumps(
                {
                    "checkpoint": checkpoint.to_dict(),
                    "consistency_proof": proof.to_dict(),
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _WitnessHandler


def run_loopback_transparency_log_crucible(
    *,
    timeout_s: float = 10.0,
) -> LoopbackTransparencyLogCrucibleReceipt:
    """Execute the live disk checkpoint + dual loopback-HTTP witness crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()

    initial_entries = [_make_entry(i) for i in range(4)]
    extended_entries = [_make_entry(i) for i in range(7)]
    split_view_entries = [_make_entry(i) for i in range(7)]
    split_view_entries[1] = _make_entry(1, key_tag="equivocated")

    local_log = RevocationTransparencyLog(registry_id=_REGISTRY_ID, leaves=initial_entries)
    honest_log = RevocationTransparencyLog(registry_id=_REGISTRY_ID, leaves=extended_entries)
    split_view_log = RevocationTransparencyLog(registry_id=_REGISTRY_ID, leaves=split_view_entries)

    local_checkpoint = local_log.checkpoint(
        timestamp_utc=_FIXED_TIMESTAMP_UTC,
        checkpoint_id="local-cp-v1",
    )

    with tempfile.TemporaryDirectory(prefix="loopback_tlog_crucible_") as tmp_str:
        tmp_root = Path(tmp_str)
        checkpoint_path = tmp_root / "checkpoint.json"
        save_checkpoint_to_disk(local_checkpoint, checkpoint_path)
        loaded_checkpoint = load_checkpoint_from_disk(checkpoint_path)

        corrupt_path = tmp_root / "checkpoint_corrupt.json"
        corrupt_data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        corrupt_data["checkpoint"]["tree_size"] = 99
        corrupt_path.write_text(json.dumps(corrupt_data), encoding="utf-8")

        honest_server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            _make_witness_handler(honest_log, checkpoint_id="honest-cp-v2"),
        )
        honest_server.timeout = 5.0
        honest_server.daemon_threads = True
        split_server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            _make_witness_handler(split_view_log, checkpoint_id="split-cp-v2"),
        )
        split_server.timeout = 5.0
        split_server.daemon_threads = True
        honest_port = int(honest_server.server_address[1])
        split_port = int(split_server.server_address[1])

        honest_thread = threading.Thread(
            target=honest_server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        split_thread = threading.Thread(
            target=split_server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )
        honest_thread.start()
        split_thread.start()

        honest_verified = False
        split_view_detected = False
        corrupt_checkpoint_rejected = False
        honest_remote_root_sha384 = ""
        split_view_remote_root_sha384 = split_view_log.root_hash
        split_view_diagnostic = ""
        corrupt_checkpoint_diagnostic = ""
        failure_reasons: list[str] = []

        try:
            # 1. Honest witness serving append-only extended checkpoint + valid proof
            honest_result = verify_witness_against_checkpoint(
                loaded_checkpoint,
                f"http://127.0.0.1:{honest_port}/checkpoint",
                timeout_s=timeout_s,
                allow_loopback_only=True,
                raise_on_split_view=True,
            )
            honest_remote_root_sha384 = honest_result.remote_root_hash
            honest_verified = (
                honest_result.consistent
                and not honest_result.split_view_detected
                and honest_result.remote_tree_size == honest_log.tree_size
            )
            if not honest_verified:
                failure_reasons.append("honest_witness_not_verified")

            # 2. Split-view witness serving rewritten history must fail closed
            try:
                verify_witness_against_checkpoint(
                    loaded_checkpoint,
                    f"http://127.0.0.1:{split_port}/checkpoint",
                    timeout_s=timeout_s,
                    allow_loopback_only=True,
                    raise_on_split_view=True,
                )
            except SplitViewDetectedError as exc:
                split_view_detected = True
                split_view_diagnostic = str(exc)
            else:
                failure_reasons.append("split_view_witness_not_rejected")

            # 3. Corrupted on-disk SHA-384 checkpoint must fail closed on load
            try:
                load_checkpoint_from_disk(corrupt_path)
            except CheckpointIntegrityError as exc:
                corrupt_checkpoint_rejected = True
                corrupt_checkpoint_diagnostic = str(exc)
            else:
                failure_reasons.append("corrupt_checkpoint_not_rejected")
        finally:
            for srv, thr in ((honest_server, honest_thread), (split_server, split_thread)):
                try:
                    srv.shutdown()
                finally:
                    try:
                        srv.server_close()
                    finally:
                        thr.join(timeout=5.0)

        if not (0 < do_router_loc <= 250):
            failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

        passed = (
            honest_verified
            and split_view_detected
            and corrupt_checkpoint_rejected
            and 0 < do_router_loc <= 250
        )

        return LoopbackTransparencyLogCrucibleReceipt(
            passed=passed,
            verification_tier=VERIFICATION_TIER,
            honest_witness_port=honest_port,
            split_view_witness_port=split_port,
            honest_verified=honest_verified,
            split_view_detected=split_view_detected,
            corrupt_checkpoint_rejected=corrupt_checkpoint_rejected,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            local_tree_size=loaded_checkpoint.tree_size,
            extended_tree_size=honest_log.tree_size,
            local_root_sha384=loaded_checkpoint.root_hash,
            honest_remote_root_sha384=honest_remote_root_sha384,
            split_view_remote_root_sha384=split_view_remote_root_sha384,
            split_view_diagnostic=split_view_diagnostic,
            corrupt_checkpoint_diagnostic=corrupt_checkpoint_diagnostic,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackTransparencyLogCrucibleReceipt",
    "run_loopback_transparency_log_crucible",
]
