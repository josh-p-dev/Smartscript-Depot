"""Real loopback ThreadingHTTPServer M-of-N PQC key-rotation ceremony crucible.

Spins up ephemeral ``127.0.0.1:0`` ``http.server.ThreadingHTTPServer`` custodian
signer endpoints and verifies:
1. Valid ``3-of-5`` PQC (``ML-DSA-87`` / ``SLH-DSA`` + ``SHA-384``) key-rotation
   ceremony collected via ``urllib.request`` passes verification.
2. Duplicate-signer replay fails closed with ``duplicate_signer_rejected``.
3. Insufficient quorum (``< M`` approvals) fails closed with ``quorum_not_met``.

Uses strictly Python 3.11+ standard library modules.
"""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.security.key_rotation_ceremony import (
    ERROR_DUPLICATE_SIGNER_REJECTED,
    ERROR_QUORUM_NOT_MET,
    collect_and_verify_loopback_quorum_ceremony,
    compute_continuity_proof,
    compute_signer_signature,
    is_supported_pqc_algorithm,
    normalize_pqc_algorithm,
)

VERIFICATION_TIER = "live_verified_loopback_http"
_FIXED_TIMESTAMP_UTC = "2027-01-01T00:00:00Z"
_DEFAULT_THRESHOLD_M = 3
_DEFAULT_TOTAL_SIGNERS_N = 5
_DEFAULT_PQC_ALGORITHM = "ml-dsa-87"
_HTTP_OK = 200
_HTTP_BAD_REQUEST = 400
_HTTP_NOT_FOUND = 404


@dataclass(frozen=True)
class LoopbackQuorumCeremonyCrucibleReceipt:
    """Immutable receipt from a live loopback HTTP M-of-N ceremony crucible run."""

    passed: bool
    verification_tier: str
    custodian_ports: tuple[int, ...]
    threshold_m: int
    total_signers_n: int
    pqc_algorithm: str
    valid_ceremony_verified: bool
    duplicate_replay_rejected: bool
    insufficient_quorum_rejected: bool
    valid_signers: tuple[str, ...]
    duplicate_error_code: str
    insufficient_quorum_error_code: str
    continuity_proof_sha384: str
    do_router_loc: int
    timestamp_utc: str
    failure_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the crucible receipt to a JSON-compatible dictionary."""
        return {
            "passed": self.passed,
            "verification_tier": self.verification_tier,
            "custodian_ports": list(self.custodian_ports),
            "threshold_m": self.threshold_m,
            "total_signers_n": self.total_signers_n,
            "pqc_algorithm": self.pqc_algorithm,
            "valid_ceremony_verified": self.valid_ceremony_verified,
            "duplicate_replay_rejected": self.duplicate_replay_rejected,
            "insufficient_quorum_rejected": self.insufficient_quorum_rejected,
            "valid_signers": list(self.valid_signers),
            "duplicate_error_code": self.duplicate_error_code,
            "insufficient_quorum_error_code": self.insufficient_quorum_error_code,
            "continuity_proof_sha384": self.continuity_proof_sha384,
            "do_router_loc": self.do_router_loc,
            "timestamp_utc": self.timestamp_utc,
            "failure_reason": self.failure_reason,
        }


def _count_do_router_loc() -> int:
    router_path = Path(__file__).resolve().parents[1] / "meta" / "do_router.py"
    return len(router_path.read_text(encoding="utf-8").splitlines())


def _derive_custodian_key(signer_id: str) -> bytes:
    return hashlib.sha384(f"ss-w26-1:custodian:{signer_id}".encode()).digest()


def _make_custodian_handler(
    *,
    signer_id: str,
    signer_key: bytes,
    continuity_key: bytes,
) -> type[http.server.BaseHTTPRequestHandler]:
    class _CustodianHandler(http.server.BaseHTTPRequestHandler):
        def _write_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(
                payload,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/sign":
                self._write_json(_HTTP_NOT_FOUND, {"error": "not_found"})
                return
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._write_json(_HTTP_BAD_REQUEST, {"error": "invalid_content_length"})
                return
            raw_body = self.rfile.read(content_length) if content_length > 0 else b""
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._write_json(_HTTP_BAD_REQUEST, {"error": "invalid_json"})
                return
            if not isinstance(payload, dict):
                self._write_json(_HTTP_BAD_REQUEST, {"error": "invalid_payload"})
                return

            alg = normalize_pqc_algorithm(str(payload.get("pqc_algorithm", "")))
            if not is_supported_pqc_algorithm(alg):
                self._write_json(_HTTP_BAD_REQUEST, {"error": "unsupported_pqc_algorithm"})
                return

            expected_proof = compute_continuity_proof(
                old_epoch=int(payload.get("old_epoch", -1)),
                new_epoch=int(payload.get("new_epoch", -1)),
                old_root_sha384=str(payload.get("old_root_sha384", "")),
                new_root_sha384=str(payload.get("new_root_sha384", "")),
                pqc_algorithm=alg,
                signing_key=continuity_key,
            )
            presented_proof = str(payload.get("continuity_proof", "")).strip().lower()
            if not hmac.compare_digest(presented_proof, expected_proof):
                self._write_json(_HTTP_BAD_REQUEST, {"error": "continuity_proof_mismatch"})
                return

            signature = compute_signer_signature(
                signer_id=signer_id,
                continuity_proof=expected_proof,
                pqc_algorithm=alg,
                signer_key=signer_key,
            )
            self._write_json(
                _HTTP_OK,
                {
                    "signer_id": signer_id,
                    "pqc_algorithm": alg,
                    "signature": signature,
                },
            )

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    return _CustodianHandler


def run_loopback_quorum_ceremony_crucible(
    *,
    pqc_algorithm: str = _DEFAULT_PQC_ALGORITHM,
    threshold_m: int = _DEFAULT_THRESHOLD_M,
    total_signers_n: int = _DEFAULT_TOTAL_SIGNERS_N,
    timeout_s: float = 10.0,
) -> LoopbackQuorumCeremonyCrucibleReceipt:
    """Execute the live loopback HTTP M-of-N PQC key-rotation ceremony crucible."""
    timestamp_utc = datetime.now(UTC).isoformat()
    do_router_loc = _count_do_router_loc()
    norm_alg = normalize_pqc_algorithm(pqc_algorithm)

    old_epoch = 1
    new_epoch = 2
    old_root = hashlib.sha384(b"ss-w26-1:root:epoch-1").hexdigest()
    new_root = hashlib.sha384(b"ss-w26-1:root:epoch-2").hexdigest()
    continuity_key = hashlib.sha384(b"ss-w26-1:continuity-key").digest()

    signer_ids = [f"custodian-{idx}" for idx in range(total_signers_n)]
    trusted_signers = {sid: _derive_custodian_key(sid) for sid in signer_ids}

    servers: list[http.server.ThreadingHTTPServer] = []
    threads: list[threading.Thread] = []
    ports: list[int] = []

    try:
        for sid in signer_ids:
            handler_cls = _make_custodian_handler(
                signer_id=sid,
                signer_key=trusted_signers[sid],
                continuity_key=continuity_key,
            )
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
            server.timeout = 5.0
            server.daemon_threads = True
            servers.append(server)
            ports.append(int(server.server_address[1]))
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.02},
                daemon=True,
            )
            threads.append(thread)
            thread.start()

        urls = [f"http://127.0.0.1:{port}/sign" for port in ports]
        failure_reasons: list[str] = []

        # 1. Valid M-of-N PQC key-rotation ceremony
        valid_ceremony, valid_receipt = collect_and_verify_loopback_quorum_ceremony(
            urls[:threshold_m],
            old_epoch=old_epoch,
            new_epoch=new_epoch,
            old_root_sha384=old_root,
            new_root_sha384=new_root,
            threshold_m=threshold_m,
            total_signers_n=total_signers_n,
            pqc_algorithm=norm_alg,
            trusted_signers=trusted_signers,
            expected_old_root_sha384=old_root,
            continuity_key=continuity_key,
            timeout_s=timeout_s,
            allow_loopback_only=True,
            created_utc=_FIXED_TIMESTAMP_UTC,
        )
        valid_ceremony_verified = (
            valid_receipt.valid
            and valid_receipt.error_code is None
            and len(valid_receipt.valid_signers) == threshold_m
        )
        if not valid_ceremony_verified:
            failure_reasons.append(f"valid_ceremony_failed:{valid_receipt.error_code}")

        # 2. Duplicate-signer replay must fail closed
        replay_urls = [urls[0], urls[0], *urls[1 : max(1, threshold_m - 1)]]
        _, dup_receipt = collect_and_verify_loopback_quorum_ceremony(
            replay_urls,
            old_epoch=old_epoch,
            new_epoch=new_epoch,
            old_root_sha384=old_root,
            new_root_sha384=new_root,
            threshold_m=threshold_m,
            total_signers_n=total_signers_n,
            pqc_algorithm=norm_alg,
            trusted_signers=trusted_signers,
            expected_old_root_sha384=old_root,
            continuity_key=continuity_key,
            timeout_s=timeout_s,
            allow_loopback_only=True,
            created_utc=_FIXED_TIMESTAMP_UTC,
        )
        dup_error_code = dup_receipt.error_code or ""
        duplicate_replay_rejected = (
            not dup_receipt.valid and dup_error_code == ERROR_DUPLICATE_SIGNER_REJECTED
        )
        if not duplicate_replay_rejected:
            failure_reasons.append(f"duplicate_replay_not_rejected:{dup_error_code}")

        # 3. Insufficient quorum (< M approvals) must fail closed
        _, low_receipt = collect_and_verify_loopback_quorum_ceremony(
            urls[: max(0, threshold_m - 1)],
            old_epoch=old_epoch,
            new_epoch=new_epoch,
            old_root_sha384=old_root,
            new_root_sha384=new_root,
            threshold_m=threshold_m,
            total_signers_n=total_signers_n,
            pqc_algorithm=norm_alg,
            trusted_signers=trusted_signers,
            expected_old_root_sha384=old_root,
            continuity_key=continuity_key,
            timeout_s=timeout_s,
            allow_loopback_only=True,
            created_utc=_FIXED_TIMESTAMP_UTC,
        )
        low_error_code = low_receipt.error_code or ""
        insufficient_quorum_rejected = (
            not low_receipt.valid and low_error_code == ERROR_QUORUM_NOT_MET
        )
        if not insufficient_quorum_rejected:
            failure_reasons.append(f"insufficient_quorum_not_rejected:{low_error_code}")

        if not (0 < do_router_loc <= 250):
            failure_reasons.append(f"do_router_loc_exceeded:{do_router_loc}")

        passed = (
            valid_ceremony_verified
            and duplicate_replay_rejected
            and insufficient_quorum_rejected
            and 0 < do_router_loc <= 250
        )

        return LoopbackQuorumCeremonyCrucibleReceipt(
            passed=passed,
            verification_tier=VERIFICATION_TIER,
            custodian_ports=tuple(ports),
            threshold_m=threshold_m,
            total_signers_n=total_signers_n,
            pqc_algorithm=norm_alg,
            valid_ceremony_verified=valid_ceremony_verified,
            duplicate_replay_rejected=duplicate_replay_rejected,
            insufficient_quorum_rejected=insufficient_quorum_rejected,
            valid_signers=valid_receipt.valid_signers,
            duplicate_error_code=dup_error_code,
            insufficient_quorum_error_code=low_error_code,
            continuity_proof_sha384=valid_ceremony.continuity_proof,
            do_router_loc=do_router_loc,
            timestamp_utc=timestamp_utc,
            failure_reason="; ".join(failure_reasons) if failure_reasons else None,
        )
    finally:
        for server, thread in zip(servers, threads, strict=False):
            try:
                server.shutdown()
            finally:
                try:
                    server.server_close()
                finally:
                    thread.join(timeout=5.0)


__all__ = [
    "VERIFICATION_TIER",
    "LoopbackQuorumCeremonyCrucibleReceipt",
    "run_loopback_quorum_ceremony_crucible",
]
