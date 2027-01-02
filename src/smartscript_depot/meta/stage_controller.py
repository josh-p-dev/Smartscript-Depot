"""Stage 0->3 ratchet controller, escape leases, and atomic N-1 pin store."""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
import time
import uuid
from collections import deque
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_DO_PIN_FILENAME = "active_do.pin.json"
DEFAULT_STAGE_STATE_FILENAME = "stage_state.json"
DEFAULT_CAPABILITY_GAPS_FILENAME = "capability_gaps.jsonl"

_VALID_STAGES = (0, 1, 2, 3)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically persist a JSON mapping using mkstemp + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(dict(payload), handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class StagePromotionError(ValueError):
    """Raised when stage promotion criteria are not satisfied."""

    def __init__(
        self,
        message: str = "STAGE_PROMOTION_CRITERIA_UNMET",
        *,
        code: str = "STAGE_PROMOTION_CRITERIA_UNMET",
        reasons: list[str] | None = None,
    ) -> None:
        self.code: str = code
        self.reasons: list[str] = list(reasons) if reasons is not None else []
        detail = f"{message}: {'; '.join(self.reasons)}" if self.reasons else message
        super().__init__(detail)


@dataclass
class StageTelemetry:
    """Measured telemetry used to gate Stage 0 -> 1 -> 2 -> 3 promotions."""

    do_coverage: float = 0.0
    do_success_rate: float = 0.0
    p95_spawn_ms: float = 0.0
    escape_rate_24h: float = 0.0
    failure_rate_24h: float = 0.0
    p0_rollbacks: int = 0
    live_passes: int = 0
    distinct_sessions: int = 0
    router_loc: int = 0
    n_minus_1_verified: bool = True
    s0_fast_path_green: bool = True
    precision_leaf_intact: bool = True


@dataclass
class EscapeLease:
    """Short-lived escape lease minted when DO execution hits repeated failures."""

    lease_id: str
    scope: str
    reason: str
    turns_remaining: int = 1
    read_only: bool = True
    issued_utc: str = field(default_factory=_utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ActiveDoPinStore:
    """Atomic N-1 pin store for active DO bundle digests (GEN3-FM-02)."""

    def __init__(
        self,
        state_dir: Path | str,
        filename: str = DEFAULT_DO_PIN_FILENAME,
    ) -> None:
        self._state_dir = Path(state_dir)
        self._pin_path = self._state_dir / filename

    @property
    def pin_path(self) -> Path:
        return self._pin_path

    def init_pin(self, active_sha256: str, previous_sha256: str = "") -> dict[str, Any]:
        pin: dict[str, Any] = {
            "active_sha256": active_sha256,
            "previous_sha256": previous_sha256,
            "consecutive_crashes": 0,
            "circuit_open": False,
            "updated_utc": _utc_now_iso(),
        }
        self.save_pin(pin)
        return pin

    def load_pin(self) -> dict[str, Any]:
        with self._pin_path.open("r", encoding="utf-8-sig") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            raise TypeError("Invalid active_do.pin.json format: expected object")
        return data

    def save_pin(self, pin: Mapping[str, Any]) -> None:
        _atomic_write_json(self._pin_path, pin)

    def snapshot_pin(self) -> dict[str, Any] | None:
        """Return a deep copy of the current pin state on disk, or None if absent."""
        if not self._pin_path.exists():
            return None
        return copy.deepcopy(self.load_pin())

    def restore_pin(self, snapshot: Mapping[str, Any] | None) -> bool:
        """Atomically restore a pin snapshot; return False when snapshot is None."""
        if snapshot is None:
            return False
        _atomic_write_json(self._pin_path, copy.deepcopy(dict(snapshot)))
        return True

    def record_outcome(self, success: bool) -> dict[str, Any]:
        pin = self.load_pin()
        if success:
            pin["consecutive_crashes"] = 0
            pin["circuit_open"] = False
            pin["updated_utc"] = _utc_now_iso()
            self.save_pin(pin)
            return {**pin, "rolled_back": False}

        crashes = int(pin.get("consecutive_crashes", 0)) + 1
        previous_sha = str(pin.get("previous_sha256", ""))
        active_sha = str(pin.get("active_sha256", ""))

        if crashes >= 2 and previous_sha:
            pin["active_sha256"] = previous_sha
            pin["previous_sha256"] = active_sha
            pin["consecutive_crashes"] = 0
            pin["circuit_open"] = True
            pin["updated_utc"] = _utc_now_iso()
            self.save_pin(pin)
            return {**pin, "rolled_back": True}

        pin["consecutive_crashes"] = crashes
        pin["updated_utc"] = _utc_now_iso()
        self.save_pin(pin)
        return {**pin, "rolled_back": False}


class StageController:
    """Manages Stage 0->3 promotion ratchet, escape leases, and auto-demotion."""

    def __init__(
        self,
        state_dir: Path | str | None = None,
        initial_stage: int = 0,
        window_size: int = 100,
    ) -> None:
        if initial_stage not in _VALID_STAGES:
            raise ValueError(f"initial_stage must be one of {_VALID_STAGES}, got {initial_stage}")
        if window_size < 1:
            raise ValueError(f"window_size must be >= 1, got {window_size}")

        self._lock = threading.RLock()
        self._state_dir: Path | None = Path(state_dir) if state_dir is not None else None
        self._stage: int = initial_stage
        self._window_size: int = window_size
        self._window: deque[dict[str, bool]] = deque(maxlen=window_size)
        self._active_leases: dict[str, EscapeLease] = {}
        self._consecutive_error_counts: dict[str, int] = {}
        self._last_error_signature: str | None = None
        self._capability_gaps_logged: int = 0

        if self._state_dir is not None:
            with self._lock:
                self._state_dir.mkdir(parents=True, exist_ok=True)
                state_path = self._state_dir / DEFAULT_STAGE_STATE_FILENAME
                if state_path.exists():
                    self._load_state(state_path)
                else:
                    self._persist_state()

    @property
    def stage(self) -> int:
        with self._lock:
            return self._stage

    @property
    def escape_rate(self) -> float:
        with self._lock:
            if not self._window:
                return 0.0
            escaped_count = sum(1 for item in self._window if item["escaped"])
            return escaped_count / len(self._window)

    @property
    def failure_rate(self) -> float:
        with self._lock:
            if not self._window:
                return 0.0
            failed_count = sum(1 for item in self._window if not item["succeeded"])
            return failed_count / len(self._window)

    @property
    def active_leases(self) -> dict[str, EscapeLease]:
        with self._lock:
            return dict(self._active_leases)

    @property
    def capability_gaps_logged(self) -> int:
        with self._lock:
            return self._capability_gaps_logged

    def snapshot_state(self) -> dict[str, Any]:
        """Return a thread-safe deep snapshot of the controller state."""
        with self._lock:
            return {
                "stage": self._stage,
                "window_size": self._window_size,
                "window": [dict(item) for item in self._window],
                "active_leases": {
                    lease_id: lease.to_dict() for lease_id, lease in self._active_leases.items()
                },
                "consecutive_error_counts": dict(self._consecutive_error_counts),
                "last_error_signature": self._last_error_signature,
                "capability_gaps_logged": self._capability_gaps_logged,
            }

    def restore_state(self, snapshot: Mapping[str, Any]) -> bool:
        """Restore controller state from a snapshot under lock and persist to disk."""
        with self._lock:
            stage = snapshot.get("stage")
            if not isinstance(stage, int) or stage not in _VALID_STAGES:
                return False
            self._stage = stage
            raw_window = snapshot.get("window", [])
            self._window = deque(
                (
                    {
                        "succeeded": bool(item.get("succeeded", False)),
                        "escaped": bool(item.get("escaped", False)),
                    }
                    for item in raw_window
                    if isinstance(item, Mapping)
                ),
                maxlen=self._window_size,
            )
            raw_leases = snapshot.get("active_leases", {})
            restored_leases: dict[str, EscapeLease] = {}
            if isinstance(raw_leases, Mapping):
                for lease_id, raw in raw_leases.items():
                    if isinstance(raw, Mapping):
                        restored_leases[str(lease_id)] = EscapeLease(
                            lease_id=str(raw.get("lease_id", lease_id)),
                            scope=str(raw.get("scope", "read_only")),
                            reason=str(raw.get("reason", "")),
                            turns_remaining=int(raw.get("turns_remaining", 1)),
                            read_only=bool(raw.get("read_only", True)),
                            issued_utc=str(raw.get("issued_utc", _utc_now_iso())),
                        )
            self._active_leases = restored_leases
            raw_errors = snapshot.get("consecutive_error_counts", {})
            self._consecutive_error_counts = (
                {str(k): int(v) for k, v in raw_errors.items()}
                if isinstance(raw_errors, Mapping)
                else {}
            )
            last_sig = snapshot.get("last_error_signature")
            self._last_error_signature = str(last_sig) if last_sig is not None else None
            gaps = snapshot.get("capability_gaps_logged", self._capability_gaps_logged)
            if isinstance(gaps, int) and gaps >= 0:
                self._capability_gaps_logged = gaps
            self._persist_state()
            return True

    def _load_state(self, state_path: Path) -> None:
        with self._lock:
            with state_path.open("r", encoding="utf-8-sig") as handle:
                data = json.load(handle)
            if isinstance(data, dict):
                persisted_stage = data.get("stage", self._stage)
                if isinstance(persisted_stage, int) and persisted_stage in _VALID_STAGES:
                    self._stage = persisted_stage
                gaps = data.get("capability_gaps_logged", 0)
                if isinstance(gaps, int) and gaps >= 0:
                    self._capability_gaps_logged = gaps

    def _persist_state(self) -> None:
        with self._lock:
            if self._state_dir is None:
                return
            state_path = self._state_dir / DEFAULT_STAGE_STATE_FILENAME
            payload: dict[str, Any] = {
                "stage": self._stage,
                "escape_rate": self.escape_rate,
                "failure_rate": self.failure_rate,
                "active_lease_ids": sorted(self._active_leases.keys()),
                "capability_gaps_logged": self._capability_gaps_logged,
                "updated_utc": _utc_now_iso(),
            }
            _atomic_write_json(state_path, payload)

    def _append_capability_gap(self, event: Mapping[str, Any]) -> None:
        with self._lock:
            self._capability_gaps_logged += 1
            if self._state_dir is None:
                return
            gaps_path = self._state_dir / DEFAULT_CAPABILITY_GAPS_FILENAME
            gaps_path.parent.mkdir(parents=True, exist_ok=True)
            with gaps_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(dict(event), sort_keys=True) + "\n")
                handle.flush()

    def promote(self, target_stage: int, telemetry: StageTelemetry) -> dict[str, Any]:
        with self._lock:
            if target_stage not in (1, 2, 3):
                raise StagePromotionError(
                    "STAGE_PROMOTION_CRITERIA_UNMET",
                    reasons=[f"target_stage must be in (1, 2, 3), got {target_stage}"],
                )
            if target_stage != self._stage + 1:
                raise StagePromotionError(
                    "STAGE_PROMOTION_CRITERIA_UNMET",
                    reasons=[
                        f"invalid stage transition {self._stage} -> {target_stage}; expected {self._stage + 1}"
                    ],
                )

            unmet: list[str] = []
            if target_stage == 1:
                if not (0 <= telemetry.router_loc < 250):
                    unmet.append(f"router_loc must be in [0, 250), got {telemetry.router_loc}")
                if telemetry.n_minus_1_verified is not True:
                    unmet.append("n_minus_1_verified must be True")
                if telemetry.s0_fast_path_green is not True:
                    unmet.append("s0_fast_path_green must be True")
            elif target_stage == 2:
                if telemetry.do_coverage < 0.90:
                    unmet.append(f"do_coverage must be >= 0.90, got {telemetry.do_coverage}")
                if telemetry.do_success_rate < 0.95:
                    unmet.append(f"do_success_rate must be >= 0.95, got {telemetry.do_success_rate}")
                if telemetry.p95_spawn_ms >= 3000.0:
                    unmet.append(f"p95_spawn_ms must be < 3000.0, got {telemetry.p95_spawn_ms}")
                if telemetry.n_minus_1_verified is not True:
                    unmet.append("n_minus_1_verified must be True")
            elif target_stage == 3:
                if telemetry.do_coverage < 0.98:
                    unmet.append(f"do_coverage must be >= 0.98, got {telemetry.do_coverage}")
                if telemetry.escape_rate_24h >= 0.01:
                    unmet.append(f"escape_rate_24h must be < 0.01, got {telemetry.escape_rate_24h}")
                if telemetry.p0_rollbacks != 0:
                    unmet.append(f"p0_rollbacks must be 0, got {telemetry.p0_rollbacks}")
                if telemetry.precision_leaf_intact is not True:
                    unmet.append("precision_leaf_intact must be True")

            if unmet:
                raise StagePromotionError("STAGE_PROMOTION_CRITERIA_UNMET", reasons=unmet)

            previous_stage = self._stage
            self._stage = target_stage
            self._persist_state()
            return {
                "previous_stage": previous_stage,
                "current_stage": self._stage,
                "promoted": True,
                "timestamp_utc": _utc_now_iso(),
            }

    def demote(
        self,
        reason: str = "manual_demote",
        target_stage: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            started = time.perf_counter()
            previous_stage = self._stage
            if target_stage is not None and 0 <= target_stage < self._stage:
                next_stage = target_stage
            else:
                next_stage = max(0, self._stage - 1)
            self._stage = next_stage
            self._persist_state()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return {
                "previous_stage": previous_stage,
                "current_stage": self._stage,
                "reason": reason,
                "elapsed_ms": elapsed_ms,
            }

    def mint_escape_lease(
        self,
        scope: str,
        reason: str,
        *,
        read_only: bool = True,
        turns: int = 1,
    ) -> EscapeLease:
        with self._lock:
            lease_id = f"lease-{uuid.uuid4().hex[:12]}"
            lease = EscapeLease(
                lease_id=lease_id,
                scope=scope,
                reason=reason,
                turns_remaining=max(1, turns),
                read_only=read_only,
                issued_utc=_utc_now_iso(),
            )
            self._active_leases[lease_id] = lease
            self._persist_state()
            return lease

    def consume_escape_lease(self, lease_id: str) -> bool:
        with self._lock:
            lease = self._active_leases.get(lease_id)
            if lease is None or lease.turns_remaining <= 0:
                return False
            lease.turns_remaining -= 1
            if lease.turns_remaining <= 0:
                self._active_leases.pop(lease_id, None)
            self._persist_state()
            return True

    def record_execution(
        self,
        *,
        succeeded: bool,
        escaped: bool = False,
        error_signature: str | None = None,
        capability_gap_reason: str | None = None,
        scope: str = "read_only",
    ) -> dict[str, Any]:
        with self._lock:
            self._window.append({"succeeded": bool(succeeded), "escaped": bool(escaped)})

            if escaped or capability_gap_reason:
                self._append_capability_gap(
                    {
                        "event": "capability_gap",
                        "stage": self._stage,
                        "escaped": bool(escaped),
                        "reason": capability_gap_reason or "escaped_execution",
                        "error_signature": error_signature,
                        "scope": scope,
                        "timestamp_utc": _utc_now_iso(),
                    }
                )

            minted_lease: EscapeLease | None = None
            if not succeeded and error_signature:
                if self._last_error_signature == error_signature:
                    count = self._consecutive_error_counts.get(error_signature, 0) + 1
                else:
                    self._last_error_signature = error_signature
                    count = 1
                self._consecutive_error_counts[error_signature] = count

                if count >= 2:
                    minted_lease = self.mint_escape_lease(
                        scope=scope,
                        reason=f"DO_ESCAPE_LEASE:{error_signature}",
                        read_only=(scope == "read_only"),
                        turns=1,
                    )
                    self._consecutive_error_counts[error_signature] = 0
                    self._append_capability_gap(
                        {
                            "event": "capability_gap",
                            "kind": "DO_ESCAPE_LEASE",
                            "stage": self._stage,
                            "error_signature": error_signature,
                            "lease_id": minted_lease.lease_id,
                            "scope": scope,
                            "timestamp_utc": _utc_now_iso(),
                        }
                    )
            elif succeeded:
                self._last_error_signature = None
                self._consecutive_error_counts.clear()

            auto_demoted = False
            demotion_receipt: dict[str, Any] | None = None
            if self._stage >= 2 and (self.escape_rate > 0.05 or self.failure_rate > 0.03):
                demotion_receipt = self.demote(
                    reason="GEN3-FM-01:auto_demote_slo_breach",
                    target_stage=1,
                )
                auto_demoted = True
            elif not succeeded or escaped or capability_gap_reason or minted_lease is not None:
                self._persist_state()

            return {
                "stage": self._stage,
                "escape_rate": self.escape_rate,
                "failure_rate": self.failure_rate,
                "auto_demoted": auto_demoted,
                "demotion_receipt": demotion_receipt,
                "minted_lease": minted_lease.to_dict() if minted_lease is not None else None,
                "capability_gaps_logged": self._capability_gaps_logged,
            }


__all__ = [
    "DEFAULT_CAPABILITY_GAPS_FILENAME",
    "DEFAULT_DO_PIN_FILENAME",
    "DEFAULT_STAGE_STATE_FILENAME",
    "ActiveDoPinStore",
    "EscapeLease",
    "StageController",
    "StagePromotionError",
    "StageTelemetry",
]
