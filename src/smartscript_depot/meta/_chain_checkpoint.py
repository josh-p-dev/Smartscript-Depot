"""Pure-stdlib atomic JSON checkpointing, SHA-384 sealing, and replay parity for pack chains."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

from smartscript_depot.constitution.kernel import canonical_json_bytes

CHECKPOINT_SCHEMA_VERSION = "depot.chain_checkpoint.v1"
_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")

_REQUIRED_CHECKPOINT_FIELDS: tuple[str, ...] = (
    "schema_version",
    "chain_id",
    "execution_order",
    "completed_step_ids",
    "step_outputs",
    "step_receipts",
    "step_provenances",
    "prev_provenance_sha384",
    "tier_counts",
    "pack_uris",
    "checkpoint_sha384",
)

_REQUIRED_STEP_RECEIPT_FIELDS: tuple[str, ...] = (
    "step_id",
    "status",
    "started_utc",
    "completed_utc",
    "input_sha384",
    "output_sha384",
    "prev_provenance_sha384",
    "dep_provenance_sha384s",
    "step_provenance_sha384",
)


def _raise_validation_error(message: str, *, code: str) -> NoReturn:
    from smartscript_depot.meta.chain_runner import ChainValidationError

    raise ChainValidationError(message, code=code)


def _normalize_json_value(value: Any) -> Any:
    """Convert arbitrary Python values into deterministic JSON-compatible structures."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Mapping):
        return {
            str(k): _normalize_json_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(item) for item in value]
    return repr(value)


def _is_sha384_hex(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == _SHA384_HEX_LEN
        and all(ch in _HEX_CHARS for ch in value)
    )


def _reject_non_standard_json_constant(token: str) -> NoReturn:
    _raise_validation_error(
        f"non-standard JSON constant not allowed in checkpoint: {token}",
        code="CHECKPOINT_CORRUPT",
    )


def compute_checkpoint_sha384(payload: Mapping[str, Any]) -> str:
    """Compute the canonical SHA-384 digest over a checkpoint payload excluding its seal."""
    unsigned = {k: v for k, v in payload.items() if k != "checkpoint_sha384"}
    return hashlib.sha384(canonical_json_bytes(_normalize_json_value(unsigned))).hexdigest()


@dataclass
class ChainCheckpoint:
    """Tamper-evident snapshot of verified completed steps in a pack chain execution."""

    chain_id: str
    execution_order: list[str]
    completed_step_ids: list[str]
    step_outputs: dict[str, Any]
    step_receipts: list[dict[str, Any]]
    step_provenances: dict[str, str]
    prev_provenance_sha384: str
    tier_counts: dict[str, int] = field(default_factory=lambda: {"S0": 0, "S1": 0, "S2": 0})
    pack_uris: list[str] = field(default_factory=list)
    checkpoint_sha384: str = ""
    schema_version: str = CHECKPOINT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        self.execution_order = [str(step_id) for step_id in self.execution_order]
        self.completed_step_ids = [str(step_id) for step_id in self.completed_step_ids]
        self.step_outputs = _normalize_json_value(dict(self.step_outputs))
        self.step_receipts = [_normalize_json_value(dict(r)) for r in self.step_receipts]
        self.step_provenances = {str(k): str(v) for k, v in self.step_provenances.items()}
        self.prev_provenance_sha384 = str(self.prev_provenance_sha384)
        self.tier_counts = {str(k): int(v) for k, v in self.tier_counts.items()}
        self.pack_uris = [str(uri) for uri in self.pack_uris]
        if not self.checkpoint_sha384:
            self.checkpoint_sha384 = compute_checkpoint_sha384(self.unsigned_dict())

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "chain_id": self.chain_id,
            "execution_order": list(self.execution_order),
            "completed_step_ids": list(self.completed_step_ids),
            "step_outputs": copy.deepcopy(self.step_outputs),
            "step_receipts": copy.deepcopy(self.step_receipts),
            "step_provenances": dict(self.step_provenances),
            "prev_provenance_sha384": self.prev_provenance_sha384,
            "tier_counts": dict(self.tier_counts),
            "pack_uris": list(self.pack_uris),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.unsigned_dict()
        payload["checkpoint_sha384"] = self.checkpoint_sha384 or compute_checkpoint_sha384(payload)
        return payload


@dataclass
class ReplayParityResult:
    """Comparison summary between two pack chain execution receipts."""

    matches: bool
    chain_provenance_match: bool
    step_outputs_match: bool
    execution_order_match: bool
    mismatches: list[str] = field(default_factory=list)


def build_chain_checkpoint(
    *,
    chain_id: str,
    execution_order: Sequence[str],
    completed_step_ids: Sequence[str],
    step_outputs: Mapping[str, Any],
    step_receipts: Sequence[Any],
    step_provenances: Mapping[str, str],
    prev_provenance_sha384: str,
    tier_counts: Mapping[str, int],
    pack_uris: Sequence[str],
    schema_version: str = CHECKPOINT_SCHEMA_VERSION,
) -> ChainCheckpoint:
    """Construct and SHA-384-seal a checkpoint from live chain runner state."""
    serialized_receipts: list[dict[str, Any]] = []
    for receipt in step_receipts:
        if hasattr(receipt, "to_dict"):
            serialized_receipts.append(receipt.to_dict())
        elif isinstance(receipt, Mapping):
            serialized_receipts.append(dict(receipt))
        else:
            _raise_validation_error(
                f"step_receipt entry must be a mapping or expose to_dict(), got {type(receipt).__name__}",
                code="CHECKPOINT_CORRUPT",
            )
    filtered_outputs = {
        str(sid): copy.deepcopy(step_outputs[sid])
        for sid in completed_step_ids
        if sid in step_outputs
    }
    filtered_provs = {
        str(sid): str(step_provenances[sid])
        for sid in completed_step_ids
        if sid in step_provenances
    }
    ckpt = ChainCheckpoint(
        chain_id=str(chain_id),
        execution_order=list(execution_order),
        completed_step_ids=list(completed_step_ids),
        step_outputs=filtered_outputs,
        step_receipts=serialized_receipts,
        step_provenances=filtered_provs,
        prev_provenance_sha384=str(prev_provenance_sha384),
        tier_counts=dict(tier_counts),
        pack_uris=list(pack_uris),
        schema_version=str(schema_version),
    )
    ckpt.checkpoint_sha384 = compute_checkpoint_sha384(ckpt.unsigned_dict())
    return ckpt


def save_chain_checkpoint(
    path: str | Path,
    checkpoint: ChainCheckpoint | Mapping[str, Any],
) -> Path:
    """Atomically write a SHA-384-sealed canonical JSON checkpoint via temp file + os.replace."""
    target = Path(path)
    if isinstance(checkpoint, ChainCheckpoint):
        payload = checkpoint.unsigned_dict()
    elif isinstance(checkpoint, Mapping):
        payload = _normalize_json_value({k: v for k, v in checkpoint.items() if k != "checkpoint_sha384"})
    else:
        _raise_validation_error(
            f"checkpoint must be a ChainCheckpoint or mapping, got {type(checkpoint).__name__}",
            code="CHECKPOINT_CORRUPT",
        )
    sealed = {**payload, "checkpoint_sha384": compute_checkpoint_sha384(payload)}
    encoded = canonical_json_bytes(sealed)

    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return target


def _validate_str_list(value: Any, field_name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        _raise_validation_error(
            f"checkpoint field '{field_name}' must be a list of strings",
            code="CHECKPOINT_CORRUPT",
        )
    return list(value)


def _validate_checkpoint_structure(data: dict[str, Any]) -> None:
    missing = [name for name in _REQUIRED_CHECKPOINT_FIELDS if name not in data]
    if missing:
        _raise_validation_error(
            f"checkpoint missing required fields: {', '.join(missing)}",
            code="CHECKPOINT_CORRUPT",
        )
    if data["schema_version"] != CHECKPOINT_SCHEMA_VERSION:
        _raise_validation_error(
            f"unsupported checkpoint schema_version: {data['schema_version']!r}",
            code="CHECKPOINT_CORRUPT",
        )
    if not isinstance(data["chain_id"], str) or not data["chain_id"].strip():
        _raise_validation_error(
            "checkpoint field 'chain_id' must be a non-empty string",
            code="CHECKPOINT_CORRUPT",
        )
    execution_order = _validate_str_list(data["execution_order"], "execution_order")
    completed_step_ids = _validate_str_list(data["completed_step_ids"], "completed_step_ids")
    _validate_str_list(data["pack_uris"], "pack_uris")
    if len(set(execution_order)) != len(execution_order):
        _raise_validation_error(
            "checkpoint field 'execution_order' contains duplicate step IDs",
            code="CHECKPOINT_CORRUPT",
        )
    if len(set(completed_step_ids)) != len(completed_step_ids):
        _raise_validation_error(
            "checkpoint field 'completed_step_ids' contains duplicate step IDs",
            code="CHECKPOINT_CORRUPT",
        )
    if not isinstance(data["step_outputs"], dict):
        _raise_validation_error(
            "checkpoint field 'step_outputs' must be a JSON object",
            code="CHECKPOINT_CORRUPT",
        )
    if not isinstance(data["step_receipts"], list):
        _raise_validation_error(
            "checkpoint field 'step_receipts' must be a JSON array",
            code="CHECKPOINT_CORRUPT",
        )
    if not isinstance(data["step_provenances"], dict) or not all(
        isinstance(k, str) and _is_sha384_hex(v) for k, v in data["step_provenances"].items()
    ):
        _raise_validation_error(
            "checkpoint field 'step_provenances' must map step IDs to SHA-384 hex strings",
            code="CHECKPOINT_CORRUPT",
        )
    prev_prov = data["prev_provenance_sha384"]
    if not isinstance(prev_prov, str) or (prev_prov != "" and not _is_sha384_hex(prev_prov)):
        _raise_validation_error(
            "checkpoint field 'prev_provenance_sha384' must be empty or a SHA-384 hex string",
            code="CHECKPOINT_CORRUPT",
        )
    if not isinstance(data["tier_counts"], dict) or not all(
        isinstance(k, str) and not isinstance(v, bool) and isinstance(v, int) and v >= 0
        for k, v in data["tier_counts"].items()
    ):
        _raise_validation_error(
            "checkpoint field 'tier_counts' must map tier names to non-negative integers",
            code="CHECKPOINT_CORRUPT",
        )


def _validate_checkpoint_integrity(data: dict[str, Any]) -> None:
    recorded_seal = data["checkpoint_sha384"]
    if not _is_sha384_hex(recorded_seal):
        _raise_validation_error(
            "checkpoint field 'checkpoint_sha384' is missing or not a valid SHA-384 hex digest",
            code="CHECKPOINT_TAMPERED",
        )
    expected_seal = compute_checkpoint_sha384(data)
    if not hmac.compare_digest(recorded_seal, expected_seal):
        _raise_validation_error(
            "checkpoint SHA-384 digest mismatch; checkpoint file may be tampered or corrupted",
            code="CHECKPOINT_TAMPERED",
        )

    completed_step_ids: list[str] = data["completed_step_ids"]
    step_receipts: list[Any] = data["step_receipts"]
    step_outputs: dict[str, Any] = data["step_outputs"]
    step_provenances: dict[str, str] = data["step_provenances"]

    if len(step_receipts) != len(completed_step_ids):
        _raise_validation_error(
            "checkpoint step_receipts count does not match completed_step_ids",
            code="CHECKPOINT_TAMPERED",
        )

    running_prev = ""
    seen_provs: dict[str, str] = {}
    for expected_step_id, raw_receipt in zip(completed_step_ids, step_receipts, strict=True):
        if not isinstance(raw_receipt, dict):
            _raise_validation_error(
                "checkpoint step_receipts entries must be JSON objects",
                code="CHECKPOINT_CORRUPT",
            )
        missing_receipt_fields = [
            name for name in _REQUIRED_STEP_RECEIPT_FIELDS if name not in raw_receipt
        ]
        if missing_receipt_fields:
            _raise_validation_error(
                f"checkpoint step receipt missing fields: {', '.join(missing_receipt_fields)}",
                code="CHECKPOINT_CORRUPT",
            )
        step_id = raw_receipt["step_id"]
        if step_id != expected_step_id:
            _raise_validation_error(
                f"checkpoint step receipt order mismatch: expected '{expected_step_id}', got '{step_id}'",
                code="CHECKPOINT_TAMPERED",
            )
        if raw_receipt["status"] != "succeeded":
            _raise_validation_error(
                f"checkpoint contains non-succeeded step '{step_id}' (status={raw_receipt['status']!r})",
                code="CHECKPOINT_TAMPERED",
            )
        if step_id not in step_outputs:
            _raise_validation_error(
                f"checkpoint missing output for completed step '{step_id}'",
                code="CHECKPOINT_TAMPERED",
            )
        if step_id not in step_provenances:
            _raise_validation_error(
                f"checkpoint missing provenance for completed step '{step_id}'",
                code="CHECKPOINT_TAMPERED",
            )
        if raw_receipt["prev_provenance_sha384"] != running_prev:
            _raise_validation_error(
                f"checkpoint provenance chain broken before step '{step_id}'",
                code="CHECKPOINT_TAMPERED",
            )
        step_prov = raw_receipt["step_provenance_sha384"]
        if not _is_sha384_hex(step_prov) or step_prov != step_provenances[step_id]:
            _raise_validation_error(
                f"checkpoint provenance digest mismatch for step '{step_id}'",
                code="CHECKPOINT_TAMPERED",
            )
        dep_provs = raw_receipt["dep_provenance_sha384s"]
        if not isinstance(dep_provs, dict):
            _raise_validation_error(
                f"checkpoint dep_provenance_sha384s must be a mapping for step '{step_id}'",
                code="CHECKPOINT_CORRUPT",
            )
        for dep_id, dep_sha in dep_provs.items():
            if seen_provs.get(dep_id) != dep_sha:
                _raise_validation_error(
                    f"checkpoint dependency provenance mismatch for '{step_id}' -> '{dep_id}'",
                    code="CHECKPOINT_TAMPERED",
                )
        seen_provs[step_id] = step_prov
        running_prev = step_prov

    if data["prev_provenance_sha384"] != running_prev:
        _raise_validation_error(
            "checkpoint prev_provenance_sha384 does not match last completed step provenance",
            code="CHECKPOINT_TAMPERED",
        )


def load_chain_checkpoint(path: str | Path) -> ChainCheckpoint:
    """Load and fail-closed verify a SHA-384-sealed chain checkpoint JSON file."""
    ckpt_path = Path(path)
    try:
        raw_bytes = ckpt_path.read_bytes()
    except FileNotFoundError as exc:
        raise_exc_msg = f"checkpoint file not found: {ckpt_path}"
        from smartscript_depot.meta.chain_runner import ChainValidationError

        raise ChainValidationError(raise_exc_msg, code="CHECKPOINT_MISSING") from exc
    except OSError as exc:
        from smartscript_depot.meta.chain_runner import ChainValidationError

        raise ChainValidationError(
            f"unable to read checkpoint file '{ckpt_path}': {exc}",
            code="CHECKPOINT_CORRUPT",
        ) from exc

    try:
        raw_text = raw_bytes.decode("utf-8")
        data = json.loads(raw_text, parse_constant=_reject_non_standard_json_constant)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        from smartscript_depot.meta.chain_runner import ChainValidationError

        raise ChainValidationError(
            f"corrupt checkpoint JSON in '{ckpt_path}': {exc}",
            code="CHECKPOINT_CORRUPT",
        ) from exc

    if not isinstance(data, dict):
        _raise_validation_error(
            f"checkpoint root must be a JSON object in '{ckpt_path}'",
            code="CHECKPOINT_CORRUPT",
        )

    _validate_checkpoint_structure(data)
    _validate_checkpoint_integrity(data)

    return ChainCheckpoint(
        chain_id=data["chain_id"],
        execution_order=data["execution_order"],
        completed_step_ids=data["completed_step_ids"],
        step_outputs=data["step_outputs"],
        step_receipts=data["step_receipts"],
        step_provenances=data["step_provenances"],
        prev_provenance_sha384=data["prev_provenance_sha384"],
        tier_counts=data["tier_counts"],
        pack_uris=data["pack_uris"],
        checkpoint_sha384=data["checkpoint_sha384"],
        schema_version=data["schema_version"],
    )


def validate_checkpoint_for_chain(
    checkpoint: ChainCheckpoint,
    *,
    chain_id: str,
    execution_order: Sequence[str],
) -> None:
    """Ensure a verified checkpoint matches the current chain ID and DAG topological order."""
    expected_order = list(execution_order)
    if checkpoint.chain_id != chain_id:
        _raise_validation_error(
            f"checkpoint chain_id '{checkpoint.chain_id}' does not match current chain_id '{chain_id}'",
            code="CHECKPOINT_MISMATCH",
        )
    if checkpoint.execution_order != expected_order:
        _raise_validation_error(
            f"checkpoint execution_order {checkpoint.execution_order} does not match current DAG order {expected_order}",
            code="CHECKPOINT_MISMATCH",
        )
    completed = checkpoint.completed_step_ids
    if len(completed) > len(expected_order) or completed != expected_order[: len(completed)]:
        _raise_validation_error(
            f"checkpoint completed_step_ids {completed} is not a prefix of execution_order {expected_order}",
            code="CHECKPOINT_MISMATCH",
        )


def _extract_receipt_fields(receipt: Any) -> dict[str, Any]:
    if isinstance(receipt, Mapping):
        return dict(receipt)
    return {
        "chain_provenance_sha384": receipt.chain_provenance_sha384,
        "step_outputs": receipt.step_outputs,
        "execution_order": receipt.execution_order,
    }


def compare_chain_replay(baseline: Any, resumed: Any) -> ReplayParityResult:
    """Compare two ChainExecutionReceipt objects for deterministic SHA-384 replay parity."""
    left = _extract_receipt_fields(baseline)
    right = _extract_receipt_fields(resumed)

    mismatches: list[str] = []

    prov_match = left.get("chain_provenance_sha384") == right.get("chain_provenance_sha384")
    if not prov_match:
        mismatches.append(
            f"chain_provenance_sha384 mismatch: {left.get('chain_provenance_sha384')!r} != {right.get('chain_provenance_sha384')!r}"
        )

    left_out_bytes = canonical_json_bytes(_normalize_json_value(left.get("step_outputs", {})))
    right_out_bytes = canonical_json_bytes(_normalize_json_value(right.get("step_outputs", {})))
    outputs_match = left_out_bytes == right_out_bytes
    if not outputs_match:
        mismatches.append("step_outputs mismatch between baseline and resumed runs")

    left_order = list(left.get("execution_order", []))
    right_order = list(right.get("execution_order", []))
    order_match = left_order == right_order
    if not order_match:
        mismatches.append(f"execution_order mismatch: {left_order!r} != {right_order!r}")

    return ReplayParityResult(
        matches=prov_match and outputs_match and order_match,
        chain_provenance_match=prov_match,
        step_outputs_match=outputs_match,
        execution_order_match=order_match,
        mismatches=mismatches,
    )


__all__ = [
    "CHECKPOINT_SCHEMA_VERSION",
    "ChainCheckpoint",
    "ReplayParityResult",
    "build_chain_checkpoint",
    "compare_chain_replay",
    "compute_checkpoint_sha384",
    "load_chain_checkpoint",
    "save_chain_checkpoint",
    "validate_checkpoint_for_chain",
]
