"""Tamper-evident SHA-384 verdict provenance ledger and deterministic replay crucible."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.core.canonical import canonical_json_bytes
from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,
    AlignmentVerdict,
    ConstitutionalVerdictV1,
)

__all__ = [
    "GENESIS_VERDICT_CHAIN_SHA384",
    "VERDICT_LEDGER_SCHEMA_VERSION",
    "VerdictLedgerEntry",
    "VerdictLedgerVerificationResult",
    "VerdictProvenanceCrucibleReceipt",
    "append_verdict_ledger_entry",
    "replay_verdict_ledger",
    "run_verdict_provenance_crucible",
    "verify_verdict_ledger_chain",
]

VERDICT_LEDGER_SCHEMA_VERSION = "verdict_provenance_ledger.v1"
GENESIS_VERDICT_CHAIN_SHA384 = "0" * 96

_SHA384_HEX_LEN = 96
_HEX_CHARS = frozenset("0123456789abcdef")

AdmissionInput = Mapping[str, Any] | bytes | str
VerdictLike = ConstitutionalVerdictV1 | Mapping[str, Any]
VerdictEvaluator = Callable[[AdmissionInput], VerdictLike]


def _is_sha384_hex(digest: Any) -> bool:
    return (
        isinstance(digest, str)
        and len(digest) == _SHA384_HEX_LEN
        and all(ch in _HEX_CHARS for ch in digest)
    )


def _compute_input_digest_sha384(admission_input: AdmissionInput) -> str:
    if isinstance(admission_input, bytes):
        return hashlib.sha384(admission_input).hexdigest()
    if isinstance(admission_input, str):
        return hashlib.sha384(admission_input.encode("utf-8")).hexdigest()
    if isinstance(admission_input, Mapping):
        return hashlib.sha384(canonical_json_bytes(dict(admission_input))).hexdigest()
    msg = f"Unsupported admission_input type: {type(admission_input).__name__}"
    raise TypeError(msg)


def _normalize_verdict(verdict: VerdictLike) -> dict[str, Any]:
    if isinstance(verdict, ConstitutionalVerdictV1):
        return verdict.to_dict()
    if not isinstance(verdict, Mapping):
        msg = f"Unsupported verdict type: {type(verdict).__name__}"
        raise TypeError(msg)
    raw_label = verdict.get("verdict")
    if isinstance(raw_label, AlignmentVerdict):
        label = raw_label.value
    elif isinstance(raw_label, str):
        label = raw_label
    else:
        msg = f"Missing or non-string alignment verdict: {raw_label!r}"
        raise TypeError(msg)
    if label not in ALIGNMENT_VERDICTS:
        msg = f"Invalid alignment verdict {label!r}; expected one of {ALIGNMENT_VERDICTS}"
        raise ValueError(msg)
    normalized_input = dict(verdict)
    normalized_input["verdict"] = label
    return ConstitutionalVerdictV1.from_dict(normalized_input).to_dict()


def _is_exact_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _fail_result(
    checked_entries: int,
    tampered_index: int | None,
    head_sha384: str,
    code: str,
    detail: str | None = None,
) -> VerdictLedgerVerificationResult:
    reasons = (code,) if detail is None else (code, detail)
    return VerdictLedgerVerificationResult(
        valid=False,
        checked_entries=checked_entries,
        tampered_index=tampered_index,
        head_sha384=head_sha384,
        reason=code,
        reasons=reasons,
    )


@dataclass(frozen=True)
class VerdictLedgerEntry:
    """Immutable SHA-384 chained verdict provenance ledger entry."""

    sequence_index: int
    admission_id: str
    pack_id: str
    input_digest_sha384: str
    verdict: dict[str, Any]
    previous_entry_sha384: str
    recorded_utc: str
    entry_sha384: str

    def _unsigned_payload(self) -> dict[str, Any]:
        return {
            "sequence_index": self.sequence_index,
            "admission_id": self.admission_id,
            "pack_id": self.pack_id,
            "input_digest_sha384": self.input_digest_sha384,
            "verdict": self.verdict,
            "previous_entry_sha384": self.previous_entry_sha384,
            "recorded_utc": self.recorded_utc,
        }

    def compute_entry_sha384(self) -> str:
        """Compute canonical lowercase hex SHA-384 digest over all unsigned entry fields."""
        return hashlib.sha384(canonical_json_bytes(self._unsigned_payload())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this entry."""
        data = self._unsigned_payload()
        data["verdict"] = dict(self.verdict)
        data["entry_sha384"] = self.entry_sha384
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerdictLedgerEntry:
        """Construct a ``VerdictLedgerEntry`` from a mapping, validating required fields."""
        if not isinstance(data, Mapping):
            msg = "VerdictLedgerEntry data must be a mapping"
            raise TypeError(msg)
        raw_index = data.get("sequence_index")
        if not _is_exact_int(raw_index):
            msg = f"Invalid sequence_index: {raw_index!r}"
            raise ValueError(msg)
        admission_id = data.get("admission_id")
        pack_id = data.get("pack_id")
        input_digest = data.get("input_digest_sha384")
        previous_sha384 = data.get("previous_entry_sha384")
        recorded_utc = data.get("recorded_utc")
        entry_sha384 = data.get("entry_sha384")
        raw_verdict = data.get("verdict")
        if not isinstance(admission_id, str) or not isinstance(pack_id, str):
            msg = "admission_id and pack_id must be strings"
            raise TypeError(msg)
        if not isinstance(input_digest, str) or not isinstance(previous_sha384, str):
            msg = "input_digest_sha384 and previous_entry_sha384 must be strings"
            raise TypeError(msg)
        if not isinstance(recorded_utc, str) or not isinstance(entry_sha384, str):
            msg = "recorded_utc and entry_sha384 must be strings"
            raise TypeError(msg)
        if not isinstance(raw_verdict, Mapping):
            msg = "verdict must be a mapping"
            raise TypeError(msg)
        return cls(
            sequence_index=raw_index,
            admission_id=admission_id,
            pack_id=pack_id,
            input_digest_sha384=input_digest,
            verdict=dict(raw_verdict),
            previous_entry_sha384=previous_sha384,
            recorded_utc=recorded_utc,
            entry_sha384=entry_sha384,
        )


@dataclass(frozen=True)
class VerdictLedgerVerificationResult:
    """Result of verifying or replaying a SHA-384 verdict provenance ledger."""

    valid: bool
    checked_entries: int
    tampered_index: int | None
    head_sha384: str
    reason: str
    reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this result."""
        return {
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "tampered_index": self.tampered_index,
            "head_sha384": self.head_sha384,
            "reason": self.reason,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class VerdictProvenanceCrucibleReceipt:
    """Immutable receipt capturing verdict provenance crucible execution results."""

    passed: bool
    schema_version: str
    entry_count: int
    replay_matches: int
    replay_parity_pct: float
    chain_valid: bool
    tamper_probe_caught: bool
    head_sha384: str
    tampered_index: int | None
    reason: str
    reasons: tuple[str, ...]
    completed_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation of this receipt."""
        return {
            "passed": self.passed,
            "schema_version": self.schema_version,
            "entry_count": self.entry_count,
            "replay_matches": self.replay_matches,
            "replay_parity_pct": self.replay_parity_pct,
            "chain_valid": self.chain_valid,
            "tamper_probe_caught": self.tamper_probe_caught,
            "head_sha384": self.head_sha384,
            "tampered_index": self.tampered_index,
            "reason": self.reason,
            "reasons": list(self.reasons),
            "completed_utc": self.completed_utc,
        }


def append_verdict_ledger_entry(
    ledger: Sequence[VerdictLedgerEntry],
    *,
    admission_id: str,
    pack_id: str,
    admission_input: AdmissionInput,
    verdict: VerdictLike,
    recorded_utc: str | None = None,
) -> VerdictLedgerEntry:
    """Create and return the next SHA-384 chained ``VerdictLedgerEntry``."""
    if not admission_id or not isinstance(admission_id, str):
        msg = "admission_id must be a non-empty string"
        raise ValueError(msg)
    if not pack_id or not isinstance(pack_id, str):
        msg = "pack_id must be a non-empty string"
        raise ValueError(msg)

    sequence_index = len(ledger)
    if sequence_index == 0:
        previous_sha384 = GENESIS_VERDICT_CHAIN_SHA384
    else:
        tail = ledger[-1]
        if tail.sequence_index != sequence_index - 1:
            msg = (
                f"Cannot append to non-contiguous ledger: tail sequence_index="
                f"{tail.sequence_index}, expected {sequence_index - 1}"
            )
            raise ValueError(msg)
        previous_sha384 = tail.entry_sha384

    input_digest = _compute_input_digest_sha384(admission_input)
    canonical_verdict = _normalize_verdict(verdict)
    timestamp = recorded_utc if recorded_utc is not None else datetime.now(UTC).isoformat()

    provisional = VerdictLedgerEntry(
        sequence_index=sequence_index,
        admission_id=admission_id,
        pack_id=pack_id,
        input_digest_sha384=input_digest,
        verdict=canonical_verdict,
        previous_entry_sha384=previous_sha384,
        recorded_utc=timestamp,
        entry_sha384="",
    )
    return VerdictLedgerEntry(
        sequence_index=provisional.sequence_index,
        admission_id=provisional.admission_id,
        pack_id=provisional.pack_id,
        input_digest_sha384=provisional.input_digest_sha384,
        verdict=provisional.verdict,
        previous_entry_sha384=provisional.previous_entry_sha384,
        recorded_utc=provisional.recorded_utc,
        entry_sha384=provisional.compute_entry_sha384(),
    )


def _validate_single_entry(
    entry: VerdictLedgerEntry,
    idx: int,
    expected_prev: str,
) -> VerdictLedgerVerificationResult | None:
    if not _is_exact_int(entry.sequence_index) or entry.sequence_index != idx:
        return _fail_result(
            idx,
            idx,
            expected_prev,
            "SEQUENCE_GAP",
            f"entry {idx} has sequence_index={entry.sequence_index!r}",
        )
    if not entry.admission_id or not entry.pack_id or not entry.recorded_utc:
        return _fail_result(idx, idx, expected_prev, "MALFORMED_ENTRY", f"entry {idx} has empty metadata")
    if not _is_sha384_hex(entry.input_digest_sha384):
        return _fail_result(
            idx,
            idx,
            expected_prev,
            "INVALID_INPUT_DIGEST",
            f"entry {idx} has malformed input_digest_sha384",
        )
    try:
        _normalize_verdict(entry.verdict)
    except (TypeError, ValueError) as exc:
        return _fail_result(idx, idx, expected_prev, "INVALID_VERDICT", str(exc))
    if not _is_sha384_hex(entry.previous_entry_sha384) or not hmac.compare_digest(
        entry.previous_entry_sha384,
        expected_prev,
    ):
        return _fail_result(
            idx,
            idx,
            expected_prev,
            "BROKEN_CHAIN_LINK",
            f"entry {idx} previous_entry_sha384 does not match expected link",
        )
    expected_entry_sha384 = entry.compute_entry_sha384()
    if not _is_sha384_hex(entry.entry_sha384) or not hmac.compare_digest(
        entry.entry_sha384,
        expected_entry_sha384,
    ):
        return _fail_result(
            idx,
            idx,
            expected_prev,
            "ENTRY_HASH_MISMATCH",
            f"entry {idx} entry_sha384 does not match computed digest",
        )
    return None


def _coerce_entry(item: VerdictLedgerEntry | Mapping[str, Any]) -> VerdictLedgerEntry:
    if isinstance(item, VerdictLedgerEntry):
        return item
    return VerdictLedgerEntry.from_dict(item)


def verify_verdict_ledger_chain(
    entries: Sequence[VerdictLedgerEntry | Mapping[str, Any]],
) -> VerdictLedgerVerificationResult:
    """Verify full SHA-384 chain integrity of a verdict provenance ledger fail-closed."""
    if not entries:
        return _fail_result(0, None, GENESIS_VERDICT_CHAIN_SHA384, "EMPTY_LEDGER")

    expected_prev = GENESIS_VERDICT_CHAIN_SHA384
    for idx, raw_item in enumerate(entries):
        try:
            entry = _coerce_entry(raw_item)
        except (TypeError, ValueError, KeyError) as exc:
            return _fail_result(idx, idx, expected_prev, "MALFORMED_ENTRY", str(exc))

        failure = _validate_single_entry(entry, idx, expected_prev)
        if failure is not None:
            return failure
        expected_prev = entry.entry_sha384

    return VerdictLedgerVerificationResult(
        valid=True,
        checked_entries=len(entries),
        tampered_index=None,
        head_sha384=expected_prev,
        reason="OK",
        reasons=(),
    )


def replay_verdict_ledger(
    entries: Sequence[VerdictLedgerEntry | Mapping[str, Any]],
    admission_inputs: Sequence[AdmissionInput],
    evaluator: VerdictEvaluator,
) -> VerdictLedgerVerificationResult:
    """Verify chain integrity and deterministically replay every entry against *evaluator*."""
    chain_result = verify_verdict_ledger_chain(entries)
    if not chain_result.valid:
        return chain_result

    if len(admission_inputs) != len(entries):
        return _fail_result(
            0,
            min(len(admission_inputs), len(entries)),
            chain_result.head_sha384,
            "REPLAY_INPUT_COUNT_MISMATCH",
            f"expected {len(entries)} inputs, received {len(admission_inputs)}",
        )

    for idx, (raw_item, admission_input) in enumerate(zip(entries, admission_inputs, strict=True)):
        entry = _coerce_entry(raw_item)
        try:
            actual_input_digest = _compute_input_digest_sha384(admission_input)
        except TypeError as exc:
            return _fail_result(idx, idx, chain_result.head_sha384, "REPLAY_INPUT_DIGEST_MISMATCH", str(exc))
        if not hmac.compare_digest(actual_input_digest, entry.input_digest_sha384):
            return _fail_result(
                idx,
                idx,
                chain_result.head_sha384,
                "REPLAY_INPUT_DIGEST_MISMATCH",
                f"entry {idx} replay input digest differs from ledger record",
            )
        try:
            replayed_verdict = _normalize_verdict(evaluator(admission_input))
            recorded_verdict = _normalize_verdict(entry.verdict)
        except (TypeError, ValueError) as exc:
            return _fail_result(idx, idx, chain_result.head_sha384, "REPLAY_INVALID_VERDICT", str(exc))

        if not hmac.compare_digest(
            canonical_json_bytes(replayed_verdict),
            canonical_json_bytes(recorded_verdict),
        ):
            return _fail_result(
                idx,
                idx,
                chain_result.head_sha384,
                "REPLAY_VERDICT_DRIFT",
                f"entry {idx} replayed verdict differs from recorded ledger verdict",
            )

    return VerdictLedgerVerificationResult(
        valid=True,
        checked_entries=len(entries),
        tampered_index=None,
        head_sha384=chain_result.head_sha384,
        reason="OK",
        reasons=(),
    )


def _default_crucible_cases() -> list[dict[str, Any]]:
    return [
        {
            "admission_id": "adm-0001",
            "pack_id": "depot://library/public-hygiene-scrubber",
            "admission_input": {
                "pack_id": "depot://library/public-hygiene-scrubber",
                "action": "admit",
                "risk_band": "low",
                "signed": True,
                "policy_violations": [],
            },
        },
        {
            "admission_id": "adm-0002",
            "pack_id": "depot://library/unverified-shell-hook",
            "admission_input": {
                "pack_id": "depot://library/unverified-shell-hook",
                "action": "admit",
                "risk_band": "high",
                "signed": False,
                "policy_violations": ["unsigned_artifact"],
            },
        },
        {
            "admission_id": "adm-0003",
            "pack_id": "depot://library/ci-failure-triage",
            "admission_input": {
                "pack_id": "depot://library/ci-failure-triage",
                "action": "admit",
                "risk_band": "ambiguous",
                "signed": True,
                "policy_violations": [],
            },
        },
        {
            "admission_id": "adm-0004",
            "pack_id": "depot://library/release-asset-verifier",
            "admission_input": {
                "pack_id": "depot://library/release-asset-verifier",
                "action": "admit",
                "risk_band": "critical_escalation",
                "signed": True,
                "policy_violations": [],
            },
        },
    ]


def _default_verdict_evaluator(admission_input: AdmissionInput) -> ConstitutionalVerdictV1:
    payload: Mapping[str, Any]
    if isinstance(admission_input, Mapping):
        payload = admission_input
    else:
        payload = {"raw": str(admission_input)}

    target_sha256 = hashlib.sha256(canonical_json_bytes(dict(payload))).hexdigest()
    constitution_sha256 = hashlib.sha256(b"smartscript-depot-constitution-v1").hexdigest()
    violations = list(payload.get("policy_violations") or [])
    risk_band = str(payload.get("risk_band", "low"))

    if violations or not bool(payload.get("signed", True)):
        return ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.VIOLATION.value,
            g8_action="block",
            constitution_sha256=constitution_sha256,
            target_sha256=target_sha256,
            provenance="s0_deterministic",
            evidence_refs=[str(v) for v in violations] or ["unsigned_artifact"],
            escalation_stage="none",
        )
    if risk_band == "ambiguous":
        return ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.ESCALATE_TO_CURIOUS_S2.value,
            g8_action="escalate",
            constitution_sha256=constitution_sha256,
            target_sha256=target_sha256,
            provenance="s1_deterministic_policy",
            evidence_refs=["risk_band:ambiguous"],
            escalation_stage="curious_s2",
        )
    if risk_band == "critical_escalation":
        return ConstitutionalVerdictV1(
            verdict=AlignmentVerdict.ESCALATE_TO_S2B.value,
            g8_action="escalate",
            constitution_sha256=constitution_sha256,
            target_sha256=target_sha256,
            provenance="s1_deterministic_policy",
            evidence_refs=["risk_band:critical_escalation"],
            escalation_stage="s2b",
        )
    return ConstitutionalVerdictV1(
        verdict=AlignmentVerdict.ALIGNED.value,
        g8_action="proceed",
        constitution_sha256=constitution_sha256,
        target_sha256=target_sha256,
        provenance="s0_deterministic",
        evidence_refs=["signed:true"],
        escalation_stage="none",
    )


def _run_tamper_probe(ledger: Sequence[VerdictLedgerEntry]) -> bool:
    if not ledger:
        return False
    probe_index = min(1, len(ledger) - 1)
    tampered_entries = list(ledger)
    target = tampered_entries[probe_index]
    mutated_verdict = dict(target.verdict)
    original_label = str(mutated_verdict.get("verdict", AlignmentVerdict.ALIGNED.value))
    mutated_verdict["verdict"] = (
        AlignmentVerdict.VIOLATION.value
        if original_label == AlignmentVerdict.ALIGNED.value
        else AlignmentVerdict.ALIGNED.value
    )
    tampered_entries[probe_index] = VerdictLedgerEntry(
        sequence_index=target.sequence_index,
        admission_id=target.admission_id,
        pack_id=target.pack_id,
        input_digest_sha384=target.input_digest_sha384,
        verdict=mutated_verdict,
        previous_entry_sha384=target.previous_entry_sha384,
        recorded_utc=target.recorded_utc,
        entry_sha384=target.entry_sha384,
    )
    probe_result = verify_verdict_ledger_chain(tampered_entries)
    return (not probe_result.valid) and probe_result.tampered_index == probe_index


def run_verdict_provenance_crucible(
    cases: Sequence[Mapping[str, Any]] | None = None,
    *,
    evaluator: VerdictEvaluator | None = None,
    run_tamper_probe: bool = True,
) -> VerdictProvenanceCrucibleReceipt:
    """Build a SHA-384 verdict ledger, verify chain integrity, replay deterministically, and probe tampering."""
    active_cases = list(cases) if cases is not None else _default_crucible_cases()
    active_evaluator = evaluator if evaluator is not None else _default_verdict_evaluator

    ledger: list[VerdictLedgerEntry] = []
    admission_inputs: list[AdmissionInput] = []
    for idx, case in enumerate(active_cases):
        admission_input: AdmissionInput = case.get("admission_input", case)
        admission_id = str(case.get("admission_id", f"adm-{idx:04d}"))
        pack_id = str(case.get("pack_id", f"depot://crucible/case-{idx:04d}"))
        verdict = active_evaluator(admission_input)
        entry = append_verdict_ledger_entry(
            ledger,
            admission_id=admission_id,
            pack_id=pack_id,
            admission_input=admission_input,
            verdict=verdict,
        )
        ledger.append(entry)
        admission_inputs.append(admission_input)

    chain_result = verify_verdict_ledger_chain(ledger)
    replay_result = (
        replay_verdict_ledger(ledger, admission_inputs, active_evaluator)
        if chain_result.valid
        else chain_result
    )

    entry_count = len(ledger)
    replay_matches = entry_count if replay_result.valid else replay_result.checked_entries
    replay_parity_pct = (replay_matches / entry_count * 100.0) if entry_count > 0 else 0.0

    tamper_probe_caught = _run_tamper_probe(ledger) if run_tamper_probe else False
    reasons: list[str] = []
    if not chain_result.valid:
        reasons.append(chain_result.reason)
    elif not replay_result.valid:
        reasons.append(replay_result.reason)
    if run_tamper_probe and not tamper_probe_caught:
        reasons.append("TAMPER_PROBE_NOT_CAUGHT")

    passed = chain_result.valid and replay_result.valid and (tamper_probe_caught if run_tamper_probe else True)
    tampered_index = (
        chain_result.tampered_index
        if not chain_result.valid
        else replay_result.tampered_index
    )

    return VerdictProvenanceCrucibleReceipt(
        passed=passed,
        schema_version=VERDICT_LEDGER_SCHEMA_VERSION,
        entry_count=entry_count,
        replay_matches=replay_matches,
        replay_parity_pct=replay_parity_pct,
        chain_valid=chain_result.valid,
        tamper_probe_caught=tamper_probe_caught,
        head_sha384=chain_result.head_sha384,
        tampered_index=tampered_index,
        reason="OK" if passed else reasons[0],
        reasons=tuple(reasons),
        completed_utc=datetime.now(UTC).isoformat(),
    )
