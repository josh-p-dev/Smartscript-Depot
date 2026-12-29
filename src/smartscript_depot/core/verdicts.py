from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from smartscript_depot.core.canonical import (
    DEFAULT_HMAC_KEY,
    canonical_json_bytes,
    canonical_json_str,
    resolve_hmac_key,
    sign_hmac,
    verify_hmac,
)

__all__ = [
    "ALIGNMENT_VERDICTS",
    "AlignmentVerdict",
    "ConstitutionalVerdictV1",
    "SmartScriptRunReceipt",
    "canonical_json_bytes",
    "canonical_json_dumps",
    "compute_hmac_signature",
    "sign_hmac",
    "verify_hmac",
    "verify_hmac_signature",
]

ALIGNMENT_VERDICTS: tuple[str, ...] = (
    "ALIGNED",
    "VIOLATION",
    "ESCALATE_TO_CURIOUS_S2",
    "ESCALATE_TO_S2B",
    "INTELLIGENCE_UNAVAILABLE",
)

_DEFAULT_HMAC_KEY = DEFAULT_HMAC_KEY


class AlignmentVerdict(StrEnum):
    ALIGNED = "ALIGNED"
    VIOLATION = "VIOLATION"
    ESCALATE_TO_CURIOUS_S2 = "ESCALATE_TO_CURIOUS_S2"
    ESCALATE_TO_S2B = "ESCALATE_TO_S2B"
    INTELLIGENCE_UNAVAILABLE = "INTELLIGENCE_UNAVAILABLE"


def canonical_json_dumps(value: Any) -> str:
    """Serialize *value* deterministically as canonical JSON."""
    return canonical_json_str(value)


def _resolve_hmac_key(key: str | bytes | None = None) -> bytes:
    return resolve_hmac_key(key, allow_default=True)


def compute_hmac_signature(payload: Any, key: str | bytes | None = None) -> str:
    """Compute hex-encoded HMAC-SHA256 signature over canonical JSON of *payload*."""
    return sign_hmac(payload, key=key, allow_default=True)


def verify_hmac_signature(payload: Any, signature: str, key: str | bytes | None = None) -> bool:
    """Verify an HMAC-SHA256 hex *signature* in constant time."""
    return verify_hmac(payload, signature, key=key, allow_default=True)


@dataclass
class ConstitutionalVerdictV1:
    """Structured constitutional alignment verdict emitted by S1/S2 gates."""

    verdict: str = AlignmentVerdict.ALIGNED.value
    g8_action: str = "proceed"
    constitution_sha256: str = ""
    target_sha256: str = ""
    provenance: str = "s0_deterministic"
    evidence_refs: list[str] = field(default_factory=list)
    flattening_modes_detected: list[str] = field(default_factory=list)
    escalation_stage: str = "none"
    ancestral_guidance: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.verdict, AlignmentVerdict):
            self.verdict = self.verdict.value
        elif self.verdict not in ALIGNMENT_VERDICTS:
            msg = f"Invalid alignment verdict {self.verdict!r}; expected one of {ALIGNMENT_VERDICTS}"
            raise ValueError(msg)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "g8_action": self.g8_action,
            "constitution_sha256": self.constitution_sha256,
            "target_sha256": self.target_sha256,
            "provenance": self.provenance,
            "evidence_refs": list(self.evidence_refs),
            "flattening_modes_detected": list(self.flattening_modes_detected),
            "escalation_stage": self.escalation_stage,
            "ancestral_guidance": self.ancestral_guidance,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConstitutionalVerdictV1:
        return cls(
            verdict=str(data.get("verdict", AlignmentVerdict.ALIGNED.value)),
            g8_action=str(data.get("g8_action", "proceed")),
            constitution_sha256=str(data.get("constitution_sha256", "")),
            target_sha256=str(data.get("target_sha256", "")),
            provenance=str(data.get("provenance", "s0_deterministic")),
            evidence_refs=list(data.get("evidence_refs") or []),
            flattening_modes_detected=list(data.get("flattening_modes_detected") or []),
            escalation_stage=str(data.get("escalation_stage", "none")),
            ancestral_guidance=str(data.get("ancestral_guidance", "")),
        )


@dataclass
class SmartScriptRunReceipt:
    """Signed execution receipt for a SmartScript or DAG run."""

    script_id: str
    run_id: str
    status: str
    provenance: str
    verdict: ConstitutionalVerdictV1 | dict[str, Any] | None = None
    step_receipts: list[dict[str, Any]] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)
    hmac_signature: str = ""

    def _unsigned_payload(self) -> dict[str, Any]:
        verdict_dict: dict[str, Any] | None
        if isinstance(self.verdict, ConstitutionalVerdictV1):
            verdict_dict = self.verdict.to_dict()
        elif isinstance(self.verdict, dict):
            verdict_dict = dict(self.verdict)
        else:
            verdict_dict = None
        return {
            "script_id": self.script_id,
            "run_id": self.run_id,
            "status": self.status,
            "provenance": self.provenance,
            "verdict": verdict_dict,
            "step_receipts": list(self.step_receipts),
            "outputs": dict(self.outputs),
        }

    def sign(self, key: str | bytes | None = None) -> str:
        """Compute and store HMAC-SHA256 signature over the unsigned receipt payload."""
        self.hmac_signature = compute_hmac_signature(self._unsigned_payload(), key=key)
        return self.hmac_signature

    def verify_signature(self, key: str | bytes | None = None) -> bool:
        """Verify stored HMAC-SHA256 signature against the unsigned receipt payload."""
        return verify_hmac_signature(self._unsigned_payload(), self.hmac_signature, key=key)

    def to_dict(self) -> dict[str, Any]:
        data = self._unsigned_payload()
        data["hmac_signature"] = self.hmac_signature
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SmartScriptRunReceipt:
        raw_verdict = data.get("verdict")
        verdict: ConstitutionalVerdictV1 | dict[str, Any] | None
        if isinstance(raw_verdict, ConstitutionalVerdictV1):
            verdict = raw_verdict
        elif isinstance(raw_verdict, dict) and raw_verdict.get("verdict") in ALIGNMENT_VERDICTS:
            verdict = ConstitutionalVerdictV1.from_dict(raw_verdict)
        elif isinstance(raw_verdict, dict):
            verdict = dict(raw_verdict)
        else:
            verdict = None
        return cls(
            script_id=str(data.get("script_id", "")),
            run_id=str(data.get("run_id", "")),
            status=str(data.get("status", "")),
            provenance=str(data.get("provenance", "")),
            verdict=verdict,
            step_receipts=list(data.get("step_receipts") or []),
            outputs=dict(data.get("outputs") or {}),
            hmac_signature=str(data.get("hmac_signature", "")),
        )
