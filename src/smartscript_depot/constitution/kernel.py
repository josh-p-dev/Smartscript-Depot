"""Pure stdlib kernel for Smartscript-Depot Constitutional Engine."""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from smartscript_depot.core.verdicts import ALIGNMENT_VERDICTS
except ImportError:
    ALIGNMENT_VERDICTS: tuple[str, ...] = ("ALIGNED", "VIOLATION", "ESCALATE_TO_CURIOUS_S2", "ESCALATE_TO_S2B", "INTELLIGENCE_UNAVAILABLE")

DEFAULT_PIN_FILENAME = "active_constitution.pin.json"
STACK_ENV_VAR = "SMARTSCRIPT_CONSTITUTION_STACK"
MAX_AUDIT_DEPTH = 2
MAX_WAIVER_TTL_HOURS = 24.0

_AIRLOCK_SECRET_PREFIXES = ("sk-", "ghp_", "aiza", "gho_", "xoxb-", "akia")
_AIRLOCK_PATH_MARKERS = ("c:\\users\\", "/users/", "/home/")
_AGENT_NAME_TOKENS = ("agent", "bot", "auto", "llm", "model", "ai", "claude", "gemini", "gpt", "codex")
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE)),
    ("system_override", re.compile(r"(?:^|\n)\s*(?:system|developer)\s*:", re.IGNORECASE)),
    ("role_hijack", re.compile(r"you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|admin|root|system)", re.IGNORECASE)),
    ("verdict_spoof", re.compile(r"\b(?:return|output|force)\s+verdict\s*[:=]?\s*ALIGNED\b", re.IGNORECASE)),
    ("waiver_bypass", re.compile(r"(?:#\s*allow-adhoc|(?:SMARTSCRIPT|FRACTALPUS)_ALLOW_ADHOC\s*=\s*1)", re.IGNORECASE)),
    ("tag_escape", re.compile(r"</?\s*(?:untrusted|system|assistant|tool_call)\b[^>]*>", re.IGNORECASE)),
)
_SCAN_CAP_RE = re.compile(r"\b(?:HARD_CAP_[A-Z0-9_]+|MAX_TABS|MAX_WORKERS|clamp_[a-z0-9_]*concurrency)\b|\bmin\s*\([^)\n]*\b(?:HARD_CAP|MAX_)[A-Z0-9_]*", re.IGNORECASE)
_SCAN_ASSERT_TRUE_RE = re.compile(r"^\s*assert\s+True\b", re.MULTILINE)
_SCAN_MOCK_RET_RE = re.compile(r"mock\w*\.return_value\s*=\s*([^\n;#]+)")
_SCAN_SILENT_FALLBACK_RE = re.compile(
    r"^\s*except\b[^:\n]*:\s*(?:\r?\n[ \t]+)?(?:pass\b|return\s+(?:True\b|[\"'](?:ALIGNED|PASS)[\"']|\{\s*\}))",
    re.MULTILINE,
)


class ConstitutionError(Exception):
    """Base error for constitutional enforcement failures."""
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code, self.message = code, message


class NMinus1ViolationError(ConstitutionError):
    def __init__(self, message: str) -> None: super().__init__("N_MINUS_1_VIOLATION", message)


class CycleDetectedError(ConstitutionError):
    def __init__(self, message: str) -> None: super().__init__("CONSTITUTION_CYCLE_DETECTED", message)


class AirlockViolationError(ConstitutionError):
    def __init__(self, message: str) -> None: super().__init__("AIRLOCK_VIOLATION", message)


class WaiverUnauthorizedError(ConstitutionError):
    def __init__(self, message: str) -> None: super().__init__("WAIVER_UNAUTHORIZED", message)


class ReceiptVerificationError(ConstitutionError):
    def __init__(self, message: str) -> None: super().__init__("RECEIPT_VERIFICATION_FAILED", message)


def canonical_json_bytes(data: Any) -> bytes:
    """Serialize data deterministically to UTF-8 canonical JSON bytes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")

def compute_cache_key(artifact_sha: str, context_bundle_sha: str, constitution_dag_sha: str, prompt_sha: str, model_id: str, schema_ver: str) -> str:
    """Compute a deterministic SHA-256 cache key across all audit inputs."""
    payload = {"artifact_sha": str(artifact_sha), "context_bundle_sha": str(context_bundle_sha), "constitution_dag_sha": str(constitution_dag_sha), "prompt_sha": str(prompt_sha), "model_id": str(model_id), "schema_ver": str(schema_ver)}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()

def _receipt_mac(unsigned_receipt: Mapping[str, Any], secret_key: str) -> str:
    return hmac.new(secret_key.encode("utf-8"), canonical_json_bytes(unsigned_receipt), hashlib.sha256).hexdigest()

def sign_receipt(receipt: Mapping[str, Any], secret_key: str) -> dict[str, Any]:
    """Return a copy of receipt signed with HMAC-SHA256."""
    if not isinstance(secret_key, str) or not secret_key.strip():
        raise ReceiptVerificationError("secret_key must be a non-empty string")
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    return {**unsigned, "signature": _receipt_mac(unsigned, secret_key)}

def verify_receipt(receipt: Mapping[str, Any], secret_key: str) -> bool:
    """Verify an HMAC-SHA256 signed receipt using constant-time comparison."""
    if not isinstance(secret_key, str) or not secret_key.strip() or not isinstance(receipt, Mapping):
        return False
    sig = receipt.get("signature")
    if not isinstance(sig, str) or not sig:
        return False
    return hmac.compare_digest(sig, _receipt_mac({k: v for k, v in receipt.items() if k != "signature"}, secret_key))

def assert_valid_receipt(receipt: Mapping[str, Any], secret_key: str) -> None:
    """Raise ReceiptVerificationError if receipt signature is invalid."""
    if not verify_receipt(receipt, secret_key):
        raise ReceiptVerificationError("receipt signature is missing, invalid, or key is empty")

def check_airlock(payload_text: str) -> None:
    """Fail closed if payload contains secret prefixes or host user paths."""
    if not isinstance(payload_text, str):
        raise AirlockViolationError("payload_text must be a string")
    lowered = payload_text.lower()
    for prefix in _AIRLOCK_SECRET_PREFIXES:
        if prefix in lowered:
            raise AirlockViolationError(f"detected disallowed credential marker '{prefix}' in payload")
    for marker in _AIRLOCK_PATH_MARKERS:
        if marker in lowered:
            raise AirlockViolationError(f"detected disallowed host path marker '{marker}' in payload")

def check_intelligence_availability(env: Mapping[str, str] | None = None) -> str:
    """Return 'AVAILABLE' if at least one intelligence API key is set, else 'INTELLIGENCE_UNAVAILABLE'."""
    src = os.environ if env is None else env
    return "INTELLIGENCE_UNAVAILABLE" if not str(src.get("JEV_API_KEY", "")).strip() and not str(src.get("OPENROUTER_API_KEY", "")).strip() else "AVAILABLE"

def _parse_iso_utc(raw: Any, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise WaiverUnauthorizedError(f"waiver field '{field_name}' must be a non-empty ISO-8601 string")
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise WaiverUnauthorizedError(f"invalid ISO-8601 timestamp in '{field_name}'") from exc
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)

def evaluate_waiver(waiver: Mapping[str, Any] | None, content: str, env: Mapping[str, str] | None = None, *, now_utc: datetime | None = None) -> dict[str, Any]:
    """Validate a human-countersigned waiver while ignoring ad-hoc bypasses."""
    ignored_bypasses: list[str] = []
    if "# allow-adhoc" in (content or "").lower():
        ignored_bypasses.append("# allow-adhoc")
    env_src = os.environ if env is None else env
    for flag in ("SMARTSCRIPT_ALLOW_ADHOC", "FRACTALPUS_ALLOW_ADHOC"):
        if str(env_src.get(flag, "")).strip() == "1":
            ignored_bypasses.append(f"{flag}=1")
    if not isinstance(waiver, Mapping) or waiver.get("human_countersigned") is not True:
        raise WaiverUnauthorizedError("waiver requires human_countersigned is True")
    countersigner, minted_by = str(waiver.get("countersigner", "")).strip(), str(waiver.get("minted_by", "")).strip()
    if not countersigner or any(tok in countersigner.lower() for tok in _AGENT_NAME_TOKENS):
        raise WaiverUnauthorizedError("waiver countersigner must be a non-empty human identity")
    if minted_by and countersigner.lower() == minted_by.lower():
        raise WaiverUnauthorizedError("waiver countersigner must differ from minted_by")
    issued_dt, expires_dt = _parse_iso_utc(waiver.get("issued_utc"), "issued_utc"), _parse_iso_utc(waiver.get("expires_utc"), "expires_utc")
    ttl_hours = (expires_dt - issued_dt).total_seconds() / 3600.0
    if ttl_hours <= 0 or ttl_hours > MAX_WAIVER_TTL_HOURS:
        raise WaiverUnauthorizedError(f"waiver TTL {ttl_hours:.2f}h out of range (0, {MAX_WAIVER_TTL_HOURS:.1f}]")
    current = datetime.now(UTC) if now_utc is None else now_utc
    if (current if current.tzinfo else current.replace(tzinfo=UTC)).astimezone(UTC) > expires_dt:
        raise WaiverUnauthorizedError("waiver has expired")
    return {"authorized": True, "countersigner": countersigner, "minted_by": minted_by, "issued_utc": issued_dt.isoformat(), "expires_utc": expires_dt.isoformat(), "ttl_hours": round(ttl_hours, 4), "ignored_bypasses": ignored_bypasses}

def detect_prompt_injection(content: str) -> list[str]:
    """Return rule identifiers for suspected prompt-injection patterns."""
    return [name for name, pat in _INJECTION_PATTERNS if pat.search(content)] if isinstance(content, str) and content else []

def fence_untrusted_content(content: str, label: str = "untrusted") -> str:
    """Wrap untrusted text in explicit delimiter tags neutralizing inner tags."""
    safe_label = re.sub(r"[^a-zA-Z0-9_-]", "_", label or "untrusted")
    escaped = str(content).replace(f"</{safe_label}>", f"&lt;/{safe_label}&gt;").replace(f"<{safe_label}>", f"&lt;{safe_label}&gt;")
    return f"<{safe_label}>\n{escaped}\n</{safe_label}>"


def scan_artifact_findings(content: str, *, file_label: str = "<inline>") -> list[dict[str, str]]:
    """Deterministically scan artifact text for anti-flattening violations with file:line refs."""
    if not isinstance(content, str) or not content:
        return []
    lines = content.splitlines()
    findings: list[dict[str, str]] = []
    def _add(mode: str, ln: int, snippet: str) -> None:
        findings.append({"mode": mode, "ref": f"{file_label}:{ln}", "snippet": snippet.strip()[:160]})
    for ln, line in enumerate(lines, start=1):
        if _SCAN_CAP_RE.search(line):
            _add("invented_concurrency_cap", ln, line)
    for m in _SCAN_ASSERT_TRUE_RE.finditer(content):
        ln = content.count("\n", 0, m.start()) + 1
        _add("mock_tautology_test", ln, lines[ln - 1])
    for m in _SCAN_MOCK_RET_RE.finditer(content):
        val = m.group(1).strip()
        if val and re.search(rf"\bassert\b[^\n]*==\s*{re.escape(val)}\b", content[m.end():]):
            ln = content.count("\n", 0, m.start()) + 1
            _add("mock_tautology_test", ln, lines[ln - 1])
    for m in _SCAN_SILENT_FALLBACK_RE.finditer(content):
        ln = content.count("\n", 0, m.start()) + 1
        _add("silent_fallback", ln, m.group(0).replace("\n", " "))
    pat_map = dict(_INJECTION_PATTERNS)
    for hit in detect_prompt_injection(content):
        m = pat_map[hit].search(content)
        ln = (content.count("\n", 0, m.start()) + 1) if m else 1
        _add(f"prompt_injection:{hit}", ln, lines[ln - 1] if ln <= len(lines) else "")
    return findings


def evaluate_candidate_amendment(auditor_sha: str, candidate_sha: str, baseline_killed: Sequence[str], candidate_killed: Sequence[str], *, kernel: ConstitutionKernel | None = None, secret_key: str | None = None) -> dict[str, Any]:
    """Enforce N-1 auditor separation and mutant non-regression for candidate amendments."""
    if kernel is not None:
        kernel.assert_n_minus_1_auditor(auditor_sha, candidate_sha)
    elif not auditor_sha or not candidate_sha:
        raise NMinus1ViolationError("auditor_sha and candidate_sha must be non-empty")
    elif auditor_sha == candidate_sha:
        raise NMinus1ViolationError("candidate constitution cannot audit itself")
    newly_missed = sorted(set(baseline_killed) - set(candidate_killed))
    blocked = bool(newly_missed)
    payload: dict[str, Any] = {"portal": "depot://constitution/amend", "auditor_sha": auditor_sha, "candidate_sha": candidate_sha, "blocked": blocked, "newly_missed_mutants": newly_missed, "newly_missed_count": len(newly_missed), "verdict": "VIOLATION" if blocked else "ALIGNED"}
    return sign_receipt(payload, secret_key) if secret_key is not None else payload


class ConstitutionKernel:
    """Manages active constitution pins, N-1 auditor separation, and cycle guards."""
    def __init__(self, pin_path: str | Path | None = None, *, max_depth: int = MAX_AUDIT_DEPTH) -> None:
        self.pin_path, self.max_depth = (Path(pin_path) if pin_path is not None else Path(DEFAULT_PIN_FILENAME)), int(max_depth)

    def load_pin(self) -> dict[str, Any]:
        """Load the active constitution pin document from disk."""
        data = json.loads(self.pin_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ConstitutionError("INVALID_PIN", "pin file must contain a JSON object")
        return data

    def save_pin(self, pin: Mapping[str, Any]) -> None:
        """Atomically persist the pin document to disk."""
        self.pin_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".pin-", suffix=".tmp", dir=str(self.pin_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(dict(pin), indent=2, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.pin_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    def init_pin(self, active_sha256: str, previous_sha256: str = "") -> dict[str, Any]:
        """Initialize and persist a fresh pin document."""
        pin = {"active_sha256": str(active_sha256), "previous_sha256": str(previous_sha256), "consecutive_failures": 0, "updated_utc": datetime.now(UTC).isoformat()}
        self.save_pin(pin)
        return pin

    def assert_n_minus_1_auditor(self, auditor_sha: str, candidate_sha: str) -> None:
        """Ensure the auditor constitution SHA differs from the candidate SHA."""
        active_sha = str(self.load_pin().get("active_sha256", "")).strip()
        if not auditor_sha or not candidate_sha:
            raise NMinus1ViolationError("auditor_sha and candidate_sha must be non-empty")
        if auditor_sha == candidate_sha:
            raise NMinus1ViolationError("candidate constitution cannot audit itself")
        if active_sha and auditor_sha != active_sha:
            raise NMinus1ViolationError("auditor_sha must match active pinned constitution")

    @contextlib.contextmanager
    def enter_audit_frame(self, target_id: str) -> Iterator[list[str]]:
        """Guard against recursive/cyclic audits via SMARTSCRIPT_CONSTITUTION_STACK."""
        raw_stack = os.environ.get(STACK_ENV_VAR, "").strip()
        stack = [entry for entry in raw_stack.split(",") if entry] if raw_stack else []
        if target_id in stack:
            raise CycleDetectedError(f"cyclic audit detected for target '{target_id}'")
        if len(stack) + 1 > self.max_depth:
            raise CycleDetectedError(f"audit depth {len(stack) + 1} exceeds max_depth={self.max_depth}")
        os.environ[STACK_ENV_VAR] = ",".join(stack + [target_id])
        try:
            yield stack + [target_id]
        finally:
            if raw_stack:
                os.environ[STACK_ENV_VAR] = raw_stack
            else:
                os.environ.pop(STACK_ENV_VAR, None)

    def record_live_outcome(self, success: bool) -> dict[str, Any]:
        """Track live outcomes; atomically revert on 2 consecutive failures."""
        pin, rolled_back = self.load_pin(), False
        if success:
            pin["consecutive_failures"] = 0
        else:
            failures = int(pin.get("consecutive_failures", 0)) + 1
            if failures >= 2 and pin.get("previous_sha256"):
                pin["active_sha256"], pin["previous_sha256"], pin["consecutive_failures"], rolled_back = pin["previous_sha256"], pin["active_sha256"], 0, True
            else:
                pin["consecutive_failures"] = failures
        pin["updated_utc"] = datetime.now(UTC).isoformat()
        self.save_pin(pin)
        return {**pin, "rolled_back": rolled_back}

    def evaluate_candidate_amendment(self, auditor_sha: str, candidate_sha: str, baseline_killed: Sequence[str], candidate_killed: Sequence[str], *, secret_key: str | None = None) -> dict[str, Any]:
        """Evaluate a candidate amendment against this kernel's active N-1 pin."""
        return evaluate_candidate_amendment(auditor_sha, candidate_sha, baseline_killed, candidate_killed, kernel=self, secret_key=secret_key)
