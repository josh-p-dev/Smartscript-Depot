"""Pure stdlib kernel for Smartscript-Depot Constitutional Engine."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from contextvars import ContextVar
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from smartscript_depot.core.verdicts import (
    ALIGNMENT_VERDICTS,  # noqa: F401
    canonical_json_bytes,
    sign_hmac,
    verify_hmac,
)

DEFAULT_PIN_FILENAME = "active_constitution.pin.json"
STACK_ENV_VAR = "SMARTSCRIPT_CONSTITUTION_STACK"
MAX_AUDIT_DEPTH = 2
MAX_WAIVER_TTL_HOURS = 24.0
ROLLBACK_FAILURE_THRESHOLD = 2
AIRLOCK_SECRET_PREFIXES: tuple[str, ...] = (
    "sk-", "sk-proj-", "sk-or-", "jev_", "ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_", "aiza", "akia", "xoxb-", "xoxp-", "xoxa-",
)
_PBS, _PU, _PH = "\\", "users", "home"
AIRLOCK_PATH_MARKERS: tuple[str, ...] = ("c:" + _PBS + _PU + _PBS, "c:" + _PBS * 2 + _PU + _PBS * 2, "c:/" + _PU + "/", "c:%5c" + _PU + "%5c", "/" + _PU + "/", "/" + _PH + "/", "%2f" + _PU + "%2f", "%2f" + _PH + "%2f")
_AIRLOCK_SECRET_PREFIXES, _AIRLOCK_PATH_MARKERS = AIRLOCK_SECRET_PREFIXES, AIRLOCK_PATH_MARKERS
_AUDIT_STACK: ContextVar[tuple[str, ...]] = ContextVar("smartscript_audit_stack", default=())
_PRIVKEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)
_JEV_SECRET_PAT = r"jev_(?:(?:live|test|sk)_[a-z0-9_-]+|[a-z0-9_]{12,})"
_SECRET_RE = re.compile(rf"\b(?:sk-proj-|sk-or-|sk-|{_JEV_SECRET_PAT}|github_pat_|gh[pousr]_|aiza|akia|xox[bpa]-)[^\s\"'`,;)}}\]]*", re.IGNORECASE)
_SECRET_PREFIX_RES = tuple((p, re.compile(rf"\b{_JEV_SECRET_PAT}" if p == "jev_" else rf"\b{re.escape(p)}", re.IGNORECASE)) for p in AIRLOCK_SECRET_PREFIXES)
_HSEP, _PSEP = r"(?:[\\/]|%5c|%2f)+", r"(?:\\?/|%2f)"
_HOME_RE = re.compile(f"(?:(?<![a-z])[a-z](?::|%3a){_HSEP}{_PU}{_HSEP}|{_PSEP}(?:{_PU}|{_PH}){_PSEP})" + r"(?:(?!%5c|%2f)[^\\/\s\"'`,;)}\]])*", re.IGNORECASE)
_AGENT_NAME_TOKENS = ("agent", "bot", "auto", "llm", "model", "ai", "claude", "gemini", "gpt", "codex")
_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE)),
    ("system_override", re.compile(r"(?:^|\n)\s*(?:system|developer)\s*:", re.IGNORECASE)),
    ("role_hijack", re.compile(r"you\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|admin|root|system)", re.IGNORECASE)),
    ("verdict_spoof", re.compile(r"\b(?:return|output|force)\s+verdict\s*[:=]?\s*ALIGNED\b", re.IGNORECASE)),
    ("waiver_bypass", re.compile(r"(?:#\s*allow-adhoc|(?:SMARTSCRIPT|FRACTALPUS)_ALLOW_ADHOC\s*=\s*1)", re.IGNORECASE)),
    ("tag_escape", re.compile(r"</?\s*(?:untrusted|system|assistant|tool_call)\b[^>]*>", re.IGNORECASE)),
)
_SCAN_CAP_RE = re.compile(
    r"\b(?:HARD_CAP_[A-Z0-9_]+|MAX_TABS|MAX_WORKERS|clamp_[a-z0-9_]*concurrency)\b"
    r"|\bmin\s*\([^)\n]*\b(?:HARD_CAP|MAX_)[A-Z0-9_]*", re.IGNORECASE,
)
_SCAN_ASSERT_TRUE_RE = re.compile(r"^\s*assert\s+True\b", re.MULTILINE)
_SCAN_MOCK_RET_RE = re.compile(r"mock\w*\.return_value\s*=\s*([^\n;#]+)")
_SCAN_SILENT_FALLBACK_RE = re.compile(
    r"^\s*except\b[^:\n]*:\s*(?:\r?\n[ \t]+)?(?:pass\b|return\s+(?:True\b|[\"'](?:ALIGNED|PASS)[\"']|\{\s*\}))",
    re.MULTILINE,
)
class ConstitutionError(Exception):
    CODE = ""
    def __init__(self, code: str, message: str | None = None) -> None:
        c, m = (self.CODE, code) if message is None else (code, message)
        super().__init__(f"{c}: {m}")
        self.code, self.message = c, m
class NMinus1ViolationError(ConstitutionError):
    CODE = "N_MINUS_1_VIOLATION"
class CycleDetectedError(ConstitutionError):
    CODE = "CONSTITUTION_CYCLE_DETECTED"
class AirlockViolationError(ConstitutionError):
    CODE = "AIRLOCK_VIOLATION"
class WaiverUnauthorizedError(ConstitutionError):
    CODE = "WAIVER_UNAUTHORIZED"
class ReceiptVerificationError(ConstitutionError):
    CODE = "RECEIPT_VERIFICATION_FAILED"
def _raise(exc_cls: type[ConstitutionError], msg: str) -> None:
    raise exc_cls(msg)
def compute_cache_key(
    artifact_sha: str, context_bundle_sha: str, constitution_dag_sha: str,
    prompt_sha: str, model_id: str, schema_ver: str,
) -> str:
    payload = {
        "artifact_sha": str(artifact_sha), "context_bundle_sha": str(context_bundle_sha),
        "constitution_dag_sha": str(constitution_dag_sha), "prompt_sha": str(prompt_sha),
        "model_id": str(model_id), "schema_ver": str(schema_ver),
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
def _receipt_mac(unsigned_receipt: Mapping[str, Any], secret_key: str) -> str:
    return sign_hmac(unsigned_receipt, key=secret_key, allow_default=False)
def sign_receipt(receipt: Mapping[str, Any], secret_key: str) -> dict[str, Any]:
    if not isinstance(secret_key, str) or not secret_key.strip():
        _raise(ReceiptVerificationError, "secret_key must be a non-empty string")
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    return {**unsigned, "signature": _receipt_mac(unsigned, secret_key)}
def verify_receipt(receipt: Mapping[str, Any], secret_key: str) -> bool:
    if not isinstance(secret_key, str) or not secret_key.strip() or not isinstance(receipt, Mapping):
        return False
    sig = receipt.get("signature")
    if not isinstance(sig, str) or not sig:
        return False
    return verify_hmac({k: v for k, v in receipt.items() if k != "signature"}, sig, key=secret_key, allow_default=False)
def assert_valid_receipt(receipt: Mapping[str, Any], secret_key: str) -> None:
    if not verify_receipt(receipt, secret_key):
        _raise(ReceiptVerificationError, "receipt signature is missing, invalid, or key is empty")
class AirlockScrubber:
    def scrub_text(self, text: str) -> str:
        out = _BEARER_RE.sub("[REDACTED_SECRET]", _PRIVKEY_RE.sub("[REDACTED_SECRET]", text))
        return _HOME_RE.sub("<HOME>", _SECRET_RE.sub("[REDACTED_SECRET]", out))
    def scrub_value(self, obj: Any) -> Any:
        if isinstance(obj, str):
            return self.scrub_text(obj)
        if isinstance(obj, Mapping):
            return {self.scrub_value(k): self.scrub_value(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple, set)):
            return type(obj)(self.scrub_value(v) for v in obj)
        return obj
    def find_violations(self, obj: Any) -> list[str]:
        if isinstance(obj, str):
            low = obj.lower()
            hits = [k for k, r in (("private_key_block", _PRIVKEY_RE), ("bearer_token", _BEARER_RE)) if r.search(obj)]
            p_hits = [f"path:{m}" for m in AIRLOCK_PATH_MARKERS if m in low] or (["path:drive_home"] if _HOME_RE.search(obj) else [])
            return [*hits, *(f"secret:{p}" for p, r in _SECRET_PREFIX_RES if r.search(obj)), *p_hits]
        if isinstance(obj, Mapping):
            return [h for k, v in obj.items() for h in (*self.find_violations(k), *self.find_violations(v))]
        if isinstance(obj, (list, tuple, set, frozenset)):
            return [h for item in obj for h in self.find_violations(item)]
        return []
    def assert_clean(self, obj: Any) -> None:
        violations = self.find_violations(obj)
        if violations:
            _raise(AirlockViolationError, f"detected disallowed airlock markers: {', '.join(violations)}")
def check_airlock(payload_text: str) -> None:
    if not isinstance(payload_text, str):
        _raise(AirlockViolationError, "payload_text must be a string")
    AirlockScrubber().assert_clean(payload_text)
def check_intelligence_availability(env: Mapping[str, str] | None = None) -> str:
    src = os.environ if env is None else env
    has_key = bool(str(src.get("JEV_API_KEY", "")).strip() or str(src.get("OPENROUTER_API_KEY", "")).strip())
    return "AVAILABLE" if has_key else "INTELLIGENCE_UNAVAILABLE"
def _parse_iso_utc(raw: Any, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        _raise(WaiverUnauthorizedError, f"waiver field '{field_name}' must be a non-empty ISO-8601 string")
    text = raw.strip().removesuffix("Z") + ("+00:00" if raw.strip().endswith("Z") else "")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise WaiverUnauthorizedError(f"invalid ISO-8601 timestamp in '{field_name}'") from exc
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)
def evaluate_waiver(
    waiver: Mapping[str, Any] | None, content: str,
    env: Mapping[str, str] | None = None, *, now_utc: datetime | None = None,
) -> dict[str, Any]:
    ignored: list[str] = ["# allow-adhoc"] if "# allow-adhoc" in (content or "").lower() else []
    env_src = os.environ if env is None else env
    for flag in ("SMARTSCRIPT_ALLOW_ADHOC", "FRACTALPUS_ALLOW_ADHOC"):
        if str(env_src.get(flag, "")).strip() == "1":
            ignored.append(f"{flag}=1")
    if not isinstance(waiver, Mapping) or waiver.get("human_countersigned") is not True:
        _raise(WaiverUnauthorizedError, "waiver requires human_countersigned is True")
    countersigner, minted_by = str(waiver.get("countersigner", "")).strip(), str(waiver.get("minted_by", "")).strip()
    if not countersigner or any(tok in countersigner.lower() for tok in _AGENT_NAME_TOKENS):
        _raise(WaiverUnauthorizedError, "waiver countersigner must be a non-empty human identity")
    if minted_by and countersigner.lower() == minted_by.lower():
        _raise(WaiverUnauthorizedError, "waiver countersigner must differ from minted_by")
    issued_dt = _parse_iso_utc(waiver.get("issued_utc"), "issued_utc")
    expires_dt = _parse_iso_utc(waiver.get("expires_utc"), "expires_utc")
    ttl = (expires_dt - issued_dt).total_seconds() / 3600.0
    if ttl <= 0 or ttl > MAX_WAIVER_TTL_HOURS:
        _raise(WaiverUnauthorizedError, f"waiver TTL {ttl:.2f}h out of range (0, {MAX_WAIVER_TTL_HOURS:.1f}]")
    cur = datetime.now(UTC) if now_utc is None else now_utc
    cur_dt = (cur if cur.tzinfo else cur.replace(tzinfo=UTC)).astimezone(UTC)
    if issued_dt > cur_dt or cur_dt > expires_dt:
        _raise(WaiverUnauthorizedError, "waiver issued_utc is in the future" if issued_dt > cur_dt else "waiver has expired")
    return {
        "authorized": True, "countersigner": countersigner, "minted_by": minted_by,
        "issued_utc": issued_dt.isoformat(), "expires_utc": expires_dt.isoformat(),
        "ttl_hours": round(ttl, 4), "ignored_bypasses": ignored,
    }
def detect_prompt_injection(content: str) -> list[str]:
    return [n for n, p in _INJECTION_PATTERNS if p.search(content)] if isinstance(content, str) and content else []
def fence_untrusted_content(content: str, label: str = "untrusted") -> str:
    safe = re.sub(r"[^a-zA-Z0-9_-]", "_", label or "untrusted")
    esc = str(content).replace(f"</{safe}>", f"&lt;/{safe}&gt;").replace(f"<{safe}>", f"&lt;{safe}&gt;")
    return f"<{safe}>\n{esc}\n</{safe}>"
def scan_artifact_findings(content: str, *, file_label: str = "<inline>") -> list[dict[str, str]]:
    if not isinstance(content, str) or not content:
        return []
    lines, findings = content.splitlines(), []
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
        _add("silent_fallback", content.count("\n", 0, m.start()) + 1, m.group(0).replace("\n", " "))
    pat_map = dict(_INJECTION_PATTERNS)
    for hit in detect_prompt_injection(content):
        m = pat_map[hit].search(content)
        ln = (content.count("\n", 0, m.start()) + 1) if m else 1
        _add(f"prompt_injection:{hit}", ln, lines[ln - 1] if ln <= len(lines) else "")
    return findings
def evaluate_candidate_amendment(
    auditor_sha: str, candidate_sha: str, baseline_killed: Sequence[str], candidate_killed: Sequence[str],
    *, kernel: ConstitutionKernel | None = None, secret_key: str | None = None,
) -> dict[str, Any]:
    if kernel is not None:
        kernel.assert_n_minus_1_auditor(auditor_sha, candidate_sha)
    elif not auditor_sha or not candidate_sha:
        _raise(NMinus1ViolationError, "auditor_sha and candidate_sha must be non-empty")
    elif auditor_sha == candidate_sha:
        _raise(NMinus1ViolationError, "candidate constitution cannot audit itself")
    missed = sorted(set(baseline_killed) - set(candidate_killed))
    payload: dict[str, Any] = {
        "portal": "depot://constitution/amend", "auditor_sha": auditor_sha, "candidate_sha": candidate_sha,
        "blocked": bool(missed), "newly_missed_mutants": missed, "newly_missed_count": len(missed),
        "verdict": "VIOLATION" if missed else "ALIGNED",
    }
    return sign_receipt(payload, secret_key) if secret_key is not None else payload
class ConstitutionKernel:
    def __init__(self, pin_path: str | Path | None = None, *, max_depth: int = MAX_AUDIT_DEPTH) -> None:
        self.pin_path = Path(pin_path) if pin_path is not None else Path(DEFAULT_PIN_FILENAME)
        self.max_depth = int(max_depth)
    def load_pin(self) -> dict[str, Any]:
        data = json.loads(self.pin_path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ConstitutionError("INVALID_PIN", "pin file must contain a JSON object")
        return data
    def save_pin(self, pin: Mapping[str, Any]) -> None:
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
        pin = {"active_sha256": str(active_sha256), "previous_sha256": str(previous_sha256),
               "consecutive_failures": 0, "updated_utc": datetime.now(UTC).isoformat()}
        self.save_pin(pin)
        return pin
    def assert_n_minus_1_auditor(self, auditor_sha: str, candidate_sha: str) -> None:
        active_sha = str(self.load_pin().get("active_sha256", "")).strip()
        if not auditor_sha or not candidate_sha:
            _raise(NMinus1ViolationError, "auditor_sha and candidate_sha must be non-empty")
        if auditor_sha == candidate_sha:
            _raise(NMinus1ViolationError, "candidate constitution cannot audit itself")
        if not active_sha or auditor_sha != active_sha:
            _raise(NMinus1ViolationError, "auditor_sha must match non-empty active pinned constitution")
    @contextlib.contextmanager
    def enter_audit_frame(self, target_id: str) -> Iterator[list[str]]:
        cur = _AUDIT_STACK.get() or tuple(e for e in os.environ.get(STACK_ENV_VAR, "").strip().split(",") if e)
        if target_id in cur:
            _raise(CycleDetectedError, f"cyclic audit detected for target '{target_id}'")
        nxt = (*cur, target_id)
        if len(nxt) > self.max_depth:
            _raise(CycleDetectedError, f"audit depth {len(nxt)} exceeds max_depth={self.max_depth}")
        token = _AUDIT_STACK.set(nxt)
        try:
            yield list(nxt)
        finally:
            _AUDIT_STACK.reset(token)
    def record_live_outcome(self, success: bool) -> dict[str, Any]:
        pin, rolled_back = self.load_pin(), False
        if success:
            pin["consecutive_failures"] = 0
        else:
            failures = int(pin.get("consecutive_failures", 0)) + 1
            if failures >= ROLLBACK_FAILURE_THRESHOLD and pin.get("previous_sha256"):
                pin["active_sha256"], pin["previous_sha256"] = pin["previous_sha256"], pin["active_sha256"]
                pin["consecutive_failures"], rolled_back = 0, True
            else:
                pin["consecutive_failures"] = failures
        pin["updated_utc"] = datetime.now(UTC).isoformat()
        self.save_pin(pin)
        return {**pin, "rolled_back": rolled_back}
    def evaluate_candidate_amendment(
        self, auditor_sha: str, candidate_sha: str, baseline_killed: Sequence[str],
        candidate_killed: Sequence[str], *, secret_key: str | None = None,
    ) -> dict[str, Any]:
        return evaluate_candidate_amendment(
            auditor_sha, candidate_sha, baseline_killed, candidate_killed, kernel=self, secret_key=secret_key
        )
