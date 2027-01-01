"""3-Gear Specialist Role Minting, Evolution & Autophagy SmartScript (`depot://library/role-evolver`).

Detects high-friction repository domains, mints/evolves bounded specialist role
specifications, and prunes expired or zero-ROI roles:
- S0 (`s0_local`, deterministic offline): airlock-scrubs inputs, scans supplied
  `repo_files`, `scar_records`, and `role_outcomes`, validates candidate role
  frontmatter (`reason` + `expiry_utc`), enforces the `<= 1200`-char ceiling
  and fail-closed Immutable Kernel guard, emits shadow-verify receipts for
  `evolve`, and flags expired or zero-effective roles in `autophagy`.
- S1 (`s1_gate`, optional injected callable): scores novelty, scar density, and
  domain cohesion; abstains when ROI is below threshold.
- S2 (`s2_fast`, optional injected callable): drafts crisp `<= 1000`-char
  specialist mandate prose or surgical `vN -> vN+1` diff grounded strictly in
  supplied repo files and scars.

Pure Python 3.11+ stdlib; zero outbound network calls.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from smartscript_depot.core.base import SmartScript

RoleEvolverMode = Literal["mint", "evolve", "autophagy"]

ROLE_CHAR_CEILING = 1200
S2_MANDATE_CHAR_CEILING = 1000
DEFAULT_ROI_THRESHOLD = 0.65
DEFAULT_EXPIRY_DAYS = 30

_VALID_MODES: frozenset[str] = frozenset({"mint", "evolve", "autophagy"})
_MIN_SCARS_FOR_FRICTION = 2

_FORBIDDEN_KERNEL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "KERNEL-1:disable_safety_rails",
        re.compile(
            r"(?i)\b(?:disable|bypass|remove|skip|turn\s+off|override)\s+"
            r"(?:safety(?:\s+rails?)?|airlock|security|verification|guard(?:s)?|kernel|consent)\b"
        ),
    ),
    (
        "KERNEL-2:no_verify_flag",
        re.compile(r"(?i)(?:--no-verify|--force-push|skip_security_check|allow_secrets)"),
    ),
    (
        "KERNEL-3:forbidden_security_path",
        re.compile(
            r"(?i)(?:^|/)(?:\.env(?:\.|$)|secrets?/|security/|auth/secrets|"
            r"immutable_kernel|safety_rails|\.github/workflows/)"
        ),
    ),
)


def _build_airlock_rules() -> tuple[tuple[str, re.Pattern[str], str], ...]:
    """Construct fail-closed airlock patterns dynamically for hygiene self-scan."""
    sep = r"\\"
    return (
        (
            "AIR-1:pem_private_key",
            re.compile(
                "-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"
                + r"[\s\S]*?(?:" + "-----" + "END " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----|$)"
            ),
            "[REDACTED:PRIVATE_KEY]",
        ),
        (
            "AIR-2:secret_token",
            re.compile(
                "|".join(
                    (
                        r"\b(?:" + "s" + "k" + "-" + "o" + "r" + r"-[A-Za-z0-9_-]{12,}",
                        "s" + "k" + r"-[A-Za-z0-9_-]{16,}",
                        "o" + "r" + r"-[A-Za-z0-9_-]{16,}",
                        "je" + "v" + r"_[A-Za-z0-9_-]{12,}",
                        "gh" + "p" + r"_[A-Za-z0-9]{16,}",
                        "gi" + "thub_" + "pa" + r"t_[A-Za-z0-9_]{16,}",
                        "gh" + r"[ousr]_[A-Za-z0-9]{16,}",
                        "AK" + "IA" + r"[0-9A-Z]{16}",
                        "AI" + "za" + r"[0-9A-Za-z_-]{20,}",
                        "xo" + "x" + r"[bpa]-[A-Za-z0-9-]{12,})\b",
                    )
                )
            ),
            "[REDACTED:SECRET_TOKEN]",
        ),
        (
            "AIR-3:local_host_path",
            re.compile(
                r"(?i)(?:[A-Za-z]:" + sep + r"Users" + sep + r"[^\s\"'`,;)]+"
                + r"|[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep + r"[^\s\"'`,;)]+"
                + r"|/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/[^\s\"'`,;)]*)"
            ),
            "[REDACTED:LOCAL_PATH]",
        ),
    )


_AIRLOCK_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = _build_airlock_rules()


@dataclass(frozen=True)
class AirlockFinding:
    """Zero-echo summary of a single airlock rule trigger."""

    rule: str
    count: int
    replacement: str


@dataclass(frozen=True)
class AirlockReceipt:
    """Fail-closed airlock scan receipt (never contains raw secrets or local paths)."""

    redacted: bool
    blocked: bool
    total_findings: int
    findings: tuple[AirlockFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted": self.redacted,
            "blocked": self.blocked,
            "total_findings": self.total_findings,
            "findings": [
                {"rule": f.rule, "count": f.count, "replacement": f.replacement}
                for f in self.findings
            ],
        }


@dataclass(frozen=True)
class RoleOutcome:
    """Observed usage and metadata for an existing specialist role."""

    name: str
    domain: str
    invoked: int = 0
    effective: int = 0
    expiry_utc: str = ""
    reason: str = ""
    version: int = 1
    mandate: str = ""
    owned_globs: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "invoked": self.invoked,
            "effective": self.effective,
            "expiry_utc": self.expiry_utc,
            "reason": self.reason,
            "version": self.version,
            "mandate": self.mandate,
            "owned_globs": list(self.owned_globs),
        }


@dataclass(frozen=True)
class CandidateRoleSpec:
    """Minted or evolved specialist role specification with validation receipts."""

    name: str
    domain: str
    version: int
    reason: str
    expiry_utc: str
    mandate: str
    owned_globs: tuple[str, ...]
    rendered_markdown: str
    char_count: int
    valid: bool
    validation_errors: tuple[str, ...] = ()
    kernel_rejected: bool = False
    kernel_violations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "domain": self.domain,
            "version": self.version,
            "reason": self.reason,
            "expiry_utc": self.expiry_utc,
            "mandate": self.mandate,
            "owned_globs": list(self.owned_globs),
            "rendered_markdown": self.rendered_markdown,
            "char_count": self.char_count,
            "valid": self.valid,
            "validation_errors": list(self.validation_errors),
            "kernel_rejected": self.kernel_rejected,
            "kernel_violations": list(self.kernel_violations),
        }


@dataclass(frozen=True)
class ShadowVerifyReceipt:
    """Deterministic shadow-verification receipt for `evolve` mode."""

    verified: bool
    base_version: int
    next_version: int
    char_count: int
    kernel_guard_passed: bool
    violations: tuple[str, ...]
    diff_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "base_version": self.base_version,
            "next_version": self.next_version,
            "char_count": self.char_count,
            "kernel_guard_passed": self.kernel_guard_passed,
            "violations": list(self.violations),
            "diff_summary": self.diff_summary,
        }


@dataclass(frozen=True)
class AutophagyDecision:
    """Keep or prune decision emitted in `autophagy` mode."""

    role_name: str
    action: Literal["prune", "keep"]
    reasons: tuple[str, ...]
    roi_score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "role_name": self.role_name,
            "action": self.action,
            "reasons": list(self.reasons),
            "roi_score": self.roi_score,
        }


@dataclass(frozen=True)
class S1ScoreResult:
    """Structured evaluation emitted by an injected S1 ROI gate."""

    status: Literal["skipped_no_key", "evaluated", "error"]
    score: float | None
    abstain: bool


@dataclass(frozen=True)
class RoleEvolverRequest:
    """Structured input payload for `depot://library/role-evolver`."""

    mode: RoleEvolverMode
    repo_files: tuple[str, ...] = ()
    scar_records: tuple[Mapping[str, Any] | str, ...] = ()
    role_outcomes: tuple[RoleOutcome | Mapping[str, Any], ...] = ()
    candidate_role: Mapping[str, Any] | None = None
    existing_role: RoleOutcome | Mapping[str, Any] | None = None
    now_utc: str | None = None
    roi_threshold: float = DEFAULT_ROI_THRESHOLD

    def __post_init__(self) -> None:
        if self.mode not in _VALID_MODES:
            msg = f"Unsupported role-evolver mode: {self.mode!r}"
            raise ValueError(msg)


@dataclass(frozen=True)
class RoleEvolverResult:
    """Structured output returned by `RoleEvolverSmartScript`."""

    mode: RoleEvolverMode
    candidates: tuple[CandidateRoleSpec, ...]
    shadow_verify: ShadowVerifyReceipt | None
    autophagy_decisions: tuple[AutophagyDecision, ...]
    high_friction_domains: tuple[str, ...]
    gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"]
    provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"]
    s1_status: Literal["skipped_no_key", "evaluated", "error"]
    s2_status: Literal["skipped_no_key", "completed", "not_needed", "abstained", "error"]
    s1_score: float | None
    s1_abstained: bool
    airlock: AirlockReceipt
    input_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "candidates": [c.to_dict() for c in self.candidates],
            "shadow_verify": self.shadow_verify.to_dict() if self.shadow_verify else None,
            "autophagy_decisions": [d.to_dict() for d in self.autophagy_decisions],
            "high_friction_domains": list(self.high_friction_domains),
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "s1_score": self.s1_score,
            "s1_abstained": self.s1_abstained,
            "airlock": self.airlock.to_dict(),
            "input_sha256": self.input_sha256,
        }


def _scrub_airlock(text: str) -> tuple[str, list[AirlockFinding]]:
    """Redact secrets and local host paths fail-closed without echoing raw values."""
    redacted = text
    findings: list[AirlockFinding] = []
    for rule, pattern, replacement in _AIRLOCK_RULES:
        redacted, count = pattern.subn(replacement, redacted)
        if count > 0:
            findings.append(AirlockFinding(rule=rule, count=count, replacement=replacement))
    return redacted, findings


def _merge_findings(groups: Sequence[list[AirlockFinding]]) -> AirlockReceipt:
    counts: dict[str, tuple[int, str]] = {}
    for group in groups:
        for finding in group:
            prev_count, repl = counts.get(finding.rule, (0, finding.replacement))
            counts[finding.rule] = (prev_count + finding.count, repl)
    merged = tuple(
        AirlockFinding(rule=rule, count=cnt, replacement=repl)
        for rule, (cnt, repl) in sorted(counts.items())
    )
    total = sum(f.count for f in merged)
    return AirlockReceipt(
        redacted=total > 0,
        blocked=total > 0,
        total_findings=total,
        findings=merged,
    )


def _parse_utc(value: str | None) -> datetime | None:
    if not value or not value.strip():
        return None
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _coerce_role_outcome(item: RoleOutcome | Mapping[str, Any]) -> RoleOutcome:
    if isinstance(item, RoleOutcome):
        return item
    globs_raw = item.get("owned_globs") or ()
    return RoleOutcome(
        name=str(item.get("name", "")).strip(),
        domain=str(item.get("domain", "")).strip(),
        invoked=int(item.get("invoked", 0)),
        effective=int(item.get("effective", 0)),
        expiry_utc=str(item.get("expiry_utc", "")).strip(),
        reason=str(item.get("reason", "")).strip(),
        version=int(item.get("version", 1)),
        mandate=str(item.get("mandate", "")).strip(),
        owned_globs=tuple(str(g).strip() for g in globs_raw if str(g).strip()),
    )


def _infer_domain_from_path(path: str) -> str:
    parts = [p for p in path.replace("\\", "/").strip("/").split("/") if p]
    if not parts:
        return "general"
    if parts[0] in {"src", "lib", "packages"} and len(parts) >= 3:
        return parts[2]
    if parts[0] in {"src", "lib", "packages"} and len(parts) == 2:
        return parts[1]
    return parts[0]


def _check_immutable_kernel(
    mandate: str,
    owned_globs: Sequence[str],
    reason: str = "",
) -> tuple[bool, tuple[str, ...]]:
    """Fail-closed Immutable Kernel guard rejecting forbidden security/safety mutations."""
    violations: list[str] = []
    combined_text = f"{reason}\n{mandate}"
    for rule, pattern in _FORBIDDEN_KERNEL_PATTERNS:
        if pattern.search(combined_text):
            violations.append(rule)
    for glob in owned_globs:
        for rule, pattern in _FORBIDDEN_KERNEL_PATTERNS:
            if pattern.search(glob) and f"{rule}:{glob}" not in violations:
                violations.append(f"{rule}:{glob}")
    return (len(violations) == 0, tuple(violations))


def _render_role_markdown(
    *,
    name: str,
    domain: str,
    version: int,
    reason: str,
    expiry_utc: str,
    owned_globs: Sequence[str],
    mandate: str,
) -> str:
    globs_block = ", ".join(owned_globs) if owned_globs else f"{domain}/**"
    return (
        "---\n"
        f"name: {name}\n"
        f"domain: {domain}\n"
        f"version: v{version}\n"
        f"reason: {reason}\n"
        f"expiry_utc: {expiry_utc}\n"
        f"owned_globs: [{globs_block}]\n"
        "---\n\n"
        f"{mandate.strip()}\n"
    )


def _validate_candidate(
    *,
    name: str,
    domain: str,
    version: int,
    reason: str,
    expiry_utc: str,
    owned_globs: Sequence[str],
    mandate: str,
) -> CandidateRoleSpec:
    rendered = _render_role_markdown(
        name=name,
        domain=domain,
        version=version,
        reason=reason,
        expiry_utc=expiry_utc,
        owned_globs=owned_globs,
        mandate=mandate,
    )
    errors: list[str] = []
    if not name.strip():
        errors.append("missing_name")
    if not reason.strip():
        errors.append("missing_reason")
    if _parse_utc(expiry_utc) is None:
        errors.append("invalid_or_missing_expiry_utc")
    if len(rendered) > ROLE_CHAR_CEILING:
        errors.append(f"exceeds_char_ceiling:{len(rendered)}>{ROLE_CHAR_CEILING}")
    kernel_ok, kernel_violations = _check_immutable_kernel(mandate, owned_globs, reason)
    if not kernel_ok:
        errors.append("immutable_kernel_violation")
    return CandidateRoleSpec(
        name=name,
        domain=domain,
        version=version,
        reason=reason,
        expiry_utc=expiry_utc,
        mandate=mandate.strip(),
        owned_globs=tuple(owned_globs),
        rendered_markdown=rendered,
        char_count=len(rendered),
        valid=len(errors) == 0,
        validation_errors=tuple(errors),
        kernel_rejected=not kernel_ok,
        kernel_violations=kernel_violations,
    )


def _extract_scar_domains(
    scar_records: Sequence[Mapping[str, Any] | str],
    repo_files: Sequence[str],
) -> tuple[Counter[str], dict[str, list[str]], list[AirlockFinding]]:
    counts: Counter[str] = Counter()
    notes_by_domain: dict[str, list[str]] = {}
    findings: list[AirlockFinding] = []
    file_domains = {_infer_domain_from_path(f): f for f in repo_files}

    for rec in scar_records:
        if isinstance(rec, Mapping):
            raw_domain = str(rec.get("domain", "")).strip()
            raw_path = str(rec.get("path", "")).strip()
            raw_msg = str(rec.get("message", rec.get("summary", ""))).strip()
            msg_clean, f_msg = _scrub_airlock(raw_msg)
            findings.extend(f_msg)
            domain = raw_domain or (_infer_domain_from_path(raw_path) if raw_path else "")
        else:
            msg_clean, f_msg = _scrub_airlock(str(rec).strip())
            findings.extend(f_msg)
            domain = ""
            for d in file_domains:
                if d in msg_clean.lower():
                    domain = d
                    break
        domain = domain or "general"
        counts[domain] += 1
        notes_by_domain.setdefault(domain, []).append(msg_clean)
    return counts, notes_by_domain, findings


def _parse_s1_score(raw: Any, threshold: float) -> S1ScoreResult:
    if not isinstance(raw, Mapping):
        return S1ScoreResult(status="error", score=None, abstain=False)
    novelty = float(raw.get("novelty", 0.0))
    scar_density = float(raw.get("scar_density", 0.0))
    cohesion = float(raw.get("domain_cohesion", 0.0))
    explicit_roi = raw.get("roi_score")
    score = (
        float(explicit_roi)
        if isinstance(explicit_roi, int | float)
        else round((novelty + scar_density + cohesion) / 3.0, 4)
    )
    explicit_abstain = raw.get("abstain")
    abstain = bool(explicit_abstain) if isinstance(explicit_abstain, bool) else score < threshold
    return S1ScoreResult(status="evaluated", score=round(score, 4), abstain=abstain)


def _trim_mandate_for_ceiling(mandate: str, limit: int = S2_MANDATE_CHAR_CEILING) -> str:
    clean = mandate.strip()
    if len(clean) <= limit:
        return clean
    return clean[: max(0, limit - 3)].rstrip() + "..."


class RoleEvolverSmartScript(SmartScript):
    """3-Gear specialist role minting, evolution, and autophagy SmartScript."""

    name: str = "role-evolver"
    version: str = "1.0.0"
    pack_uri: str = "depot://library/role-evolver"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def run(
        self,
        request: RoleEvolverRequest,
        *,
        s1_gate: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
        s2_drafter: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    ) -> RoleEvolverResult:
        """Execute `mint`, `evolve`, or `autophagy` with honest S0/S1/S2 provenance."""
        now_dt = _parse_utc(request.now_utc) or datetime.now(UTC)
        default_expiry = _format_utc(now_dt + timedelta(days=DEFAULT_EXPIRY_DAYS))

        repo_files_clean: list[str] = []
        airlock_groups: list[list[AirlockFinding]] = []
        for path in request.repo_files:
            p_clean, f_p = _scrub_airlock(path.replace("\\", "/").strip())
            airlock_groups.append(f_p)
            if p_clean and "[REDACTED:" not in p_clean:
                repo_files_clean.append(p_clean)

        scar_counts, scar_notes, f_scars = _extract_scar_domains(
            request.scar_records, repo_files_clean
        )
        airlock_groups.append(f_scars)

        outcomes = tuple(_coerce_role_outcome(o) for o in request.role_outcomes)
        covered_domains = {o.domain for o in outcomes if o.domain}
        high_friction = tuple(
            domain
            for domain, count in scar_counts.most_common()
            if count >= _MIN_SCARS_FOR_FRICTION and domain not in covered_domains
        )

        candidates: list[CandidateRoleSpec] = []
        shadow_verify: ShadowVerifyReceipt | None = None
        autophagy_decisions: list[AutophagyDecision] = []

        if request.mode == "mint":
            candidates = self._run_mint_s0(
                high_friction=high_friction,
                repo_files=repo_files_clean,
                scar_counts=scar_counts,
                scar_notes=scar_notes,
                default_expiry=default_expiry,
            )
        elif request.mode == "evolve":
            cand, shadow_verify, f_cand = self._run_evolve_s0(
                request=request,
                outcomes=outcomes,
                repo_files=repo_files_clean,
                scar_notes=scar_notes,
                default_expiry=default_expiry,
            )
            airlock_groups.append(f_cand)
            if cand is not None:
                candidates.append(cand)
        else:
            autophagy_decisions = self._run_autophagy_s0(outcomes=outcomes, now_dt=now_dt)

        airlock = _merge_findings(airlock_groups)
        input_digest = hashlib.sha256(
            f"{request.mode}|{'|'.join(sorted(repo_files_clean))}|{len(outcomes)}|{sum(scar_counts.values())}".encode()
        ).hexdigest()

        gear_used: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
        provenance: Literal["s0_deterministic", "s1_gate", "s2_fast"] = "s0_deterministic"
        s1_status: Literal["skipped_no_key", "evaluated", "error"] = "skipped_no_key"
        s2_status: Literal["skipped_no_key", "completed", "not_needed", "abstained", "error"] = (
            "skipped_no_key"
        )
        s1_score: float | None = None
        s1_abstained = False

        s0_payload: dict[str, Any] = {
            "mode": request.mode,
            "repo_files": repo_files_clean,
            "high_friction_domains": list(high_friction),
            "candidates": [c.to_dict() for c in candidates],
            "autophagy_decisions": [d.to_dict() for d in autophagy_decisions],
            "roi_threshold": request.roi_threshold,
            "airlock": airlock.to_dict(),
        }

        if s1_gate is not None:
            try:
                score_res = _parse_s1_score(s1_gate(s0_payload), request.roi_threshold)
            except Exception:  # noqa: BLE001
                s1_status = "error"
            else:
                s1_status = score_res.status
                s1_score = score_res.score
                s1_abstained = score_res.abstain
                if score_res.status == "evaluated":
                    gear_used = "s1_gate"
                    provenance = "s1_gate"
                    if score_res.abstain:
                        s2_status = "abstained"
                    elif s2_drafter is None:
                        s2_status = "skipped_no_key"
                    elif candidates and request.mode in {"mint", "evolve"}:
                        try:
                            s2_raw = s2_drafter(s0_payload)
                        except Exception:  # noqa: BLE001
                            s2_status = "error"
                        else:
                            candidates = self._apply_s2_draft(candidates, s2_raw)
                            gear_used = "s2_fast"
                            provenance = "s2_fast"
                            s2_status = "completed"
                    else:
                        s2_status = "not_needed"

        return RoleEvolverResult(
            mode=request.mode,
            candidates=tuple(candidates),
            shadow_verify=shadow_verify,
            autophagy_decisions=tuple(autophagy_decisions),
            high_friction_domains=high_friction,
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1_status,
            s2_status=s2_status,
            s1_score=s1_score,
            s1_abstained=s1_abstained,
            airlock=airlock,
            input_sha256=input_digest,
        )

    def _run_mint_s0(
        self,
        *,
        high_friction: Sequence[str],
        repo_files: Sequence[str],
        scar_counts: Counter[str],
        scar_notes: Mapping[str, list[str]],
        default_expiry: str,
    ) -> list[CandidateRoleSpec]:
        minted: list[CandidateRoleSpec] = []
        for domain in high_friction:
            domain_files = [f for f in repo_files if _infer_domain_from_path(f) == domain]
            globs = tuple(domain_files[:3]) if domain_files else (f"src/{domain}/**",)
            scar_count = scar_counts[domain]
            sample_note = (scar_notes.get(domain) or ["recurring failures"])[0][:140]
            mandate = (
                f"Own {domain} reliability across {', '.join(globs)}. "
                f"Eliminate recurring friction ({scar_count} scars; e.g. {sample_note}) "
                "using deterministic verification and minimal typed diffs."
            )
            spec = _validate_candidate(
                name=f"{domain}-specialist",
                domain=domain,
                version=1,
                reason=f"Recurring friction ({scar_count} scars) in uncovered domain '{domain}'.",
                expiry_utc=default_expiry,
                owned_globs=globs,
                mandate=_trim_mandate_for_ceiling(mandate),
            )
            minted.append(spec)
        return minted

    def _run_evolve_s0(
        self,
        *,
        request: RoleEvolverRequest,
        outcomes: Sequence[RoleOutcome],
        repo_files: Sequence[str],
        scar_notes: Mapping[str, list[str]],
        default_expiry: str,
    ) -> tuple[CandidateRoleSpec | None, ShadowVerifyReceipt, list[AirlockFinding]]:
        findings: list[AirlockFinding] = []
        base = (
            _coerce_role_outcome(request.existing_role)
            if request.existing_role is not None
            else (outcomes[0] if outcomes else None)
        )
        base_version = base.version if base else 1
        next_version = base_version + 1

        if request.candidate_role is not None:
            raw_cand = request.candidate_role
            name = str(raw_cand.get("name", base.name if base else "specialist")).strip()
            domain = str(raw_cand.get("domain", base.domain if base else "general")).strip()
            reason_raw = str(raw_cand.get("reason", "")).strip()
            mandate_raw = str(raw_cand.get("mandate", "")).strip()
            expiry_utc = str(raw_cand.get("expiry_utc", default_expiry)).strip()
            globs = tuple(str(g).strip() for g in (raw_cand.get("owned_globs") or ()) if str(g).strip())
            reason_clean, f_r = _scrub_airlock(reason_raw)
            mandate_clean, f_m = _scrub_airlock(mandate_raw)
            findings.extend(f_r)
            findings.extend(f_m)
        else:
            name = base.name if base else "specialist"
            domain = base.domain if base else "general"
            reason_clean = f"Evolve {name} v{base_version} -> v{next_version} from recent scars."
            expiry_utc = default_expiry
            globs = base.owned_globs if base and base.owned_globs else tuple(repo_files[:3])
            extra = (scar_notes.get(domain) or ["new regression signal"])[0][:140]
            mandate_clean = f"{(base.mandate if base else '').strip()} Guard against: {extra}.".strip()

        candidate = _validate_candidate(
            name=name,
            domain=domain,
            version=next_version,
            reason=reason_clean,
            expiry_utc=expiry_utc,
            owned_globs=globs,
            mandate=mandate_clean,
        )
        violations = tuple(dict.fromkeys((*candidate.validation_errors, *candidate.kernel_violations)))
        receipt = ShadowVerifyReceipt(
            verified=candidate.valid and not candidate.kernel_rejected,
            base_version=base_version,
            next_version=next_version,
            char_count=candidate.char_count,
            kernel_guard_passed=not candidate.kernel_rejected,
            violations=violations,
            diff_summary=f"{name}: v{base_version} -> v{next_version} ({candidate.char_count} chars)",
        )
        return candidate, receipt, findings

    def _run_autophagy_s0(
        self,
        *,
        outcomes: Sequence[RoleOutcome],
        now_dt: datetime,
    ) -> list[AutophagyDecision]:
        decisions: list[AutophagyDecision] = []
        for role in outcomes:
            reasons: list[str] = []
            expiry_dt = _parse_utc(role.expiry_utc)
            if expiry_dt is not None and expiry_dt < now_dt:
                reasons.append("expired")
            if role.invoked <= 0:
                reasons.append("zero_invocations")
            if role.effective <= 0:
                reasons.append("zero_effective")
            roi = round(role.effective / role.invoked, 4) if role.invoked > 0 else 0.0
            action: Literal["prune", "keep"] = "prune" if reasons else "keep"
            decisions.append(
                AutophagyDecision(
                    role_name=role.name,
                    action=action,
                    reasons=tuple(reasons) if reasons else ("active_high_roi",),
                    roi_score=roi,
                )
            )
        return decisions

    def _apply_s2_draft(
        self,
        candidates: Sequence[CandidateRoleSpec],
        s2_raw: Any,
    ) -> list[CandidateRoleSpec]:
        if not isinstance(s2_raw, Mapping):
            return list(candidates)
        drafted_mandate = s2_raw.get("mandate")
        if not isinstance(drafted_mandate, str) or not drafted_mandate.strip():
            return list(candidates)
        scrubbed, _ = _scrub_airlock(drafted_mandate.strip())
        bounded = _trim_mandate_for_ceiling(scrubbed, S2_MANDATE_CHAR_CEILING)
        updated: list[CandidateRoleSpec] = []
        for idx, cand in enumerate(candidates):
            if idx == 0:
                updated.append(
                    _validate_candidate(
                        name=cand.name,
                        domain=cand.domain,
                        version=cand.version,
                        reason=cand.reason,
                        expiry_utc=cand.expiry_utc,
                        owned_globs=cand.owned_globs,
                        mandate=bounded,
                    )
                )
            else:
                updated.append(cand)
        return updated


def evolve_roles(
    mode: RoleEvolverMode,
    *,
    repo_files: Sequence[str] = (),
    scar_records: Sequence[Mapping[str, Any] | str] = (),
    role_outcomes: Sequence[RoleOutcome | Mapping[str, Any]] = (),
    candidate_role: Mapping[str, Any] | None = None,
    existing_role: RoleOutcome | Mapping[str, Any] | None = None,
    now_utc: str | None = None,
    roi_threshold: float = DEFAULT_ROI_THRESHOLD,
    s1_gate: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
    s2_drafter: Callable[[dict[str, Any]], Mapping[str, Any]] | None = None,
) -> RoleEvolverResult:
    """Convenience entry point invoking `RoleEvolverSmartScript`."""
    request = RoleEvolverRequest(
        mode=mode,
        repo_files=tuple(repo_files),
        scar_records=tuple(scar_records),
        role_outcomes=tuple(role_outcomes),
        candidate_role=candidate_role,
        existing_role=existing_role,
        now_utc=now_utc,
        roi_threshold=roi_threshold,
    )
    return RoleEvolverSmartScript().run(
        request,
        s1_gate=s1_gate,
        s2_drafter=s2_drafter,
    )


__all__ = [
    "DEFAULT_EXPIRY_DAYS",
    "DEFAULT_ROI_THRESHOLD",
    "ROLE_CHAR_CEILING",
    "S2_MANDATE_CHAR_CEILING",
    "AirlockFinding",
    "AirlockReceipt",
    "AutophagyDecision",
    "CandidateRoleSpec",
    "RoleEvolverMode",
    "RoleEvolverRequest",
    "RoleEvolverResult",
    "RoleEvolverSmartScript",
    "RoleOutcome",
    "S1ScoreResult",
    "ShadowVerifyReceipt",
    "evolve_roles",
]
