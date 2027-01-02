"""Deterministic helpers for RoleEvolverSmartScript."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.library._role_evolver_airlock import (
    AirlockFinding,
    _check_immutable_kernel,
    _scrub_airlock,
)
from smartscript_depot.library._role_evolver_models import (
    ROLE_CHAR_CEILING,
    S2_MANDATE_CHAR_CEILING,
    CandidateRoleSpec,
    RoleOutcome,
    S1ScoreResult,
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


__all__ = [
    "_coerce_role_outcome",
    "_extract_scar_domains",
    "_format_utc",
    "_infer_domain_from_path",
    "_parse_s1_score",
    "_parse_utc",
    "_render_role_markdown",
    "_trim_mandate_for_ceiling",
    "_validate_candidate",
]
