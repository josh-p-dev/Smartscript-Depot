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
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from smartscript_depot.core.base import SmartScript
from smartscript_depot.library._role_evolver_airlock import (
    AirlockFinding,
    AirlockReceipt,
    _check_immutable_kernel,
    _merge_findings,
    _scrub_airlock,
)
from smartscript_depot.library._role_evolver_helpers import (
    _coerce_role_outcome,
    _extract_scar_domains,
    _format_utc,
    _infer_domain_from_path,
    _parse_s1_score,
    _parse_utc,
    _trim_mandate_for_ceiling,
    _validate_candidate,
)
from smartscript_depot.library._role_evolver_models import (
    _MIN_SCARS_FOR_FRICTION,
    DEFAULT_EXPIRY_DAYS,
    DEFAULT_ROI_THRESHOLD,
    ROLE_CHAR_CEILING,
    S2_MANDATE_CHAR_CEILING,
    AutophagyDecision,
    CandidateRoleSpec,
    RoleEvolverMode,
    RoleEvolverRequest,
    RoleEvolverResult,
    RoleOutcome,
    S1ScoreResult,
    ShadowVerifyReceipt,
)
from smartscript_depot.library._role_evolver_telemetry import (
    PackQualityTelemetry,
    summarize_pack_quality_telemetry,
)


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
            globs = tuple(
                str(g).strip() for g in (raw_cand.get("owned_globs") or ()) if str(g).strip()
            )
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
            mandate_clean = (
                f"{(base.mandate if base else '').strip()} Guard against: {extra}.".strip()
            )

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
    "PackQualityTelemetry",
    "RoleEvolverMode",
    "RoleEvolverRequest",
    "RoleEvolverResult",
    "RoleEvolverSmartScript",
    "RoleOutcome",
    "S1ScoreResult",
    "ShadowVerifyReceipt",
    "_check_immutable_kernel",
    "evolve_roles",
    "summarize_pack_quality_telemetry",
]
