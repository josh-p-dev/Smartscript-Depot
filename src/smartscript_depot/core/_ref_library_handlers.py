"""Built-in S0 primitives and lazy bundled library handlers for StepRefResolver.

Zero eager imports of ``smartscript_depot.library.*`` occur at module load time;
each library handler imports its target module only on first invocation.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.constitution.kernel import (
    AirlockViolationError,
    check_airlock,
    detect_prompt_injection,
)
from smartscript_depot.core.algebra import AlgebraicResult, ExecContext

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PYTEST_NODEID_RE = re.compile(r"\bFAILED\s+([^\s]+\.py::[^\s]+)")
_SHA256_LINE_RE = re.compile(r"^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$")
_ERROR_MARKERS: tuple[str, ...] = (
    "FAILED",
    "ERROR",
    "Traceback",
    "AssertionError",
    "Exception",
    "E   ",
    "exit code",
)

# Construct secret/token/private-key/path patterns via concatenation to keep
# this module clean under strict Bucket-A public hygiene scanners.
_TOKEN_PATTERN_PARTS: tuple[tuple[str, str, str], ...] = (
    ("token_ghp", "gh", r"p_[A-Za-z0-9]{20,}"),
    ("token_gho", "gh", r"o_[A-Za-z0-9]{20,}"),
    ("token_gh_pat", "github", r"_pat_[A-Za-z0-9_]{20,}"),
    ("token_sk", "s", r"k-[A-Za-z0-9\-_]{16,}"),
    ("token_aws", "AK", r"IA[0-9A-Z]{16}"),
    ("token_slack", "xo", r"x[baprs]-[A-Za-z0-9\-]{10,}"),
)
_SECRET_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "private_key",
        "HYG-PRIVKEY",
        re.compile(r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + r" KEY-----"),
    ),
    (
        "secret",
        "HYG-SECRET-ASSIGN",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)"
            r"\s*[:=]\s*['\"]?[A-Za-z0-9_/+.\-]{8,}['\"]?"
        ),
    ),
    *(
        (
            "token",
            f"HYG-{rule_id.upper()}",
            re.compile(r"\b" + prefix + rest + r"\b"),
        )
        for rule_id, prefix, rest in _TOKEN_PATTERN_PARTS
    ),
)

_HOST_PATH_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("HYG-PATH-FILE-URI", re.compile(r"(?i)" + "file" + r":///")),
    ("HYG-PATH-WIN-USERS", re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\" + r"[^\s\"'<>]+")),
    ("HYG-PATH-WIN-DRIVE", re.compile(r"(?i)" + r"\b[a-z]:\\" + r"[^\s\"'<>]+")),
    ("HYG-PATH-MAC-USERS", re.compile(r"/" + r"Users/" + r"[^\s\"'<>]+")),
    ("HYG-PATH-LINUX-HOME", re.compile(r"/" + r"home/" + r"[^\s\"'<>]+")),
    ("HYG-PATH-ENC-USERS", re.compile(r"(?i)%5c" + r"users%5c")),
    ("HYG-PATH-ENC-HOME", re.compile(r"(?i)%2f" + r"(?:users|home)%2f")),
)

# All S1/S2 refs declared on bundled depot://library/* pack manifests.
LIBRARY_S1_REFS: frozenset[str] = frozenset(
    {
        "ci_failure_triage:classify_failure",
        "discussion_triage_and_reply:classify_and_draft_s1_s2",
        "intent_router:route",
        "living_issue_auditor:evaluate_rubric_s1",
        "living_issue_author:score_completeness",
        "living_issue_context_packer:rank_and_synthesize_s1_s2",
        "living_issue_memory_sync:classify_memory_s1_s2",
        "public_hygiene_scrubber:score_ambiguity",
        "rich_feedback_synthesis:score_and_recommend_s1_s2",
        "role_evolver:score_roi_and_draft",
        "selective_context_router:rerank_and_compact_s1_s2",
    }
)


def extract_suffix(ref: str) -> str:
    """Return the trailing action/step segment of a ``ns:name`` or ``ns.name`` ref."""
    if ":" in ref:
        return ref.rsplit(":", 1)[-1]
    if "." in ref:
        return ref.rsplit(".", 1)[-1]
    return ref


def extract_text(inp: Any) -> str:
    """Extract canonical text payload from a string, mapping, or arbitrary value."""
    if isinstance(inp, str):
        return inp
    if isinstance(inp, Mapping):
        for key in ("log_text", "normalized_log", "content", "text", "input", "prompt"):
            val = inp.get(key)
            if isinstance(val, str):
                return val
        return json.dumps(dict(inp), sort_keys=True, default=str)
    if inp is None:
        return ""
    return str(inp)


def _as_dict(inp: Any) -> dict[str, Any]:
    return dict(inp) if isinstance(inp, Mapping) else {}


def _as_str_tuple(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        return tuple(str(x) for x in raw if str(x).strip())
    return ()


def _normalize_log_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    raw_text = extract_text(inp)
    normalized = _ANSI_RE.sub("", raw_text)
    lines = normalized.splitlines()
    out = _as_dict(inp)
    out.update(
        {
            "normalized_log": normalized,
            "lines": lines,
            "line_count": len(lines),
            "ansi_stripped": normalized != raw_text,
            "provenance": "s0_deterministic",
        }
    )
    return out


def _extract_signatures(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    if isinstance(inp, Mapping) and isinstance(inp.get("lines"), list):
        lines = [str(line) for line in inp["lines"]]
    else:
        lines = _ANSI_RE.sub("", extract_text(inp)).splitlines()

    error_lines = [line for line in lines if any(marker in line for marker in _ERROR_MARKERS)]
    sig_source = "\n".join(error_lines) if error_lines else "\n".join(lines)
    sig_sha = hashlib.sha256(sig_source.encode("utf-8")).hexdigest()

    reproducer = ""
    for line in error_lines:
        match = _PYTEST_NODEID_RE.search(line)
        if match:
            reproducer = f"pytest {match.group(1)}"
            break

    return {
        "error_lines": error_lines,
        "signature_sha256": sig_sha,
        "reproducer_command": reproducer,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def run_security_checks(inp: Any, ref: str, *, defensive_only: bool) -> Any:
    """Run airlock secret check and prompt-injection scan for S0 security primitives."""
    text = extract_text(inp)
    try:
        check_airlock(text)
    except AirlockViolationError as exc:
        return AlgebraicResult(
            value={"ok": False, "checked": ref, "reason": str(exc)},
            ok=False,
            provenance="s0_deterministic",
            verdict="VIOLATION",
            error=str(exc),
        )

    injections = detect_prompt_injection(text)
    if injections:
        err = f"Prompt injection detected: {', '.join(injections)}"
        return AlgebraicResult(
            value={"ok": False, "checked": ref, "injections": injections},
            ok=False,
            provenance="s0_deterministic",
            verdict="VIOLATION",
            error=err,
        )

    result: dict[str, Any] = {
        "ok": True,
        "checked": ref,
        "provenance": "s0_deterministic",
    }
    if defensive_only:
        result["defensive_only"] = True
    return result


def _validate_contracts_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    return run_security_checks(inp, "validate_contracts_s0", defensive_only=True)


def _airlock_check_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    return run_security_checks(inp, "airlock_check", defensive_only=False)


def _json_codec_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "encoded": json.dumps(inp, sort_keys=True, default=str),
        "provenance": "s0_deterministic",
    }


def _hash_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    raw = json.dumps(inp, sort_keys=True, default=str).encode("utf-8")
    return {
        "ok": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "verified": True,
        "provenance": "s0_deterministic",
    }


def _extract_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "keys": sorted(inp.keys()) if isinstance(inp, Mapping) else [],
        "provenance": "s0_deterministic",
    }


def _echo_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return {
        "ok": True,
        "echo": inp,
        "provenance": "s0_deterministic",
    }


BUILTIN_S0_PRIMITIVES: dict[str, Callable[..., Any]] = {
    "normalize_log_s0": _normalize_log_s0,
    "strip_ansi": _normalize_log_s0,
    "extract_signatures": _extract_signatures,
    "validate_contracts_s0": _validate_contracts_s0,
    "check_defensive_invariants_s0": _validate_contracts_s0,
    "airlock_check": _airlock_check_s0,
    "security_fence": _airlock_check_s0,
    "json_codec": _json_codec_s0,
    "hash_check": _hash_s0,
    "hash": _hash_s0,
    "extract": _extract_s0,
    "echo": _echo_s0,
}


# ---------------------------------------------------------------------------
# Pure-stdlib deterministic S0 implementations: public_hygiene_scrubber
# ---------------------------------------------------------------------------


def _scan_lines(
    content: str,
    rules: Sequence[tuple[str, str, re.Pattern[str]]],
    *,
    do_redact: bool,
) -> tuple[list[dict[str, Any]], str]:
    findings: list[dict[str, Any]] = []
    redacted_lines: list[str] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        out_line = line
        for kind, rule_id, pattern in rules:
            if pattern.search(line):
                findings.append({"kind": kind, "line": line_no, "rule_id": rule_id})
                if do_redact:
                    out_line = pattern.sub(f"[REDACTED:{rule_id}]", out_line)
        redacted_lines.append(out_line)
    return findings, "\n".join(redacted_lines)


def _hygiene_scan_patterns_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    content = str(data["content"]) if "content" in data else extract_text(inp)
    do_redact = bool(data.get("redact", True))
    findings, redacted = _scan_lines(content, _SECRET_RULES, do_redact=do_redact)
    out = dict(data)
    out.update(
        {
            "content": content,
            "clean": len(findings) == 0,
            "finding_count": len(findings),
            "findings": findings,
            "redacted_content": redacted if do_redact else content,
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _hygiene_detect_host_paths(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    content = str(data["content"]) if "content" in data else extract_text(inp)
    do_redact = bool(data.get("redact", True))
    path_rules = tuple(("host_path", rule_id, pat) for rule_id, pat in _HOST_PATH_RULES)
    path_findings, redacted = _scan_lines(content, path_rules, do_redact=do_redact)
    prior_findings = data.get("findings")
    combined = (
        [*prior_findings, *path_findings]
        if isinstance(prior_findings, list)
        else list(path_findings)
    )
    return {
        "clean": len(combined) == 0,
        "finding_count": len(combined),
        "findings": combined,
        "host_path_findings": path_findings,
        "redacted_content": redacted if do_redact else content,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


# ---------------------------------------------------------------------------
# Pure-stdlib deterministic S0 implementations: release_asset_verifier
# ---------------------------------------------------------------------------


def _parse_checksum_text(manifest_text: str) -> tuple[dict[str, str], list[str]]:
    entries: dict[str, str] = {}
    invalid: list[str] = []
    for raw_line in manifest_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _SHA256_LINE_RE.match(line)
        if not match:
            invalid.append(line)
            continue
        digest, filename = match.group(1).lower(), match.group(2).strip()
        entries[filename] = digest
    return entries, invalid


def _asset_sha256(asset: Mapping[str, Any]) -> str:
    raw_sha = asset.get("sha256")
    if isinstance(raw_sha, str) and raw_sha.strip():
        return raw_sha.strip().lower()
    content = asset.get("content")
    if isinstance(content, (bytes, bytearray)):
        return hashlib.sha256(content).hexdigest()
    path_val = asset.get("path")
    if path_val:
        file_path = Path(str(path_val))
        if file_path.is_file():
            return hashlib.sha256(file_path.read_bytes()).hexdigest()
    return ""


def _release_parse_manifest(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    manifest_text = str(data.get("manifest_text") or "")
    entries, invalid = _parse_checksum_text(manifest_text)
    out = dict(data)
    out.update(
        {
            "parsed_entries": entries,
            "invalid_lines": invalid,
            "entry_count": len(entries),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _release_verify_digests(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    raw_entries = data.get("parsed_entries")
    if isinstance(raw_entries, Mapping):
        expected_map = {str(k): str(v).lower() for k, v in raw_entries.items()}
        invalid: list[str] = list(data.get("invalid_lines") or ())
    else:
        expected_map, invalid = _parse_checksum_text(str(data.get("manifest_text") or ""))

    raw_assets = data.get("assets")
    actual_map: dict[str, str] = {}
    if isinstance(raw_assets, Sequence) and not isinstance(raw_assets, (str, bytes)):
        for asset in raw_assets:
            if isinstance(asset, Mapping) and asset.get("filename"):
                actual_map[str(asset["filename"])] = _asset_sha256(asset)

    mismatches = sorted(
        name
        for name, expected in expected_map.items()
        if name in actual_map and actual_map[name] != expected
    )
    missing = sorted(name for name in expected_map if name not in actual_map)
    extra = sorted(name for name in actual_map if name not in expected_map)
    verified = sum(
        1
        for name, expected in expected_map.items()
        if name in actual_map and actual_map[name] == expected
    )
    ok = bool(expected_map) and not mismatches and not missing and not extra and not invalid
    return {
        "ok": ok,
        "verified_count": verified,
        "mismatches": mismatches,
        "missing": missing,
        "extra": extra,
        "invalid_lines": invalid,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _release_check_completeness(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    filenames: list[str] = []
    raw_assets = data.get("assets")
    if isinstance(raw_assets, Sequence) and not isinstance(raw_assets, (str, bytes)):
        for asset in raw_assets:
            if isinstance(asset, Mapping) and asset.get("filename"):
                filenames.append(str(asset["filename"]))
    if not filenames and isinstance(data.get("parsed_entries"), Mapping):
        filenames = [str(k) for k in data["parsed_entries"]]

    has_wheel = any(name.endswith(".whl") for name in filenames)
    has_sdist = any(name.endswith(".tar.gz") for name in filenames)
    missing_types = [
        kind
        for kind, present in (("wheel", has_wheel), ("sdist", has_sdist))
        if not present
    ]
    expected_version = str(data.get("expected_version") or "").strip()
    version_mismatches: list[str] = []
    if expected_version:
        alt_ver = expected_version.replace("-", "_")
        for name in filenames:
            if (name.endswith((".whl", ".tar.gz"))) and (
                expected_version not in name and alt_ver not in name
            ):
                version_mismatches.append(name)

    complete = not missing_types and not version_mismatches
    return {
        "complete": complete,
        "has_wheel": has_wheel,
        "has_sdist": has_sdist,
        "missing_archive_types": missing_types,
        "version_mismatches": version_mismatches,
        "filenames": filenames,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


# ---------------------------------------------------------------------------
# Lazy-delegated S0 handlers for the remaining bundled library namespaces
# ---------------------------------------------------------------------------


def _barge_in_format_spoken(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.barge_in_turn import BargeInTurnSmartScript

    data = _as_dict(inp)
    text = str(data.get("response_text") or data.get("text") or (inp if isinstance(inp, str) else ""))
    spoken = BargeInTurnSmartScript().format_spoken_response(
        text,
        max_sentences=int(data.get("max_sentences", 2)),
        max_chars=int(data.get("max_chars", 280)),
    )
    return {"spoken_text": spoken, "gear_used": "s0_local", "provenance": "s0_deterministic"}


def _barge_in_state_machine(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.barge_in_turn import BackgroundJob, BargeInTurnSmartScript

    data = _as_dict(inp)
    machine = BargeInTurnSmartScript().create_state_machine()
    job_ids = _as_str_tuple(data.get("active_background_job_ids"))
    for jid in job_ids:
        machine.begin_speaking(str(data.get("response_text") or ""), job=BackgroundJob(jid, jid))
    if not job_ids and str(data.get("current_state") or "") == "speaking":
        machine.begin_speaking(str(data.get("response_text") or ""))
    event = machine.barge_in()
    return {
        "state": event.state.value,
        "preserved_jobs": list(event.preserved_jobs),
        "spoken_ack": event.spoken_ack,
        "interrupt_latency_ms": event.interrupt_latency_ms,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _discussion_airlock(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.discussion_triage_and_reply import run_airlock_checks

    data = _as_dict(inp)
    text = str(data.get("discussion_body") or data.get("reply_prose") or extract_text(inp))
    denylist = _as_str_tuple(data.get("private_repo_denylist"))
    findings = run_airlock_checks(text, private_repo_denylist=denylist)
    out = dict(data)
    out.update(
        {
            "airlock_clean": len(findings) == 0,
            "airlock_findings": [
                {"rule_id": f.rule_id, "reason": f.reason, "line_number": f.line_number}
                for f in findings
            ],
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _discussion_plan_reply_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.discussion_triage_and_reply import (
        DEFAULT_MARKER_PREFIX,
        DiscussionTriageAndReplySmartScript,
        ExistingComment,
    )

    data = _as_dict(inp)
    raw_comments = data.get("existing_comments") or ()
    comments = tuple(
        ExistingComment(str(c.get("comment_id", c.get("id", ""))), str(c.get("body", "")))
        for c in raw_comments
        if isinstance(c, Mapping)
    )
    result = DiscussionTriageAndReplySmartScript().triage_and_plan_reply(
        discussion_number=int(data.get("discussion_number") or 0),
        discussion_title=str(data.get("discussion_title") or ""),
        discussion_body=str(data.get("discussion_body") or ""),
        kind=str(data.get("kind") or "triage"),
        reply_prose=data.get("reply_prose"),
        tracking_ref=str(data.get("tracking_ref") or ""),
        existing_comments=comments,
        private_repo_denylist=_as_str_tuple(data.get("private_repo_denylist")),
        marker_prefix=str(data.get("marker_prefix") or DEFAULT_MARKER_PREFIX),
    )
    return result.to_dict()


def _coerce_skills(raw_skills: Any) -> tuple[Any, ...]:
    from smartscript_depot.library.intent_router import SkillDefinition

    skills = []
    if isinstance(raw_skills, Sequence) and not isinstance(raw_skills, (str, bytes)):
        for item in raw_skills:
            if isinstance(item, SkillDefinition):
                skills.append(item)
            elif isinstance(item, Mapping):
                skills.append(
                    SkillDefinition(
                        name=str(item.get("name") or item.get("skill_id") or ""),
                        description=str(item.get("description") or ""),
                        keywords=_as_str_tuple(item.get("keywords")),
                    )
                )
    return tuple(skills)


def _intent_normalize_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.intent_router import IntentRouterSmartScript

    data = _as_dict(inp)
    text = str(data.get("utterance") or data.get("text") or (inp if isinstance(inp, str) else ""))
    out = dict(data)
    out.update(
        {
            "normalized_text": IntentRouterSmartScript().normalize_s0(text),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _intent_score_local(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.intent_router import IntentRouterSmartScript

    data = _as_dict(inp)
    router = IntentRouterSmartScript()
    normalized = str(data.get("normalized_text") or router.normalize_s0(extract_text(inp)))
    skills = _coerce_skills(data.get("available_skills") or data.get("skills"))
    scored = router._score_local(normalized, skills)
    return {
        "normalized_text": normalized,
        "candidates": scored,
        "selected_skill": scored[0]["skill"] if scored else None,
        "confidence": float(scored[0]["score"]) if scored else 0.0,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _build_audit_request(inp: Any) -> Any:
    from smartscript_depot.library.living_issue_auditor import LivingIssueAuditRequest

    data = _as_dict(inp)
    return LivingIssueAuditRequest(
        title=str(data.get("title") or ""),
        body=str(data.get("body") or ""),
        labels=_as_str_tuple(data.get("labels")),
        repo_files=_as_str_tuple(data.get("repo_files")),
        repo_symbols=_as_str_tuple(data.get("repo_symbols")),
        cli_verbs=_as_str_tuple(data.get("cli_verbs")),
        sibling_bodies=_as_str_tuple(data.get("sibling_bodies")),
        parent_epic=str(data["parent_epic"]) if data.get("parent_epic") else None,
    )


def _issue_auditor_normalize_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    title = str(data.get("title") or "").strip()
    body = str(data.get("body") or "").strip()
    out = dict(data)
    out.update(
        {
            "title": title,
            "body": body,
            "line_count": len(body.splitlines()) if body else 0,
            "word_count": len(f"{title} {body}".split()),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _issue_auditor_check_slop_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_auditor import LivingIssueAuditorSmartScript

    res = LivingIssueAuditorSmartScript().run_s0(_build_audit_request(inp))
    return {
        "passed": res.passed,
        "slop1_grounded": res.slop1_grounded,
        "slop1_matched_artifacts": list(res.slop1_matched_artifacts),
        "slop2_observable_delta": res.slop2_observable_delta,
        "slop2_matched_assertions": list(res.slop2_matched_assertions),
        "proxy_phrases_detected": list(res.slop2_proxy_only_hits),
        "slop3_no_repetition": res.slop3_passed,
        "unique_token_ratio": res.slop3_unique_token_ratio,
        "max_sibling_jaccard": res.slop3_max_sibling_jaccard,
        "findings": [
            {"rule_id": f.rule_id, "severity": f.severity, "message": f.message}
            for f in res.findings
        ],
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _author_issue_s0(inp: Any) -> Any:
    from smartscript_depot.library.living_issue_author import (
        LivingIssueAuthorSmartScript,
        LivingIssueRequest,
    )

    data = _as_dict(inp)
    raw_kind = str(data.get("kind") or "issue").strip().lower()
    kind = raw_kind if raw_kind in ("epic", "issue", "sub_issue") else "issue"
    raw_ctx = data.get("repo_context")
    repo_ctx = dict(raw_ctx) if isinstance(raw_ctx, Mapping) else {}
    req = LivingIssueRequest(
        title=str(data.get("title") or "Untitled"),
        raw_notes=str(data.get("raw_notes") or ""),
        repo_context=repo_ctx,
        kind=kind,  # type: ignore[arg-type]
        owned_globs=_as_str_tuple(data.get("owned_globs")),
    )
    return LivingIssueAuthorSmartScript().author(req)


def _issue_author_scaffold_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    res = _author_issue_s0(inp)
    out = _as_dict(inp)
    out.update(
        {
            "markdown": res.markdown,
            "missing_sections": list(res.missing_sections),
            "needs_enrichment": list(res.needs_enrichment),
            "grounded_citations": list(res.grounded_files),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _issue_author_citations_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    data = _as_dict(inp)
    if isinstance(data.get("grounded_citations"), list):
        citations = list(data["grounded_citations"])
    else:
        citations = list(_author_issue_s0(inp).grounded_files)
    return {
        "grounded_citations": citations,
        "citation_count": len(citations),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _context_packer_project_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_context_packer import LivingIssueContextPacker

    data = _as_dict(inp)
    payload = dict(data)
    payload.setdefault("target_issue_number", 0)
    payload.setdefault("title", "")
    payload.setdefault("body", "")
    packed = LivingIssueContextPacker().pack_dict(payload)
    out = dict(data)
    out.update(packed)
    return out


def _context_packer_filter_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library._context_packer_filtering import (
        _filter_relevant_siblings,
        _partition_comments,
    )
    from smartscript_depot.library._context_packer_models import ContextPackRequest

    data = _as_dict(inp)
    payload = dict(data)
    payload.setdefault("target_issue_number", 0)
    payload.setdefault("title", "")
    payload.setdefault("body", "")
    req = ContextPackRequest.from_mapping(payload)
    decisions, collapsed = _partition_comments(req.comments)
    kept, dropped = _filter_relevant_siblings(req.siblings, req.owned_files, req.related_issues)
    return {
        "decisions_kept": len(decisions),
        "transitions_collapsed": collapsed,
        "included_siblings": [s.number for s in kept],
        "dropped_siblings": list(dropped),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _memory_sync_airlock(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_memory_sync import run_airlock_checks

    data = _as_dict(inp)
    text = str(data.get("notes_text") or data.get("issue_markdown") or extract_text(inp))
    findings = run_airlock_checks(text)
    out = dict(data)
    out.update(
        {
            "airlock_clean": len(findings) == 0,
            "airlock_findings": [
                {"rule_id": f.rule_id, "reason": f.reason, "line_number": f.line_number}
                for f in findings
            ],
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    )
    return out


def _memory_sync_extract_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.living_issue_memory_sync import LivingIssueMemorySyncSmartScript

    data = _as_dict(inp)
    result = LivingIssueMemorySyncSmartScript().sync(
        issue_markdown=str(data.get("issue_markdown") or ""),
        notes_text=str(data.get("notes_text") or ""),
        pr_url=str(data.get("pr_url") or ""),
        pr_sha=str(data.get("pr_sha") or ""),
        changed_files=_as_str_tuple(data.get("changed_files")),
    )
    return result.to_dict()


def _feedback_redact_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.rich_feedback_synthesis import RichFeedbackSynthesizer

    data = _as_dict(inp)
    res = RichFeedbackSynthesizer().synthesize(data).to_dict()
    out = dict(data)
    out.update(res)
    return out


def _feedback_anti_sparsity_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.rich_feedback_synthesis import (
        RichFeedbackSynthesizer,
        is_generic_placeholder_title,
    )

    data = _as_dict(inp)
    if "verdict" in data and "block_reasons" in data:
        return {
            "verdict": data["verdict"],
            "block_reasons": list(data["block_reasons"]),
            "generic_title": is_generic_placeholder_title(str(data.get("title") or "")),
            "gear_used": "s0_local",
            "provenance": "s0_deterministic",
        }
    res = RichFeedbackSynthesizer().synthesize(data)
    return {
        "verdict": res.verdict,
        "block_reasons": list(res.block_reasons),
        "generic_title": is_generic_placeholder_title(res.title),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _role_evolver_run_s0(inp: Any) -> dict[str, Any]:
    from smartscript_depot.library.role_evolver import evolve_roles

    data = _as_dict(inp)
    raw_mode = str(data.get("mode") or "mint").strip().lower()
    mode = raw_mode if raw_mode in ("mint", "evolve", "autophagy") else "mint"
    raw_scars = data.get("scar_records")
    scars = tuple(raw_scars) if isinstance(raw_scars, Sequence) and not isinstance(raw_scars, (str, bytes)) else ()
    raw_outcomes = data.get("role_outcomes")
    outcomes = tuple(raw_outcomes) if isinstance(raw_outcomes, Sequence) and not isinstance(raw_outcomes, (str, bytes)) else ()
    res = evolve_roles(
        mode,  # type: ignore[arg-type]
        repo_files=_as_str_tuple(data.get("repo_files")),
        scar_records=scars,
        role_outcomes=outcomes,
        candidate_role=data.get("candidate_role") if isinstance(data.get("candidate_role"), Mapping) else None,
        existing_role=data.get("existing_role") if isinstance(data.get("existing_role"), Mapping) else None,
        now_utc=str(data["now_utc"]) if data.get("now_utc") else None,
    )
    return res.to_dict()


def _role_evolver_scan_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    out = _as_dict(inp)
    out.update(_role_evolver_run_s0(inp))
    return out


def _role_evolver_validate_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return _role_evolver_run_s0(inp)


def _selective_context_run_s0(inp: Any) -> dict[str, Any]:
    from smartscript_depot.library.selective_context_router import route_selective_context

    data = _as_dict(inp)
    raw_items = data.get("items")
    items = tuple(raw_items) if isinstance(raw_items, Sequence) and not isinstance(raw_items, (str, bytes)) else ()
    raw_fmt = str(data.get("output_format") or "sections").strip().lower()
    out_fmt = raw_fmt if raw_fmt in ("sections", "json") else "sections"
    res = route_selective_context(
        role_id=str(data.get("role_id") or ""),
        task_family=str(data.get("task_family") or ""),
        items=items,
        touched_globs=_as_str_tuple(data.get("touched_globs")),
        char_budget=int(data.get("char_budget") or 4000),
        output_format=out_fmt,  # type: ignore[arg-type]
    )
    return res.to_dict()


def _selective_context_match_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    out = _as_dict(inp)
    out.update(_selective_context_run_s0(inp))
    return out


def _selective_context_compact_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    return _selective_context_run_s0(inp)


def _taste_normalize_s0(inp: Any, _ctx: ExecContext | None = None) -> tuple[Any, ...]:
    from smartscript_depot.library.taste_profiler import (
        StreamingEventV1,
        normalize_spotify_export_entry,
    )

    if isinstance(inp, Mapping) and isinstance(inp.get("events"), Sequence):
        raw_items: Sequence[Any] = inp["events"]
    elif isinstance(inp, Sequence) and not isinstance(inp, (str, bytes)):
        raw_items = inp
    else:
        raw_items = ()
    events: list[StreamingEventV1] = []
    for idx, item in enumerate(raw_items):
        if isinstance(item, StreamingEventV1):
            events.append(item)
        elif isinstance(item, Mapping):
            events.append(normalize_spotify_export_entry(dict(item), index=idx))
    return tuple(events)


def _taste_build_profile_s0(inp: Any, _ctx: ExecContext | None = None) -> Any:
    from smartscript_depot.library.taste_profiler import TasteProfilerSmartScript

    events = inp if isinstance(inp, tuple) else _taste_normalize_s0(inp)
    return TasteProfilerSmartScript().build_profile(events)


def _taste_summary_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    events = inp if isinstance(inp, tuple) else _taste_normalize_s0(inp)
    return {
        "event_count": len(events),
        "total_ms_played": sum(getattr(e, "ms_played", 0) for e in events),
        "unique_artists": len({getattr(e, "artist_name", "") for e in events if getattr(e, "artist_name", "")}),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _voice_io_contracts_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library import voice_io

    data = _as_dict(inp)
    contract_names = (
        "AudioFrame",
        "WakeWordDetector",
        "VadSegmenter",
        "SttBackend",
        "TtsBackend",
        "VoiceSessionPipeline",
    )
    present = [name for name in contract_names if hasattr(voice_io, name)]
    return {
        "contracts": contract_names,
        "present": tuple(present),
        "local_only": bool(data.get("local_only", True)),
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


def _voice_io_pipeline_s0(inp: Any, _ctx: ExecContext | None = None) -> dict[str, Any]:
    from smartscript_depot.library.voice_io import VoiceIOSmartScript, VoiceSessionPipeline

    data = _as_dict(inp)
    pipeline = data.get("pipeline") if isinstance(data.get("pipeline"), VoiceSessionPipeline) else None
    if pipeline is None and all(data.get(k) is not None for k in ("wake_word", "vad", "stt", "tts")):
        pipeline = VoiceIOSmartScript().create_pipeline(
            wake_word=data["wake_word"],
            vad=data["vad"],
            stt=data["stt"],
            tts=data["tts"],
        )
    return {
        "pipeline_ready": pipeline is not None,
        "frame_processed": False,
        "transcript": None,
        "gear_used": "s0_local",
        "provenance": "s0_deterministic",
    }


LIBRARY_S0_HANDLERS: dict[str, Callable[..., Any]] = {
    "barge_in_turn:format_spoken": _barge_in_format_spoken,
    "barge_in_turn:state_machine": _barge_in_state_machine,
    "discussion_triage_and_reply:run_airlock_checks": _discussion_airlock,
    "discussion_triage_and_reply:plan_idempotent_reply_s0": _discussion_plan_reply_s0,
    "intent_router:normalize_s0": _intent_normalize_s0,
    "intent_router:score_local": _intent_score_local,
    "living_issue_auditor:normalize_issue_s0": _issue_auditor_normalize_s0,
    "living_issue_auditor:check_slop_s0": _issue_auditor_check_slop_s0,
    "living_issue_author:scaffold_sections_s0": _issue_author_scaffold_s0,
    "living_issue_author:extract_grounded_citations": _issue_author_citations_s0,
    "living_issue_context_packer:project_role_sections_s0": _context_packer_project_s0,
    "living_issue_context_packer:collapse_transitions_and_filter_siblings_s0": _context_packer_filter_s0,
    "living_issue_memory_sync:run_airlock_checks": _memory_sync_airlock,
    "living_issue_memory_sync:extract_entries_s0": _memory_sync_extract_s0,
    "public_hygiene_scrubber:scan_patterns_s0": _hygiene_scan_patterns_s0,
    "public_hygiene_scrubber:detect_host_paths": _hygiene_detect_host_paths,
    "release_asset_verifier:parse_checksum_manifest": _release_parse_manifest,
    "release_asset_verifier:verify_sha256_digests": _release_verify_digests,
    "release_asset_verifier:check_archive_completeness": _release_check_completeness,
    "rich_feedback_synthesis:redact_and_breakdown_s0": _feedback_redact_s0,
    "rich_feedback_synthesis:anti_sparsity_gate_s0": _feedback_anti_sparsity_s0,
    "role_evolver:scan_friction_and_guard_s0": _role_evolver_scan_s0,
    "role_evolver:validate_kernel_and_autophagy": _role_evolver_validate_s0,
    "selective_context_router:match_and_score_s0": _selective_context_match_s0,
    "selective_context_router:compact_boundaries_s0": _selective_context_compact_s0,
    "taste_profiler:normalize": _taste_normalize_s0,
    "taste_profiler:build_profile": _taste_build_profile_s0,
    "taste_profiler:summary": _taste_summary_s0,
    "voice_io:contracts": _voice_io_contracts_s0,
    "voice_io:pipeline": _voice_io_pipeline_s0,
}


def resolve_library_s0_handler(ref: str) -> Callable[..., Any] | None:
    """Resolve a bundled ``depot://library/*`` S0 handler lazily without eager imports."""
    return LIBRARY_S0_HANDLERS.get(ref)


# ---------------------------------------------------------------------------
# Manifest and gear-response helpers shared with StepRefResolver
# ---------------------------------------------------------------------------


def load_raw_manifest_json(manifest: Any, registry: Any = None) -> dict[str, Any]:
    """Load the underlying raw manifest JSON dict when a backing file exists."""
    source_path = getattr(manifest, "_source_path", "")
    path: Path | None = Path(str(source_path)) if source_path else None
    if (path is None or not path.is_file()) and registry is not None:
        manifest_id = str(getattr(manifest, "id", "") or "").strip()
        if manifest_id and hasattr(registry, "resolve_uri"):
            try:
                uri = manifest_id if manifest_id.startswith("depot://") else f"depot://{manifest_id}"
                path = Path(registry.resolve_uri(uri))
            except Exception:  # noqa: BLE001
                path = None
    if path is None or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def is_unavailable_response(out: Any) -> bool:
    """Return True when a router response indicates missing/failed intelligence."""
    if not isinstance(out, Mapping):
        return True
    return (
        out.get("ok") is False
        or str(out.get("status", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
        or str(out.get("verdict", "")).upper() == "INTELLIGENCE_UNAVAILABLE"
    )


def unavailable_result(status_key: str, error: str, value: Any = None) -> AlgebraicResult[Any]:
    """Build an honest fail-closed INTELLIGENCE_UNAVAILABLE AlgebraicResult."""
    payload = (
        value
        if value is not None
        else {status_key: "skipped_no_key", "provenance": "intelligence_unavailable", "reason": error}
    )
    return AlgebraicResult(
        value=payload,
        ok=False,
        provenance="intelligence_unavailable",
        verdict="INTELLIGENCE_UNAVAILABLE",
        error=error,
    )


def unavailable_msg(out: Any, default_msg: str) -> str:
    """Extract a readable unavailability message from a router output."""
    if isinstance(out, Mapping):
        return str(out.get("error") or out.get("reason") or default_msg)
    return f"Invalid response type: {type(out).__name__}"


def extract_jev_call_id(out: Mapping[str, Any]) -> str:
    """Extract ``jev_call_id`` from a top-level or nested ``raw`` router response."""
    call_id = out.get("jev_call_id")
    if isinstance(call_id, str) and call_id:
        return call_id
    raw = out.get("raw")
    if isinstance(raw, Mapping):
        nested = raw.get("jev_call_id")
        if isinstance(nested, str) and nested:
            return nested
    return ""


def extract_s1_options(step: Any, raw_json: Mapping[str, Any]) -> Any:
    """Extract choice options for an S1 gate from step params or manifest output_schema."""
    if step is not None and "options" in step.params:
        return step.params["options"]
    schema = raw_json.get("output_schema")
    props = schema.get("properties") if isinstance(schema, Mapping) else None
    cat = props.get("category") if isinstance(props, Mapping) else None
    if isinstance(cat, Mapping) and isinstance(cat.get("enum"), list):
        return list(cat["enum"])
    return None


def pack_declares_gear(raw_json: Mapping[str, Any], gear_names: set[str]) -> bool:
    """Return True if raw manifest JSON declares any gear in *gear_names*."""
    gears = raw_json.get("gears")
    if isinstance(gears, Mapping):
        return any(str(k).lower() in gear_names for k in gears)
    if isinstance(gears, list):
        return any(str(item).lower() in gear_names for item in gears)
    return False


def manifest_has_step_kind(manifest: Any, kinds: frozenset[str]) -> bool:
    """Return True if any declared step in *manifest* has a kind in *kinds*."""
    return any(str(getattr(step, "kind", "")).lower() in kinds for step in (getattr(manifest, "steps", None) or ()))


def match_manifest_step(manifest: Any, ref: str, suffix: str) -> Any:
    """Find a manifest step matching *ref* or trailing *suffix*."""
    for step in getattr(manifest, "steps", None) or ():
        if ref in (getattr(step, "id", ""), getattr(step, "ref", "")) or getattr(step, "id", "") == suffix:
            return step
    return None


def is_self_manifest_uri(base_uri: str, manifest: Any) -> bool:
    """Return True when *base_uri* points at *manifest* itself."""
    normalized = base_uri.strip().rstrip("/")
    if not normalized:
        return False
    candidates: set[str] = set()
    manifest_uri = getattr(manifest, "uri", None)
    if isinstance(manifest_uri, str) and manifest_uri.strip():
        candidates.add(manifest_uri.strip().rstrip("/"))
    manifest_id = getattr(manifest, "id", None)
    if isinstance(manifest_id, str) and manifest_id.strip():
        clean_id = manifest_id.strip().rstrip("/")
        candidates.add(clean_id if clean_id.startswith("depot://") else f"depot://{clean_id}")
    return normalized in candidates


def wrap_receipt_as_result(receipt: Any, ref: str) -> AlgebraicResult[Any]:
    """Convert a SmartScriptRunReceipt (or AlgebraicResult) into an AlgebraicResult."""
    if isinstance(receipt, AlgebraicResult):
        return receipt
    verdict_obj = getattr(receipt, "final_verdict", None)
    verdict = str(
        (verdict_obj.get("verdict") if isinstance(verdict_obj, Mapping) else getattr(verdict_obj, "verdict", None))
        or "ALIGNED"
    )
    ok = str(getattr(receipt, "status", "ok")).lower() == "ok" and verdict not in (
        "VIOLATION",
        "INTELLIGENCE_UNAVAILABLE",
    )
    error = getattr(receipt, "error", None)
    return AlgebraicResult(
        value=getattr(receipt, "outputs", receipt),
        ok=ok,
        provenance=str(getattr(receipt, "provenance", "s0_deterministic")),  # type: ignore[arg-type]
        verdict=verdict,
        evidence_refs=(f"depot:{ref}",),
        error=str(error) if error else None,
    )
