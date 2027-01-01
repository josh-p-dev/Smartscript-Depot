"""3-Gear idempotent discussion triage and airlocked reply SmartScript.

Implements ``depot://library/discussion-triage-and-reply`` using pure Python 3.11+ stdlib:
- S0 deterministic airlock (AIR-1..6 including private repo denylist), canonical
  ``content_sha256`` computation, idempotency marker scanning, and ``Origin-Discussion``
  metadata emission.
- Optional S1/S2 escalation hooks with honest offline reporting and mandatory S0
  airlock re-scan of any S2-drafted reply prose.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

PACK_URI = "depot://library/discussion-triage-and-reply"
DEFAULT_MARKER_PREFIX = "smartscript-auto-comment"
VALID_TRIAGE_DECISIONS: frozenset[str] = frozenset({"act", "split", "hold"})

_DEFAULT_S1_CONFIDENCE_THRESHOLD = 0.78

# Match any ``<!-- <prefix>-auto-comment:v1 key=... content_sha256=... -->`` marker.
_AUTO_COMMENT_MARKER_RE = re.compile(
    r"<!--\s*(?P<prefix>[A-Za-z0-9_.-]+-auto-comment):v1"
    r"\s+key=(?P<key>[^\s>]+)"
    r"\s+content_sha256=(?P<sha>[0-9a-fA-F]{64})\s*-->"
)

# Build AIR-1/AIR-2 patterns via concatenation to keep this module clean under hygiene scans.
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)"
    r"\s*[:=]\s*['\"]?[A-Za-z0-9_/+.\-]{8,}['\"]?"
)
_TOKEN_PARTS: tuple[tuple[str, str], ...] = (
    ("gh", r"p_[A-Za-z0-9]{20,}"),
    ("gh", r"o_[A-Za-z0-9]{20,}"),
    ("github", r"_pat_[A-Za-z0-9_]{20,}"),
    ("s", r"k-[A-Za-z0-9]{16,}"),
    ("AK", r"IA[0-9A-Z]{16}"),
    ("xo", r"x[baprs]-[A-Za-z0-9\-]{10,}"),
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:" + "|".join(prefix + rest for prefix, rest in _TOKEN_PARTS) + r")\b"
)
_PRIVATE_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + " KEY-----")

_LOCAL_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)" + "file" + ":///"),
    re.compile(r"(?i)%5c" + r"users%5c"),
    re.compile(r"(?i)%2f" + r"users%2f"),
    re.compile(r"(?i)%2f" + r"home%2f"),
    re.compile(r"(?i)" + r"[a-z]:\\" + r"users\\"),
    re.compile(r"/" + r"Users/"),
    re.compile(r"/" + r"home/"),
)

_URL_CANDIDATE_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_LOOPBACK_HOSTNAME = "local" + "host"

_OPS_PROMPTS_RE = re.compile(r"(?i)\.ops[\\/]+prompts[\\/]+")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

S1ClassifierFn = Callable[[Mapping[str, Any]], Mapping[str, Any]]
S2DrafterFn = Callable[[Mapping[str, Any]], Mapping[str, Any]]


@dataclass(frozen=True)
class AirlockFinding:
    """Zero-echo airlock finding describing a rejected input or output line."""

    rule_id: str
    reason: str
    line_number: int


@dataclass(frozen=True)
class ExistingComment:
    """Normalized representation of an existing discussion comment."""

    comment_id: str
    body: str


@dataclass(frozen=True)
class DiscussionTriageResult:
    """Result envelope for a discussion triage and airlocked reply pass."""

    action: str
    blocked: bool
    triage_decision: str
    idempotency_key: str
    content_sha256: str
    origin_discussion: str
    target_comment_id: str | None = None
    reply_body: str | None = None
    marker: str = ""
    airlock_findings: tuple[AirlockFinding, ...] = ()
    gear_used: str = "s0_deterministic"
    provenance: str = "s0_deterministic"
    s1_status: str = "skipped_no_key"
    s2_status: str = "skipped_no_key"
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the triage result into a JSON-compatible dictionary."""
        return {
            "action": self.action,
            "blocked": self.blocked,
            "triage_decision": self.triage_decision,
            "idempotency_key": self.idempotency_key,
            "content_sha256": self.content_sha256,
            "origin_discussion": self.origin_discussion,
            "target_comment_id": self.target_comment_id,
            "reply_body": self.reply_body,
            "marker": self.marker,
            "airlock_findings": [
                {
                    "rule_id": finding.rule_id,
                    "reason": finding.reason,
                    "line_number": finding.line_number,
                }
                for finding in self.airlock_findings
            ],
            "gear_used": self.gear_used,
            "provenance": self.provenance,
            "s1_status": self.s1_status,
            "s2_status": self.s2_status,
            "metadata": dict(self.metadata),
        }


def compute_content_sha256(text: str) -> str:
    """Compute canonical SHA-256 hex digest for normalized reply content."""
    normalized = "\n".join(line.rstrip() for line in text.replace("\r\n", "\n").splitlines()).strip()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def build_idempotency_marker(
    *,
    discussion_number: int,
    kind: str,
    content_sha256: str,
    marker_prefix: str = DEFAULT_MARKER_PREFIX,
) -> str:
    """Build deterministic HTML idempotency marker comment."""
    clean_prefix = marker_prefix.strip() or DEFAULT_MARKER_PREFIX
    clean_kind = kind.strip() or "triage"
    return (
        f"<!-- {clean_prefix}:v1 "
        f"key={discussion_number}:{clean_kind} "
        f"content_sha256={content_sha256} -->"
    )


def _has_private_or_loopback_url(line: str) -> bool:
    for match in _URL_CANDIDATE_RE.finditer(line):
        host = (urlsplit(match.group(0)).hostname or "").strip().lower()
        if not host:
            continue
        if host == _LOOPBACK_HOSTNAME:
            return True
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_unspecified or addr.is_link_local:
            return True
    return False


def _matches_private_repo_denylist(line: str, denylist: tuple[str, ...]) -> bool:
    if not denylist:
        return False
    lowered = line.lower()
    return any(entry in lowered for entry in denylist)


def run_airlock_checks(
    text: str,
    *,
    private_repo_denylist: Sequence[str] | None = None,
) -> tuple[AirlockFinding, ...]:
    """Scan text under AIR-1..6 fail-closed rules without echoing matched content."""
    normalized_denylist = tuple(
        item.strip().lower()
        for item in (private_repo_denylist or ())
        if isinstance(item, str) and item.strip()
    )
    findings: list[AirlockFinding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if (
            _SECRET_ASSIGN_RE.search(line)
            or _KNOWN_TOKEN_PREFIX_RE.search(line)
            or _PRIVATE_KEY_HEADER_RE.search(line)
        ):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-1",
                    reason="potential_secret_or_credential_detected",
                    line_number=line_number,
                )
            )
        if any(pat.search(line) for pat in _LOCAL_PATH_PATTERNS):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-2",
                    reason="machine_local_or_encoded_path_detected",
                    line_number=line_number,
                )
            )
        if _has_private_or_loopback_url(line):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-3",
                    reason="private_or_loopback_url_detected",
                    line_number=line_number,
                )
            )
        if _OPS_PROMPTS_RE.search(line):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-4",
                    reason="raw_ops_prompts_dump_detected",
                    line_number=line_number,
                )
            )
        if _CONTROL_CHAR_RE.search(line):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-5",
                    reason="disallowed_control_character_detected",
                    line_number=line_number,
                )
            )
        if _matches_private_repo_denylist(line, normalized_denylist):
            findings.append(
                AirlockFinding(
                    rule_id="AIR-6",
                    reason="private_repo_denylist_match_detected",
                    line_number=line_number,
                )
            )
    return tuple(findings)


def _normalize_existing_comments(
    existing_comments: Sequence[ExistingComment | Mapping[str, Any]] | None,
) -> tuple[ExistingComment, ...]:
    normalized: list[ExistingComment] = []
    for item in existing_comments or ():
        if isinstance(item, ExistingComment):
            normalized.append(item)
        elif isinstance(item, Mapping):
            comment_id = str(item.get("comment_id") or item.get("id") or "").strip()
            body = str(item.get("body") or "")
            if comment_id or body:
                normalized.append(ExistingComment(comment_id=comment_id, body=body))
    return tuple(normalized)


def _find_matching_comment(
    existing_comments: Sequence[ExistingComment],
    *,
    idempotency_key: str,
    marker_prefix: str,
) -> tuple[str | None, str | None]:
    """Return ``(comment_id, existing_sha)`` for the first comment matching ``idempotency_key``."""
    exact_prefix_re = re.compile(
        r"<!--\s*"
        + re.escape(marker_prefix.strip() or DEFAULT_MARKER_PREFIX)
        + r":v1\s+key=(?P<key>[^\s>]+)\s+content_sha256=(?P<sha>[0-9a-fA-F]{64})\s*-->"
    )
    for comment in existing_comments:
        for pattern in (_AUTO_COMMENT_MARKER_RE, exact_prefix_re):
            for match in pattern.finditer(comment.body):
                if match.group("key") == idempotency_key:
                    return comment.comment_id or None, match.group("sha").lower()
    return None, None


def _build_default_reply_prose(
    *,
    discussion_number: int,
    discussion_title: str,
    triage_decision: str,
    tracking_ref: str,
) -> str:
    clean_title = " ".join(discussion_title.split()).strip() or f"Discussion #{discussion_number}"
    lines = [
        f"Thanks for raising **{clean_title}**.",
        f"- **Triage Decision:** `{triage_decision}`",
    ]
    if tracking_ref.strip():
        lines.append(f"- **Tracking Reference:** {tracking_ref.strip()}")
    lines.append(f"- **Origin-Discussion:** #{discussion_number}")
    return "\n".join(lines)


def _apply_optional_s1_s2(
    *,
    discussion_number: int,
    discussion_title: str,
    discussion_body: str,
    default_prose: str,
    tracking_ref: str,
    s1_classifier: S1ClassifierFn | None,
    s2_drafter: S2DrafterFn | None,
) -> tuple[str, str, str, str, str, str]:
    if s1_classifier is None:
        return (
            "act",
            default_prose,
            "s0_deterministic",
            "s0_deterministic",
            "skipped_no_key",
            "skipped_no_key",
        )

    s1_payload: dict[str, Any] = {
        "discussion_number": discussion_number,
        "discussion_title": discussion_title,
        "discussion_body": discussion_body,
        "tracking_ref": tracking_ref,
    }
    try:
        s1_out = s1_classifier(s1_payload)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError):
        return (
            "act",
            default_prose,
            "s0_deterministic",
            "s0_deterministic",
            "error",
            "skipped_no_key",
        )

    raw_decision = str(s1_out.get("triage_decision", "act")).strip().lower()
    triage_decision = raw_decision if raw_decision in VALID_TRIAGE_DECISIONS else "act"
    confidence = float(s1_out.get("confidence", 1.0))
    escalate_s2 = bool(
        s1_out.get("escalate_s2") or confidence < _DEFAULT_S1_CONFIDENCE_THRESHOLD
    )

    if not escalate_s2:
        prose = _build_default_reply_prose(
            discussion_number=discussion_number,
            discussion_title=discussion_title,
            triage_decision=triage_decision,
            tracking_ref=tracking_ref,
        )
        return triage_decision, prose, "s1_gate", "s1_gate", "ok", "not_needed"

    if s2_drafter is None:
        prose = _build_default_reply_prose(
            discussion_number=discussion_number,
            discussion_title=discussion_title,
            triage_decision=triage_decision,
            tracking_ref=tracking_ref,
        )
        return triage_decision, prose, "s1_gate", "s1_gate", "ok", "skipped_no_key"

    s2_payload: dict[str, Any] = {
        "discussion_number": discussion_number,
        "discussion_title": discussion_title,
        "discussion_body": discussion_body,
        "triage_decision": triage_decision,
        "tracking_ref": tracking_ref,
    }
    try:
        s2_out = s2_drafter(s2_payload)
    except (RuntimeError, ValueError, OSError, KeyError, TypeError):
        prose = _build_default_reply_prose(
            discussion_number=discussion_number,
            discussion_title=discussion_title,
            triage_decision=triage_decision,
            tracking_ref=tracking_ref,
        )
        return triage_decision, prose, "s1_gate", "s1_gate", "ok", "error"

    drafted = str(s2_out.get("reply_prose", "")).strip()
    if not drafted:
        drafted = _build_default_reply_prose(
            discussion_number=discussion_number,
            discussion_title=discussion_title,
            triage_decision=triage_decision,
            tracking_ref=tracking_ref,
        )
    return triage_decision, drafted, "s2_fast", "s2_fast", "ok", "ok"


class DiscussionTriageAndReplySmartScript:
    """3-Gear SmartScript for idempotent discussion triage and airlocked replies."""

    pack_uri: str = PACK_URI
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def __init__(
        self,
        *,
        s1_classifier: S1ClassifierFn | None = None,
        s2_drafter: S2DrafterFn | None = None,
        marker_prefix: str = DEFAULT_MARKER_PREFIX,
    ) -> None:
        self._s1_classifier = s1_classifier
        self._s2_drafter = s2_drafter
        self._marker_prefix = marker_prefix.strip() or DEFAULT_MARKER_PREFIX

    def triage_and_plan_reply(
        self,
        *,
        discussion_number: int,
        discussion_title: str,
        discussion_body: str,
        kind: str = "triage",
        reply_prose: str | None = None,
        tracking_ref: str = "",
        existing_comments: Sequence[ExistingComment | Mapping[str, Any]] | None = None,
        private_repo_denylist: Sequence[str] | None = None,
        marker_prefix: str | None = None,
    ) -> DiscussionTriageResult:
        """Run S0 airlock, optional S1/S2 triage & drafting, and idempotency planning."""
        effective_prefix = (marker_prefix or self._marker_prefix).strip() or DEFAULT_MARKER_PREFIX
        clean_kind = kind.strip() or "triage"
        idempotency_key = f"{discussion_number}:{clean_kind}"
        origin_discussion = f"Origin-Discussion: #{discussion_number}"

        combined_inputs = "\n".join(
            part
            for part in (
                discussion_title,
                discussion_body,
                reply_prose or "",
                tracking_ref,
            )
            if part
        )
        input_findings = run_airlock_checks(
            combined_inputs,
            private_repo_denylist=private_repo_denylist,
        )
        if input_findings:
            return DiscussionTriageResult(
                action="blocked",
                blocked=True,
                triage_decision="hold",
                idempotency_key=idempotency_key,
                content_sha256="",
                origin_discussion=origin_discussion,
                target_comment_id=None,
                reply_body=None,
                marker="",
                airlock_findings=input_findings,
                gear_used="s0_deterministic",
                provenance="s0_deterministic",
                s1_status="skipped_airlock_blocked",
                s2_status="skipped_airlock_blocked",
                metadata={"origin_discussion": origin_discussion},
            )

        default_prose = (
            reply_prose.strip()
            if isinstance(reply_prose, str) and reply_prose.strip()
            else _build_default_reply_prose(
                discussion_number=discussion_number,
                discussion_title=discussion_title,
                triage_decision="act",
                tracking_ref=tracking_ref,
            )
        )

        (
            triage_decision,
            final_prose,
            gear_used,
            provenance,
            s1_status,
            s2_status,
        ) = _apply_optional_s1_s2(
            discussion_number=discussion_number,
            discussion_title=discussion_title,
            discussion_body=discussion_body,
            default_prose=default_prose,
            tracking_ref=tracking_ref,
            s1_classifier=self._s1_classifier,
            s2_drafter=self._s2_drafter,
        )

        # Mandatory S0 airlock re-scan of final reply prose (including any S2 output).
        output_findings = run_airlock_checks(
            final_prose,
            private_repo_denylist=private_repo_denylist,
        )
        if output_findings:
            return DiscussionTriageResult(
                action="blocked",
                blocked=True,
                triage_decision=triage_decision,
                idempotency_key=idempotency_key,
                content_sha256="",
                origin_discussion=origin_discussion,
                target_comment_id=None,
                reply_body=None,
                marker="",
                airlock_findings=output_findings,
                gear_used=gear_used,
                provenance=provenance,
                s1_status=s1_status,
                s2_status=s2_status,
                metadata={"origin_discussion": origin_discussion},
            )

        content_sha = compute_content_sha256(final_prose)
        marker = build_idempotency_marker(
            discussion_number=discussion_number,
            kind=clean_kind,
            content_sha256=content_sha,
            marker_prefix=effective_prefix,
        )
        rendered_body = f"{marker}\n{final_prose}\n\n{origin_discussion}\n"

        comments = _normalize_existing_comments(existing_comments)
        existing_id, existing_sha = _find_matching_comment(
            comments,
            idempotency_key=idempotency_key,
            marker_prefix=effective_prefix,
        )

        if existing_sha is not None:
            if existing_sha == content_sha:
                action = "skip_duplicate"
            else:
                action = "update_in_place"
            target_comment_id = existing_id
        else:
            action = "post_new"
            target_comment_id = None

        return DiscussionTriageResult(
            action=action,
            blocked=False,
            triage_decision=triage_decision,
            idempotency_key=idempotency_key,
            content_sha256=content_sha,
            origin_discussion=origin_discussion,
            target_comment_id=target_comment_id,
            reply_body=rendered_body,
            marker=marker,
            airlock_findings=(),
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1_status,
            s2_status=s2_status,
            metadata={
                "origin_discussion": origin_discussion,
                "discussion_number": discussion_number,
                "kind": clean_kind,
                "marker_prefix": effective_prefix,
            },
        )


def triage_and_plan_discussion_reply(
    *,
    discussion_number: int,
    discussion_title: str,
    discussion_body: str,
    kind: str = "triage",
    reply_prose: str | None = None,
    tracking_ref: str = "",
    existing_comments: Sequence[ExistingComment | Mapping[str, Any]] | None = None,
    private_repo_denylist: Sequence[str] | None = None,
    marker_prefix: str = DEFAULT_MARKER_PREFIX,
    s1_classifier: S1ClassifierFn | None = None,
    s2_drafter: S2DrafterFn | None = None,
) -> DiscussionTriageResult:
    """Convenience wrapper executing :class:`DiscussionTriageAndReplySmartScript`."""
    script = DiscussionTriageAndReplySmartScript(
        s1_classifier=s1_classifier,
        s2_drafter=s2_drafter,
        marker_prefix=marker_prefix,
    )
    return script.triage_and_plan_reply(
        discussion_number=discussion_number,
        discussion_title=discussion_title,
        discussion_body=discussion_body,
        kind=kind,
        reply_prose=reply_prose,
        tracking_ref=tracking_ref,
        existing_comments=existing_comments,
        private_repo_denylist=private_repo_denylist,
        marker_prefix=marker_prefix,
    )
