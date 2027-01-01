"""Living-issue anti-hollowing and anti-slop auditor SmartScript (3-gear S0/S1/S2)."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath
from typing import Any

from smartscript_depot.core.algebra import (
    Comb,
    FanOut,
    Fence,
    MaturityMeta,
    Pipe,
    Store,
)

try:
    from smartscript_depot.core.base import SmartScript
except ImportError:
    class SmartScript:  # type: ignore[no-redef]
        """Minimal standalone fallback when core.base is not yet merged."""

        pack_uri: str = ""
        abilities: tuple[str, ...] = ()

_TOKEN_RE = re.compile(r"[a-z0-9_./:-]+")
_WORD_RE = re.compile(r"[a-z0-9]+")
_CHECKLIST_ITEM_RE = re.compile(r"^\s*[-*]\s+\[[ xX]\]\s+(.+)$")
_NEW_MODULE_RE = re.compile(r"(?i)\bnew-module:\s*`?([A-Za-z0-9_./-]+)`?")
_PATH_TOKEN_RE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+")

_STOPWORDS: frozenset[str] = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "were",
        "will",
        "with",
        "we",
        "our",
        "should",
        "must",
        "can",
        "all",
        "any",
        "also",
        "into",
        "over",
        "when",
        "then",
        "than",
        "not",
        "but",
    }
)

_PROXY_PHRASES: tuple[str, ...] = (
    "all tests pass",
    "tests pass",
    "code is clean",
    "works as expected",
    "no regressions",
    "looks good",
    "lint passes",
    "properly implemented",
    "everything works",
    "ready to ship",
    "well structured",
    "clean implementation",
    "follow best practices",
)

_OBSERVABLE_DELTA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bbefore\s*[:=-].+\bafter\s*[:=-]", re.DOTALL),
    re.compile(r"(?i)\b(before|currently|actual)\s*:\s*\S+"),
    re.compile(r"(?i)\b(after|expected|now)\s*:\s*\S+"),
    re.compile(r"(?i)\bexit(?:\s+code)?\s*[=:]?\s*\d+\b"),
    re.compile(r"(?i)\b(returns?|outputs?|emits?|raises?|produces?)\s+`[^`]+`"),
    re.compile(r"(?i)\b(returns?|outputs?|emits?|raises?)\s+(?:\d+|true|false|none|null|valueerror|typeerror|keyerror|json)\b"),
    re.compile(r"(?:==|!=|<=|>=|->|=>)"),
    re.compile(r"(?i)\b(?:stdout|stderr|http\s+[1-5]\d{2}|status\s+[1-5]\d{2}|sha256|delta|invariant|metric)\b"),
    re.compile(r"`(?:pytest|ruff|python|cargo|npm|git|go)\b[^`]*`"),
    re.compile(r"(?i)\b(?:pytest|ruff|python)\s+-[a-z]\b|\bpytest\s+\S+\.py\b"),
)

_RUBRIC_CHOICES: tuple[str, ...] = ("pass", "warn", "fail")


@dataclass(frozen=True)
class SlopFinding:
    """Single anti-slop rule violation or warning."""

    rule_id: str
    severity: str
    message: str
    evidence: tuple[str, ...] = ()


@dataclass(frozen=True)
class S0CheckResult:
    """Deterministic S0 anti-slop verification results (SLOP-1..3)."""

    passed: bool
    slop1_grounded: bool
    slop1_matched_artifacts: tuple[str, ...]
    slop2_observable_delta: bool
    slop2_matched_assertions: tuple[str, ...]
    slop2_proxy_only_hits: tuple[str, ...]
    slop3_unique_token_ratio: float
    slop3_max_sibling_jaccard: float
    slop3_duplicate_sibling_index: int | None
    slop3_passed: bool
    word_count: int
    findings: tuple[SlopFinding, ...] = ()


@dataclass(frozen=True)
class S1RubricResult:
    """Optional calibrated S1 rubric results (SLOP-4)."""

    status: str
    title_echo_only: bool | None = None
    boilerplate_ratio: float | None = None
    grounded_in_repo_artifacts: bool | None = None
    behavioral_ac: bool | None = None
    cyclic_permutation_consistent: bool | None = None
    raw_verdicts: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class LivingIssueAuditRequest:
    """Input payload for auditing a living GitHub issue or sub-issue."""

    title: str
    body: str
    labels: tuple[str, ...] = ()
    repo_files: tuple[str, ...] = ()
    repo_symbols: tuple[str, ...] = ()
    cli_verbs: tuple[str, ...] = ()
    sibling_bodies: tuple[str, ...] = ()
    parent_epic: str | None = None
    jaccard_threshold: float = 0.65
    min_unique_token_ratio: float = 0.35


@dataclass(frozen=True)
class LivingIssueAuditReport:
    """Full 3-gear audit receipt for a living issue."""

    passed: bool
    gear_used: str
    provenance: str
    s1_status: str
    s2_status: str
    s0: S0CheckResult
    s1: S1RubricResult
    s2_remediations: tuple[str, ...] = field(default_factory=tuple)
    findings: tuple[SlopFinding, ...] = field(default_factory=tuple)
    signature_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize this report into a JSON-safe dictionary."""
        return asdict(self)


def _normalize_posix(path: str) -> str:
    return path.replace("\\", "/").strip().lstrip("./").lower()


def _content_tokens(text: str) -> list[str]:
    return [
        tok
        for tok in _WORD_RE.findall(text.lower())
        if len(tok) > 1 and tok not in _STOPWORDS
    ]


def _jaccard_similarity(tokens_a: set[str], tokens_b: set[str]) -> float:
    if not tokens_a and not tokens_b:
        return 1.0
    union = tokens_a | tokens_b
    if not union:
        return 0.0
    return len(tokens_a & tokens_b) / len(union)


def _derive_parent_dirs(repo_files: Sequence[str]) -> set[str]:
    parents: set[str] = set()
    for raw_path in repo_files:
        norm = _normalize_posix(raw_path)
        if not norm:
            continue
        p = PurePosixPath(norm)
        for parent in p.parents:
            parent_str = str(parent)
            if parent_str and parent_str != ".":
                parents.add(parent_str)
    return parents


def _check_slop1_grounding(
    request: LivingIssueAuditRequest,
    combined_text: str,
) -> tuple[bool, tuple[str, ...], list[SlopFinding]]:
    labels_lower = {label.strip().lower() for label in request.labels}
    if "type:spike" in labels_lower:
        return True, ("label:type:spike",), []

    combined_lower = combined_text.lower()
    normalized_text = combined_lower.replace("\\", "/")
    matched: list[str] = []

    repo_files_norm = {_normalize_posix(f): f for f in request.repo_files if f.strip()}
    for norm_path, orig_path in repo_files_norm.items():
        if norm_path in normalized_text:
            matched.append(orig_path)

    if not matched and repo_files_norm:
        path_tokens = {
            _normalize_posix(tok) for tok in _PATH_TOKEN_RE.findall(combined_text)
        }
        for tok in sorted(path_tokens):
            if tok in repo_files_norm:
                matched.append(repo_files_norm[tok])

    # Allow explicit new-module: declarations under an existing parent directory.
    parent_dirs = _derive_parent_dirs(request.repo_files)
    for new_mod_match in _NEW_MODULE_RE.finditer(combined_text):
        declared = _normalize_posix(new_mod_match.group(1))
        parent = str(PurePosixPath(declared).parent)
        if parent in parent_dirs:
            matched.append(f"new-module:{declared}")

    for sym in request.repo_symbols:
        sym_clean = sym.strip()
        if sym_clean and re.search(rf"(?<!\w){re.escape(sym_clean)}(?!\w)", combined_text):
            matched.append(f"symbol:{sym_clean}")

    for verb in request.cli_verbs:
        verb_clean = verb.strip()
        if verb_clean and re.search(rf"(?i)(?<!\w){re.escape(verb_clean)}(?!\w)", combined_text):
            matched.append(f"cli:{verb_clean}")

    # Deduplicate while preserving deterministic order.
    deduped = tuple(dict.fromkeys(matched))
    if deduped:
        return True, deduped, []

    return (
        False,
        (),
        [
            SlopFinding(
                rule_id="SLOP-1",
                severity="fail",
                message=(
                    "Issue lacks grounded repo artifacts (no matching repo path, symbol, "
                    "CLI verb, type:spike label, or new-module: under an existing directory)."
                ),
            )
        ],
    )


def _strip_checklist_prefix(line: str) -> str:
    match = _CHECKLIST_ITEM_RE.match(line)
    return match.group(1).strip() if match else line.strip()


def _is_standalone_proxy(line: str) -> str | None:
    cleaned = re.sub(r"[^a-z0-9\s]", "", _strip_checklist_prefix(line).lower()).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    for phrase in _PROXY_PHRASES:
        if cleaned == phrase or cleaned == f"ensure {phrase}" or cleaned == f"verify {phrase}":
            return phrase
    return None


def _check_slop2_observable_delta(
    request: LivingIssueAuditRequest,
) -> tuple[bool, tuple[str, ...], tuple[str, ...], list[SlopFinding]]:
    proxy_hits: list[str] = []
    for line in request.body.splitlines():
        proxy = _is_standalone_proxy(line)
        if proxy is not None:
            proxy_hits.append(proxy)

    assertions: list[str] = []
    for pattern in _OBSERVABLE_DELTA_PATTERNS:
        for match in pattern.finditer(request.body):
            snippet = match.group(0).strip().replace("\n", " ")
            if len(snippet) > 80:
                snippet = f"{snippet[:77]}..."
            assertions.append(snippet)

    deduped_proxies = tuple(dict.fromkeys(proxy_hits))
    deduped_assertions = tuple(dict.fromkeys(assertions))

    if deduped_assertions:
        return True, deduped_assertions, deduped_proxies, []

    evidence = deduped_proxies if deduped_proxies else ()
    msg = (
        "Issue lacks an observable, falsifiable before/after assertion "
        "(command + exit/output, invariant, or schema/metric delta)."
    )
    if deduped_proxies:
        msg += f" Found standalone proxy phrases: {', '.join(deduped_proxies)}."
    return (
        False,
        (),
        deduped_proxies,
        [SlopFinding(rule_id="SLOP-2", severity="fail", message=msg, evidence=evidence)],
    )


def _check_slop3_repetition(
    request: LivingIssueAuditRequest,
) -> tuple[bool, float, float, int | None, list[SlopFinding]]:
    tokens = _content_tokens(request.body)
    unique_tokens = set(tokens)
    unique_ratio = round(len(unique_tokens) / max(len(tokens), 1), 4)

    max_jaccard = 0.0
    dup_idx: int | None = None
    for idx, sibling in enumerate(request.sibling_bodies):
        sib_tokens = set(_content_tokens(sibling))
        sim = _jaccard_similarity(unique_tokens, sib_tokens)
        if sim > max_jaccard:
            max_jaccard = sim
            dup_idx = idx
    max_jaccard = round(max_jaccard, 4)

    findings: list[SlopFinding] = []
    passed = True

    if max_jaccard > request.jaccard_threshold:
        passed = False
        findings.append(
            SlopFinding(
                rule_id="SLOP-3",
                severity="fail",
                message=(
                    f"Sibling body Jaccard similarity {max_jaccard:.4f} exceeds "
                    f"threshold {request.jaccard_threshold:.2f}."
                ),
                evidence=(f"sibling_index={dup_idx}", f"jaccard={max_jaccard:.4f}"),
            )
        )

    if len(tokens) >= 40 and unique_ratio < request.min_unique_token_ratio:
        passed = False
        findings.append(
            SlopFinding(
                rule_id="SLOP-3",
                severity="fail",
                message=(
                    f"Boilerplate repetition detected: unique content token ratio "
                    f"{unique_ratio:.4f} is below {request.min_unique_token_ratio:.2f}."
                ),
                evidence=(f"unique_token_ratio={unique_ratio:.4f}",),
            )
        )

    return passed, unique_ratio, max_jaccard, dup_idx, findings


def _evaluate_s1_calibrated(
    request: LivingIssueAuditRequest,
    s0: S0CheckResult,
    s1_client: Callable[[dict[str, Any]], dict[str, Any]] | None,
) -> S1RubricResult:
    if s1_client is None:
        return S1RubricResult(status="skipped_no_key")

    rotated_choices = (*_RUBRIC_CHOICES[1:], _RUBRIC_CHOICES[0])
    payloads = (
        {
            "permutation": 0,
            "choices": list(_RUBRIC_CHOICES),
            "title": request.title,
            "body": request.body,
            "s0_findings": [f.rule_id for f in s0.findings],
        },
        {
            "permutation": 1,
            "choices": list(rotated_choices),
            "title": request.title,
            "body": request.body,
            "s0_findings": [f.rule_id for f in s0.findings],
        },
    )

    try:
        verdicts = tuple(s1_client(payload) for payload in payloads)
    except (RuntimeError, ValueError, TypeError, OSError):
        return S1RubricResult(status="error")

    primary = verdicts[0]
    secondary = verdicts[1]
    consistent = all(
        primary.get(key) == secondary.get(key)
        for key in ("title_echo_only", "grounded_in_repo_artifacts", "behavioral_ac")
    )

    return S1RubricResult(
        status="completed",
        title_echo_only=(
            bool(primary["title_echo_only"])
            if "title_echo_only" in primary
            else None
        ),
        boilerplate_ratio=(
            float(primary["boilerplate_ratio"])
            if "boilerplate_ratio" in primary
            else None
        ),
        grounded_in_repo_artifacts=(
            bool(primary["grounded_in_repo_artifacts"])
            if "grounded_in_repo_artifacts" in primary
            else None
        ),
        behavioral_ac=(
            bool(primary["behavioral_ac"]) if "behavioral_ac" in primary else None
        ),
        cyclic_permutation_consistent=consistent,
        raw_verdicts=verdicts,
    )


def _evaluate_s2_remediation(
    request: LivingIssueAuditRequest,
    findings: tuple[SlopFinding, ...],
    s2_client: Callable[[dict[str, Any]], Sequence[str] | str] | None,
) -> tuple[str, tuple[str, ...]]:
    if s2_client is None:
        return "skipped_no_key", ()

    payload = {
        "title": request.title,
        "body": request.body,
        "parent_epic": request.parent_epic,
        "findings": [asdict(f) for f in findings],
    }
    try:
        raw = s2_client(payload)
    except (RuntimeError, ValueError, TypeError, OSError):
        return "error", ()

    if isinstance(raw, str):
        items = tuple(line.strip() for line in raw.splitlines() if line.strip())
    else:
        items = tuple(str(item).strip() for item in raw if str(item).strip())
    return "completed", items


def _compute_signature(request: LivingIssueAuditRequest, findings: tuple[SlopFinding, ...]) -> str:
    digest_input = {
        "title": request.title.strip(),
        "body_len": len(request.body),
        "finding_ids": [f.rule_id for f in findings],
        "parent_epic": request.parent_epic or "",
    }
    encoded = json.dumps(digest_input, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class LivingIssueAuditorSmartScript(SmartScript):
    """3-gear anti-hollowing and anti-slop auditor for living GitHub issues."""

    pack_uri: str = "depot://library/living-issue-auditor"
    abilities: tuple[str, ...] = ("s0_local", "s1_gate", "s2_fast")

    def run_s0(self, request: LivingIssueAuditRequest) -> S0CheckResult:
        """Execute deterministic SLOP-1..3 checks without network or LLM calls."""
        combined = f"{request.title}\n{request.body}"
        word_count = len(_TOKEN_RE.findall(combined))

        slop1_ok, slop1_hits, slop1_findings = _check_slop1_grounding(request, combined)
        slop2_ok, slop2_hits, proxy_hits, slop2_findings = _check_slop2_observable_delta(
            request
        )
        slop3_ok, unique_ratio, max_jaccard, dup_idx, slop3_findings = (
            _check_slop3_repetition(request)
        )

        all_findings = (*slop1_findings, *slop2_findings, *slop3_findings)
        return S0CheckResult(
            passed=slop1_ok and slop2_ok and slop3_ok,
            slop1_grounded=slop1_ok,
            slop1_matched_artifacts=slop1_hits,
            slop2_observable_delta=slop2_ok,
            slop2_matched_assertions=slop2_hits,
            slop2_proxy_only_hits=proxy_hits,
            slop3_unique_token_ratio=unique_ratio,
            slop3_max_sibling_jaccard=max_jaccard,
            slop3_duplicate_sibling_index=dup_idx,
            slop3_passed=slop3_ok,
            word_count=word_count,
            findings=all_findings,
        )

    def audit(
        self,
        request: LivingIssueAuditRequest,
        s1_client: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        s2_client: Callable[[dict[str, Any]], Sequence[str] | str] | None = None,
    ) -> LivingIssueAuditReport:
        """Audit a living issue across deterministic S0 and optional S1/S2 gears."""
        s0 = self.run_s0(request)
        s1 = _evaluate_s1_calibrated(request, s0, s1_client)

        all_findings = list(s0.findings)
        if s1.status == "completed":
            if s1.title_echo_only:
                all_findings.append(
                    SlopFinding(
                        rule_id="SLOP-4",
                        severity="fail",
                        message="S1 rubric flagged issue body as title-echo only.",
                    )
                )
            if s1.behavioral_ac is False:
                all_findings.append(
                    SlopFinding(
                        rule_id="SLOP-4",
                        severity="fail",
                        message="S1 rubric flagged acceptance criteria as non-behavioral.",
                    )
                )
            if s1.grounded_in_repo_artifacts is False:
                all_findings.append(
                    SlopFinding(
                        rule_id="SLOP-4",
                        severity="fail",
                        message="S1 rubric flagged issue as ungrounded in repo artifacts.",
                    )
                )

        findings_tuple = tuple(all_findings)
        s2_status, s2_remediations = _evaluate_s2_remediation(
            request, findings_tuple, s2_client
        )

        if s2_status == "completed":
            gear_used = "s2_remediation"
            provenance = "s2_remediation"
        elif s1.status == "completed":
            gear_used = "s1_calibrated"
            provenance = "s1_calibrated"
        else:
            gear_used = "s0_deterministic"
            provenance = "s0_deterministic"

        passed = not any(f.severity == "fail" for f in findings_tuple)
        signature = _compute_signature(request, findings_tuple)

        return LivingIssueAuditReport(
            passed=passed,
            gear_used=gear_used,
            provenance=provenance,
            s1_status=s1.status,
            s2_status=s2_status,
            s0=s0,
            s1=s1,
            s2_remediations=s2_remediations,
            findings=findings_tuple,
            signature_sha256=signature,
        )

    def build_expr(
        self,
        s0_fn: Callable[[Any, Any], Any],
        s1_fn: Callable[[Any, Any], Any],
    ) -> Comb[Any, Any]:
        """Build the canonical pipe -> fence(airlock) -> fanout -> store combinator."""
        meta = MaturityMeta(
            stage=0,
            provenance="s0_deterministic",
            fallback_ref=self.pack_uri,
        )
        airlock = Fence("airlock", label="airlock_living_issue", meta=meta)
        fanout = FanOut(
            Comb(fn=s0_fn, op="audit_slop_s0", meta=meta),
            Comb(fn=s1_fn, op="audit_rubric_s1", meta=meta),
            meta=meta,
        )
        receipt = Store("receipt", key="living_issue_auditor:last_report", meta=meta)
        return Pipe(Pipe(airlock, fanout, meta=meta), receipt, meta=meta)


def audit_living_issue(
    request: LivingIssueAuditRequest,
    s1_client: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    s2_client: Callable[[dict[str, Any]], Sequence[str] | str] | None = None,
) -> LivingIssueAuditReport:
    """Convenience entry point to audit a living issue with LivingIssueAuditorSmartScript."""
    return LivingIssueAuditorSmartScript().audit(
        request,
        s1_client=s1_client,
        s2_client=s2_client,
    )
