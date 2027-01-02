"""Fail-closed contribution anti-slop & provenance gate for SmartScript Depot.

Enforces four gates on incoming SmartScript packs:
1. Real behavioral tests (AST anti-slop audit).
2. ``smartscript.v2.1`` schema, ``DagManifest`` parsing, static verification,
   and zero ``INVENTED_CAP`` patterns.
3. Strict Bucket-A public hygiene (zero local host paths or secret tokens).
4. Verbatim repo-name provenance-consent receipt bound to ``pack_sha256``.

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import DagManifest
from smartscript_depot.packaging.reproducible_pack_builder import (
    diff_cyclonedx_sboms,
    verify_reproducible_pack_tarball,
)
from smartscript_depot.security.spdx_license_auditor import (
    SPDXLicensePolicy,
    audit_pack_spdx_licenses,
)
from smartscript_depot.security.verify_signature_gate import verify_signature_gate
from smartscript_depot.verification import verify_manifest_static
from smartscript_depot.verification.certificate import compute_manifest_sha256
from smartscript_depot.verification.pqc_key_rotation import load_public_key
from smartscript_depot.verification.sbom_provenance_verifier import (
    verify_sbom_and_provenance,
)

DEFAULT_TARGET_REPO = "josh-p-dev/Smartscript-Depot"
REQUIRED_SCHEMA_VERSION = "smartscript.v2.1"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_MOCK_NAMES: frozenset[str] = frozenset(
    {
        "mock",
        "Mock",
        "MagicMock",
        "AsyncMock",
        "NonCallableMock",
        "NonCallableMagicMock",
        "patch",
        "monkeypatch",
    }
)

_MOCK_ASSERT_METHODS: frozenset[str] = frozenset(
    {
        "assert_called",
        "assert_called_once",
        "assert_called_with",
        "assert_called_once_with",
        "assert_any_call",
        "assert_has_calls",
        "assert_not_called",
    }
)

_MOCK_ASSERT_ATTRS: frozenset[str] = frozenset({"call_count", "called"})

_PACK_DIR_PREFIXES: tuple[str, ...] = (
    "src/smartscript_depot/packs/",
    "contributions/",
)


@dataclass(frozen=True)
class ContributionFinding:
    """Single finding emitted by a contribution gate check."""

    gate: str
    severity: str
    code: str
    message: str
    path: str = ""
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-compatible dictionary."""
        return {
            "gate": self.gate,
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "path": self.path,
            "line": self.line,
        }


@dataclass(frozen=True)
class ContributionGateReport:
    """Unified fail-closed report produced by :func:`verify_contribution`."""

    ok: bool
    findings: tuple[ContributionFinding, ...]
    pack_sha256: str
    checked_files: tuple[str, ...]
    static_policy_ok: bool = True
    signature_verified: bool = False
    signature_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "ok": self.ok,
            "findings": [f.to_dict() for f in self.findings],
            "pack_sha256": self.pack_sha256,
            "checked_files": list(self.checked_files),
            "static_policy_ok": self.static_policy_ok,
            "signature_verified": self.signature_verified,
            "signature_reason": self.signature_reason,
        }


def _silent_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows silent subprocess kwargs when running on win32."""
    if sys.platform != "win32":
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    return {
        "creationflags": subprocess.CREATE_NO_WINDOW,
        "startupinfo": startupinfo,
    }


def _build_bucket_a_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build Bucket-A detection regexes dynamically to pass self-scan."""
    sep = r"\\"
    return [
        (
            "windows_users_path",
            re.compile(r"[A-Za-z]:" + sep + "Users" + sep, re.IGNORECASE),
        ),
        (
            "windows_drive_path",
            re.compile(r"[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep),
        ),
        (
            "posix_home_path",
            re.compile("/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/"),
        ),
        (
            "secret_sk_or",
            re.compile(r"\b" + "sk" + "-" + "or" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_sk",
            re.compile(r"\b" + "sk" + r"-[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_jev",
            re.compile(r"\b" + "jev" + r"_[A-Za-z0-9_-]{16,}"),
        ),
        (
            "secret_ghp",
            re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_github_pat",
            re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}"),
        ),
        (
            "secret_gho",
            re.compile(r"\b" + "gho" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghu",
            re.compile(r"\b" + "ghu" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghs",
            re.compile(r"\b" + "ghs" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_ghr",
            re.compile(r"\b" + "ghr" + r"_[A-Za-z0-9]{20,}"),
        ),
        (
            "secret_aws_akia",
            re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b"),
        ),
        (
            "secret_google_aiza",
            re.compile(r"\b" + "AIza" + r"[0-9A-Za-z_-]{35}\b"),
        ),
        (
            "secret_slack_xox",
            re.compile(r"\b" + "xox" + r"[bpa]-[A-Za-z0-9-]{16,}"),
        ),
        (
            "secret_pem_private_key",
            re.compile("-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----"),
        ),
    ]


def _build_invented_cap_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build INVENTED_CAP detection regexes dynamically to pass self-scan."""
    return [
        (
            "hard_cap_const",
            re.compile(r"\b" + "HARD" + "_" + "CAP" + r"_[A-Z0-9_]+\b"),
        ),
        (
            "max_workers_const",
            re.compile(r"\b" + "MAX" + "_" + "WORKERS" + r"\b"),
        ),
        (
            "max_tabs_const",
            re.compile(r"\b" + "MAX" + "_" + "TABS" + r"\b"),
        ),
        (
            "clamp_concurrency_fn",
            re.compile(r"\b" + "clamp" + r"_[a-z0-9_]*_concurrency\b"),
        ),
    ]


def compute_pack_sha256(pack: Path | str | bytes | Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for a SmartScript pack.

    Uses :func:`compute_manifest_sha256` when given a mapping or a valid JSON
    object file/bytes. Falls back to raw ``hashlib.sha256`` otherwise.
    """
    if isinstance(pack, Mapping):
        return compute_manifest_sha256(pack)
    if isinstance(pack, bytes):
        raw = pack
    elif isinstance(pack, (Path, str)):
        raw = Path(pack).read_bytes()
    else:
        raise TypeError(f"Unsupported pack type: {type(pack).__name__}")
    try:
        parsed = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return hashlib.sha256(raw).hexdigest()
    if isinstance(parsed, Mapping):
        return compute_manifest_sha256(parsed)
    return hashlib.sha256(raw).hexdigest()


def _is_stub_stmt(stmt: ast.stmt) -> bool:
    """Return True if a statement is a stub/no-op (pass, ellipsis, bare return, docstring)."""
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Return) and stmt.value is None:
        return True
    return isinstance(stmt, ast.Expr) and (
        isinstance(stmt.value, ast.Constant)
        and (stmt.value.value is Ellipsis or isinstance(stmt.value.value, str))
    )


def _is_tautology_expr(expr: ast.expr) -> bool:
    """Return True if an assertion expression is a trivial tautology."""
    if isinstance(expr, ast.Constant) and bool(expr.value) is True:
        return True
    if (
        isinstance(expr, ast.UnaryOp)
        and isinstance(expr.op, ast.Not)
        and isinstance(expr.operand, ast.Constant)
        and bool(expr.operand.value) is False
    ):
        return True
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        if isinstance(op, (ast.Eq, ast.Is)):
            return ast.dump(expr.left) == ast.dump(expr.comparators[0])
    return False


def _node_uses_mock(func: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True if a test function references mock/patch/monkeypatch."""
    for arg in func.args.args + func.args.kwonlyargs:
        if arg.arg in _MOCK_NAMES:
            return True
    for node in ast.walk(func):
        if isinstance(node, ast.Name) and node.id in _MOCK_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr in _MOCK_NAMES:
            return True
    return False


def _is_mock_assert_call(node: ast.AST) -> bool:
    """Return True if node is a mock ``assert_called*`` method call."""
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in _MOCK_ASSERT_METHODS
    )


def _expr_references_mock_attr(expr: ast.expr) -> bool:
    """Return True if an assert expression inspects ``call_count`` or ``called``."""
    return any(
        isinstance(sub, ast.Attribute) and sub.attr in _MOCK_ASSERT_ATTRS
        for sub in ast.walk(expr)
    )


def _audit_test_function(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
    path_str: str,
) -> list[ContributionFinding]:
    """Audit a single ``test_*`` function AST node for anti-slop violations."""
    findings: list[ContributionFinding] = []
    if all(_is_stub_stmt(stmt) for stmt in func.body):
        findings.append(
            ContributionFinding(
                gate="anti_slop_tests",
                severity="error",
                code="STUB_TEST",
                message=f"Test '{func.name}' is a stub with no behavioral assertions.",
                path=path_str,
                line=func.lineno,
            )
        )
        return findings

    uses_mock = _node_uses_mock(func)
    real_assertions = 0
    mock_assertions = 0

    for node in ast.walk(func):
        if isinstance(node, ast.Assert):
            if _is_tautology_expr(node.test):
                findings.append(
                    ContributionFinding(
                        gate="anti_slop_tests",
                        severity="error",
                        code="TAUTOLOGY_ASSERT",
                        message=f"Test '{func.name}' contains a trivial tautology assertion.",
                        path=path_str,
                        line=node.lineno,
                    )
                )
            elif uses_mock and _expr_references_mock_attr(node.test):
                mock_assertions += 1
            else:
                real_assertions += 1
        elif _is_mock_assert_call(node):
            mock_assertions += 1

    if uses_mock and mock_assertions > 0 and real_assertions == 0:
        findings.append(
            ContributionFinding(
                gate="anti_slop_tests",
                severity="error",
                code="MOCK_THEATER",
                message=(
                    f"Test '{func.name}' only asserts mock call counts/calls "
                    "with zero real behavioral assertions."
                ),
                path=path_str,
                line=func.lineno,
            )
        )
    return findings


def _collect_test_functions(
    tree: ast.Module,
) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    """Collect top-level and ``Test*`` class ``test_*`` functions from an AST."""
    funcs: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_"):
                funcs.append(node)
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            for item in node.body:
                if isinstance(
                    item, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and item.name.startswith("test_"):
                    funcs.append(item)
    return funcs


def audit_test_file_for_anti_slop(
    test_path: Path | str,
    *,
    source: str | None = None,
) -> tuple[ContributionFinding, ...]:
    """Audit a Python test file for empty/stub/tautology/mock-theater tests."""
    path_str = str(test_path)
    if source is None:
        path = Path(test_path)
        if not path.is_file():
            return (
                ContributionFinding(
                    gate="anti_slop_tests",
                    severity="error",
                    code="MISSING_TEST_FILE",
                    message=f"Test file does not exist: {path_str}",
                    path=path_str,
                ),
            )
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            return (
                ContributionFinding(
                    gate="anti_slop_tests",
                    severity="error",
                    code="UNREADABLE_TEST_FILE",
                    message=f"Failed to read test file: {exc}",
                    path=path_str,
                ),
            )
    else:
        text = source

    if not text.strip():
        return (
            ContributionFinding(
                gate="anti_slop_tests",
                severity="error",
                code="EMPTY_TEST_FILE",
                message=f"Test file is empty: {path_str}",
                path=path_str,
            ),
        )

    try:
        tree = ast.parse(text, filename=path_str)
    except SyntaxError as exc:
        return (
            ContributionFinding(
                gate="anti_slop_tests",
                severity="error",
                code="TEST_SYNTAX_ERROR",
                message=f"Syntax error in test file: {exc.msg}",
                path=path_str,
                line=exc.lineno,
            ),
        )

    test_funcs = _collect_test_functions(tree)
    if not test_funcs:
        return (
            ContributionFinding(
                gate="anti_slop_tests",
                severity="error",
                code="NO_TEST_FUNCTIONS",
                message=f"No test_* functions found in {path_str}.",
                path=path_str,
            ),
        )

    findings: list[ContributionFinding] = []
    for func in test_funcs:
        findings.extend(_audit_test_function(func, path_str))
    return tuple(findings)


def _iter_scan_items(
    targets: Sequence[Path | str] | Mapping[str, str],
    gate: str,
) -> tuple[list[tuple[str, str]], list[ContributionFinding]]:
    """Resolve file paths or label->text mapping into scan items."""
    items: list[tuple[str, str]] = []
    errors: list[ContributionFinding] = []
    if isinstance(targets, Mapping):
        for label, text in targets.items():
            items.append((str(label), text))
        return items, errors
    for target in targets:
        path = Path(target)
        path_str = str(target)
        try:
            items.append((path_str, path.read_text(encoding="utf-8-sig")))
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(
                ContributionFinding(
                    gate=gate,
                    severity="error",
                    code="UNREADABLE_FILE",
                    message=f"Failed to read file for scan: {exc}",
                    path=path_str,
                )
            )
    return items, errors


def _scan_with_patterns(
    targets: Sequence[Path | str] | Mapping[str, str],
    patterns: list[tuple[str, re.Pattern[str]]],
    *,
    gate: str,
    code_prefix: str,
) -> tuple[ContributionFinding, ...]:
    """Scan texts against a list of named regex patterns."""
    items, findings = _iter_scan_items(targets, gate)
    for label, text in items:
        for line_no, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in patterns:
                if pattern.search(line):
                    findings.append(
                        ContributionFinding(
                            gate=gate,
                            severity="error",
                            code=f"{code_prefix}_{rule_name.upper()}",
                            message=f"Matched forbidden rule '{rule_name}'.",
                            path=label,
                            line=line_no,
                        )
                    )
    return tuple(findings)


def scan_bucket_a_hygiene(
    targets: Sequence[Path | str] | Mapping[str, str],
) -> tuple[ContributionFinding, ...]:
    """Scan files or labeled strings for local host paths and secret tokens."""
    return _scan_with_patterns(
        targets,
        _build_bucket_a_patterns(),
        gate="bucket_a_hygiene",
        code_prefix="HYGIENE",
    )


def scan_invented_caps(
    targets: Sequence[Path | str] | Mapping[str, str],
) -> tuple[ContributionFinding, ...]:
    """Scan files or labeled strings for forbidden INVENTED_CAP patterns."""
    return _scan_with_patterns(
        targets,
        _build_invented_cap_patterns(),
        gate="schema_and_static",
        code_prefix="INVENTED_CAP",
    )


def _load_consent_mapping(
    consent_data: Mapping[str, Any] | Path | str | None,
) -> tuple[Mapping[str, Any] | None, str, list[ContributionFinding]]:
    """Load and type-check a consent receipt input."""
    if consent_data is None:
        return (
            None,
            "",
            [
                ContributionFinding(
                    gate="provenance_consent",
                    severity="error",
                    code="MISSING_CONSENT",
                    message="Provenance consent receipt is required.",
                )
            ],
        )
    if isinstance(consent_data, Mapping):
        return consent_data, "", []
    if isinstance(consent_data, (Path, str)):
        path = Path(consent_data)
        path_str = str(consent_data)
        if not path.is_file():
            return (
                None,
                path_str,
                [
                    ContributionFinding(
                        gate="provenance_consent",
                        severity="error",
                        code="MISSING_CONSENT_FILE",
                        message=f"Consent file not found: {path_str}",
                        path=path_str,
                    )
                ],
            )
        try:
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return (
                None,
                path_str,
                [
                    ContributionFinding(
                        gate="provenance_consent",
                        severity="error",
                        code="INVALID_CONSENT_JSON",
                        message=f"Consent file is not valid JSON: {exc}",
                        path=path_str,
                    )
                ],
            )
        if not isinstance(parsed, Mapping):
            return (
                None,
                path_str,
                [
                    ContributionFinding(
                        gate="provenance_consent",
                        severity="error",
                        code="INVALID_CONSENT_TYPE",
                        message="Consent receipt must be a JSON object.",
                        path=path_str,
                    )
                ],
            )
        return parsed, path_str, []
    return (
        None,
        "",
        [
            ContributionFinding(
                gate="provenance_consent",
                severity="error",
                code="INVALID_CONSENT_TYPE",
                message=f"Unsupported consent_data type: {type(consent_data).__name__}",
            )
        ],
    )


def verify_provenance_consent(
    consent_data: Mapping[str, Any] | Path | str | None,
    *,
    expected_pack_sha256: str,
    expected_target_repo: str = DEFAULT_TARGET_REPO,
    alternate_pack_sha256s: Sequence[str] = (),
) -> tuple[ContributionFinding, ...]:
    """Verify verbatim repo-name provenance-consent receipt bound to pack SHA-256."""
    data, path_str, findings = _load_consent_mapping(consent_data)
    if data is None:
        return tuple(findings)

    source_raw = data.get("source_repo_name")
    target_raw = data.get("target_repo")
    sha_raw = data.get("pack_sha256")
    phrase_raw = data.get("consent_phrase")

    source_repo = source_raw.strip() if isinstance(source_raw, str) else ""
    if not source_repo:
        findings.append(
            ContributionFinding(
                gate="provenance_consent",
                severity="error",
                code="MISSING_SOURCE_REPO",
                message="source_repo_name must be a non-empty string.",
                path=path_str,
            )
        )

    target_repo = target_raw.strip() if isinstance(target_raw, str) else ""
    if not target_repo or target_repo != expected_target_repo:
        findings.append(
            ContributionFinding(
                gate="provenance_consent",
                severity="error",
                code="TARGET_REPO_MISMATCH",
                message=(
                    f"target_repo must match '{expected_target_repo}', "
                    f"got '{target_repo}'."
                ),
                path=path_str,
            )
        )

    accepted_shas = {expected_pack_sha256, *alternate_pack_sha256s}
    if (
        not isinstance(sha_raw, str)
        or not _SHA256_HEX_RE.match(sha_raw)
        or sha_raw not in accepted_shas
    ):
        findings.append(
            ContributionFinding(
                gate="provenance_consent",
                severity="error",
                code="PACK_SHA256_MISMATCH",
                message=(
                    f"pack_sha256 must be lowercase 64-hex matching "
                    f"'{expected_pack_sha256}'."
                ),
                path=path_str,
            )
        )

    if source_repo and target_repo:
        expected_phrase = (
            f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo} TO {target_repo}"
        )
        if not isinstance(phrase_raw, str) or phrase_raw != expected_phrase:
            findings.append(
                ContributionFinding(
                    gate="provenance_consent",
                    severity="error",
                    code="CONSENT_PHRASE_MISMATCH",
                    message=(
                        "consent_phrase must match verbatim: "
                        f"'{expected_phrase}'."
                    ),
                    path=path_str,
                )
            )
    elif not isinstance(phrase_raw, str) or not phrase_raw:
        findings.append(
            ContributionFinding(
                gate="provenance_consent",
                severity="error",
                code="MISSING_CONSENT_PHRASE",
                message="consent_phrase is required.",
                path=path_str,
            )
        )

    return tuple(findings)


def _load_envelope_mapping(
    envelope_data: Mapping[str, Any] | Path | str | None,
) -> tuple[Mapping[str, Any] | None, str | None]:
    """Load an optional detached envelope mapping from dict or JSON path."""
    if envelope_data is None:
        return None, None
    if isinstance(envelope_data, Mapping):
        return envelope_data, None
    if isinstance(envelope_data, (Path, str)):
        path = Path(envelope_data)
        if not path.is_file():
            return None, f"Envelope file not found: {path}"
        try:
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"Envelope file is not valid JSON: {exc}"
        if not isinstance(parsed, Mapping):
            return None, "Envelope JSON root must be an object."
        return parsed, None
    return None, f"Unsupported envelope_data type: {type(envelope_data).__name__}"


def _check_pack_schema_and_static(
    pack_path: Path,
    *,
    require_signature: bool = False,
    public_key: bytes | None = None,
    trusted_keys: Mapping[str, bytes] | None = None,
    envelope_data: Mapping[str, Any] | Path | str | None = None,
) -> tuple[str, str, list[ContributionFinding], bool, bool, str | None]:
    """Load pack, compute canonical + raw SHA-256, validate signature, schema, and static checks."""
    path_str = str(pack_path)
    if not pack_path.is_file():
        return (
            "",
            "",
            [
                ContributionFinding(
                    gate="schema_and_static",
                    severity="error",
                    code="MISSING_PACK_FILE",
                    message=f"Pack file does not exist: {path_str}",
                    path=path_str,
                )
            ],
            False,
            False,
            None,
        )

    raw_bytes = pack_path.read_bytes()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return (
            raw_sha,
            raw_sha,
            [
                ContributionFinding(
                    gate="schema_and_static",
                    severity="error",
                    code="INVALID_PACK_JSON",
                    message=f"Pack is not valid JSON: {exc}",
                    path=path_str,
                )
            ],
            False,
            False,
            None,
        )

    if not isinstance(parsed, Mapping):
        return (
            raw_sha,
            raw_sha,
            [
                ContributionFinding(
                    gate="schema_and_static",
                    severity="error",
                    code="INVALID_PACK_TYPE",
                    message="Pack JSON root must be an object.",
                    path=path_str,
                )
            ],
            False,
            False,
            None,
        )

    canonical_sha = compute_manifest_sha256(parsed)
    findings: list[ContributionFinding] = []

    env_mapping, env_err = _load_envelope_mapping(envelope_data)
    if env_err is not None:
        findings.append(
            ContributionFinding(
                gate="signature",
                severity="error",
                code="MALFORMED_SIGNATURE_FIELD",
                message=env_err,
                path=path_str,
            )
        )
        sig_verified = False
        sig_reason: str | None = "MALFORMED_SIGNATURE_FIELD"
    else:
        sig_gate = verify_signature_gate(
            parsed,
            raw_bytes=raw_bytes,
            envelope=env_mapping,
            public_key=public_key,
            trusted_keys=trusted_keys,
            require_signature=require_signature,
        )
        sig_verified = sig_gate.signature_verified
        sig_reason = sig_gate.reason
        if not sig_gate.ok:
            findings.append(
                ContributionFinding(
                    gate="signature",
                    severity="error",
                    code=sig_gate.reason or "SIGNATURE_VERIFICATION_FAILED",
                    message=sig_gate.message,
                    path=path_str,
                )
            )

    schema_ver = parsed.get("schema_version")
    if schema_ver != REQUIRED_SCHEMA_VERSION:
        findings.append(
            ContributionFinding(
                gate="schema_and_static",
                severity="error",
                code="INVALID_SCHEMA_VERSION",
                message=(
                    f"schema_version must be '{REQUIRED_SCHEMA_VERSION}', "
                    f"got {schema_ver!r}."
                ),
                path=path_str,
            )
        )

    try:
        manifest = DagManifest.from_dict(dict(parsed))
    except (KeyError, TypeError, ValueError) as exc:
        findings.append(
            ContributionFinding(
                gate="schema_and_static",
                severity="error",
                code="INVALID_DAG_MANIFEST",
                message=f"DagManifest.from_dict failed: {exc}",
                path=path_str,
            )
        )
        return canonical_sha, raw_sha, findings, False, sig_verified, sig_reason

    report = verify_manifest_static(manifest)
    static_policy_ok = report.static_policy_ok
    if not static_policy_ok:
        findings.append(
            ContributionFinding(
                gate="schema_and_static",
                severity="error",
                code="STATIC_VERIFICATION_FAILED",
                message=(
                    f"verify_manifest_static failed "
                    f"(effect_ok={report.effect_result.ok}, "
                    f"taint_ok={report.taint_result.ok}, "
                    f"bounds_ok={report.bounds_result.ok})."
                ),
                path=path_str,
            )
        )
    return canonical_sha, raw_sha, findings, static_policy_ok, sig_verified, sig_reason


def _check_sbom_and_provenance_gate(
    pack: Path,
    *,
    sbom_data: Mapping[str, Any] | Path | str | None,
    provenance_data: Mapping[str, Any] | Path | str | None,
    require_sbom_provenance: bool,
    artifacts_root: Path | str | None,
) -> list[ContributionFinding]:
    """Run Gate 5 (CycloneDX SBOM & SLSA provenance) when provided or required."""
    if sbom_data is None and provenance_data is None and not require_sbom_provenance:
        return []

    findings: list[ContributionFinding] = []
    if sbom_data is None:
        findings.append(
            ContributionFinding(
                gate="sbom_provenance",
                severity="error",
                code="MISSING_SBOM_FILE",
                message="CycloneDX SBOM is required for supply-chain verification.",
                path=str(pack),
            )
        )
    if provenance_data is None:
        findings.append(
            ContributionFinding(
                gate="sbom_provenance",
                severity="error",
                code="MISSING_PROVENANCE_FILE",
                message="SLSA provenance statement is required for supply-chain verification.",
                path=str(pack),
            )
        )
    if findings:
        return findings

    assert sbom_data is not None
    assert provenance_data is not None
    expected_subjects: dict[str, bytes] | None = (
        {pack.name: pack.read_bytes()} if pack.is_file() else None
    )
    sc_report = verify_sbom_and_provenance(
        sbom_data,
        provenance_data,
        artifacts_root=artifacts_root or pack.parent,
        expected_subjects=expected_subjects,
    )
    return [
        ContributionFinding(
            gate="sbom_provenance",
            severity=finding.severity,
            code=finding.code,
            message=finding.message,
            path=finding.path,
        )
        for finding in sc_report.findings
    ]


def _check_sbom_diff_gate(
    *,
    baseline_sbom_data: Mapping[str, Any] | Path | str | None,
    sbom_data: Mapping[str, Any] | Path | str | None,
) -> list[ContributionFinding]:
    """Run optional CycloneDX SBOM diff audit against a baseline SBOM."""
    if baseline_sbom_data is None or sbom_data is None:
        return []
    diff_report = diff_cyclonedx_sboms(baseline_sbom_data, sbom_data)
    if diff_report.ok:
        return []
    sbom_path = str(sbom_data) if isinstance(sbom_data, (Path, str)) else ""
    code = (
        "UNEXPECTED_THIRD_PARTY_DEPENDENCY"
        if diff_report.unexpected_third_party
        else "SBOM_DIFF_FAILED"
    )
    messages = diff_report.findings or ("CycloneDX SBOM diff audit failed.",)
    return [
        ContributionFinding(
            gate="sbom_diff",
            severity="error",
            code=code,
            message=msg,
            path=sbom_path,
        )
        for msg in messages
    ]


def _check_reproducible_pack_gate(
    *,
    pack_archive_path: Path | str | None,
    pack_source_dir: Path | str | None,
    expected_archive_sha384: str | None,
) -> list[ContributionFinding]:
    """Run optional deterministic pack tarball reproducibility verification."""
    if pack_archive_path is None or pack_source_dir is None:
        return []
    verif = verify_reproducible_pack_tarball(
        pack_source_dir,
        pack_archive_path,
        expected_sha384=expected_archive_sha384,
    )
    if verif.ok:
        return []
    arch_str = str(pack_archive_path)
    findings: list[ContributionFinding] = []
    for err in verif.errors:
        code = (
            "ARCHIVE_SHA384_MISMATCH"
            if "sha384 mismatch" in err.lower()
            else "NON_REPRODUCIBLE_ARCHIVE"
        )
        findings.append(
            ContributionFinding(
                gate="reproducible_pack",
                severity="error",
                code=code,
                message=err,
                path=arch_str,
            )
        )
    return findings


def _check_spdx_license_gate(
    pack: Path,
    *,
    spdx_license_policy: SPDXLicensePolicy | None,
    require_spdx_license: bool,
    org_id: str | None,
) -> list[ContributionFinding]:
    """Run Gate 8 (multi-org SPDX license compliance) when provided or required."""
    if spdx_license_policy is None and not require_spdx_license:
        return []
    if spdx_license_policy is None:
        return [
            ContributionFinding(
                gate="spdx_license",
                severity="error",
                code="MISSING_SPDX_POLICY",
                message="SPDX license policy is required for license compliance verification.",
                path=str(pack),
            )
        ]
    receipt = audit_pack_spdx_licenses([pack], spdx_license_policy, org_id=org_id)
    if receipt.compliant:
        return []
    return [
        ContributionFinding(
            gate="spdx_license",
            severity="error",
            code="SPDX_LICENSE_NON_COMPLIANT",
            message=f"{finding.pack_id}: {finding.reason}",
            path=str(pack),
        )
        for finding in receipt.findings
        if not finding.compliant
    ]


def verify_contribution(
    pack_path: Path | str,
    *,
    test_paths: Sequence[Path | str] = (),
    consent_data: Mapping[str, Any] | Path | str | None = None,
    extra_files: Sequence[Path | str] = (),
    target_repo: str = DEFAULT_TARGET_REPO,
    sbom_data: Mapping[str, Any] | Path | str | None = None,
    provenance_data: Mapping[str, Any] | Path | str | None = None,
    require_sbom_provenance: bool = False,
    artifacts_root: Path | str | None = None,
    baseline_sbom_data: Mapping[str, Any] | Path | str | None = None,
    pack_archive_path: Path | str | None = None,
    pack_source_dir: Path | str | None = None,
    expected_archive_sha384: str | None = None,
    spdx_license_policy: SPDXLicensePolicy | None = None,
    require_spdx_license: bool = False,
    org_id: str | None = None,
    require_signature: bool = False,
    public_key: bytes | None = None,
    trusted_keys: Mapping[str, bytes] | None = None,
    envelope_data: Mapping[str, Any] | Path | str | None = None,
) -> ContributionGateReport:
    """Run all fail-closed contribution gates on a SmartScript pack."""
    pack = Path(pack_path)
    findings: list[ContributionFinding] = []

    checked_paths: list[str] = [str(pack)]
    checked_paths.extend(str(p) for p in test_paths)
    checked_paths.extend(str(p) for p in extra_files)
    if isinstance(consent_data, (Path, str)):
        checked_paths.append(str(consent_data))
    if isinstance(sbom_data, (Path, str)):
        checked_paths.append(str(sbom_data))
    if isinstance(provenance_data, (Path, str)):
        checked_paths.append(str(provenance_data))

    # Gate 1: Real behavioral tests.
    if not test_paths:
        findings.append(
            ContributionFinding(
                gate="anti_slop_tests",
                severity="error",
                code="NO_TEST_FILES",
                message="At least one real behavioral test file is required.",
                path=str(pack),
            )
        )
    else:
        for tp in test_paths:
            findings.extend(audit_test_file_for_anti_slop(tp))

    # Gate 2: Schema, DagManifest, static verification, signature gate, and Zero-INVENTED_CAP.
    (
        canonical_sha,
        raw_sha,
        schema_findings,
        static_policy_ok,
        signature_verified,
        signature_reason,
    ) = _check_pack_schema_and_static(
        pack,
        require_signature=require_signature,
        public_key=public_key,
        trusted_keys=trusted_keys,
        envelope_data=envelope_data,
    )
    findings.extend(schema_findings)

    scan_targets: list[Path | str] = [pack, *test_paths, *extra_files]
    findings.extend(scan_invented_caps(scan_targets))

    # Gate 3: Strict Bucket-A public hygiene.
    hygiene_targets: list[Path | str] = list(scan_targets)
    if isinstance(consent_data, (Path, str)):
        hygiene_targets.append(consent_data)
    if isinstance(sbom_data, (Path, str)):
        hygiene_targets.append(sbom_data)
    if isinstance(provenance_data, (Path, str)):
        hygiene_targets.append(provenance_data)
    findings.extend(scan_bucket_a_hygiene(hygiene_targets))

    # Gate 4: Verbatim repo-name provenance-consent receipt bound to pack_sha256.
    alternates = (raw_sha,) if raw_sha and raw_sha != canonical_sha else ()
    findings.extend(
        verify_provenance_consent(
            consent_data,
            expected_pack_sha256=canonical_sha,
            expected_target_repo=target_repo,
            alternate_pack_sha256s=alternates,
        )
    )

    # Gate 5: Optional or required CycloneDX SBOM & SLSA provenance verification.
    findings.extend(
        _check_sbom_and_provenance_gate(
            pack,
            sbom_data=sbom_data,
            provenance_data=provenance_data,
            require_sbom_provenance=require_sbom_provenance,
            artifacts_root=artifacts_root,
        )
    )

    # Gate 6: Optional CycloneDX SBOM diff audit.
    findings.extend(
        _check_sbom_diff_gate(
            baseline_sbom_data=baseline_sbom_data,
            sbom_data=sbom_data,
        )
    )

    # Gate 7: Optional deterministic reproducible pack tarball verification.
    findings.extend(
        _check_reproducible_pack_gate(
            pack_archive_path=pack_archive_path,
            pack_source_dir=pack_source_dir,
            expected_archive_sha384=expected_archive_sha384,
        )
    )

    # Gate 8: Optional or required multi-org SPDX license compliance verification.
    findings.extend(
        _check_spdx_license_gate(
            pack,
            spdx_license_policy=spdx_license_policy,
            require_spdx_license=require_spdx_license,
            org_id=org_id,
        )
    )

    ok = len(findings) == 0
    return ContributionGateReport(
        ok=ok,
        findings=tuple(findings),
        pack_sha256=canonical_sha,
        checked_files=tuple(checked_paths),
        static_policy_ok=static_policy_ok,
        signature_verified=signature_verified,
        signature_reason=signature_reason,
    )


def _git_diff_files(repo_root: Path, base_ref: str) -> list[str]:
    """List added/copied/modified/renamed files against ``base_ref``."""
    git_exe = shutil.which("git")
    if git_exe is None:
        raise RuntimeError("git executable not found on PATH")
    proc = subprocess.run(
        [git_exe, "diff", "--name-only", "--diff-filter=ACMR", f"{base_ref}...HEAD"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        **_silent_subprocess_kwargs(),
    )
    return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]


def _run_ci_diff(args: argparse.Namespace) -> int:
    """Execute CI diff mode across changed packs under packs/ or contributions/."""
    repo_root = Path(args.repo_root).resolve()
    try:
        changed = _git_diff_files(repo_root, args.base_ref)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Contribution gate failed to run git diff: {exc}", file=sys.stderr)
        return 1

    pack_files = [
        rel
        for rel in changed
        if rel.endswith(".json")
        and not rel.endswith(".consent.json")
        and any(rel.startswith(prefix) for prefix in _PACK_DIR_PREFIXES)
        and Path(rel).name != "consent.json"
    ]
    if not pack_files:
        print("Contribution gate: no added or modified pack JSON files in diff.")
        return 0

    changed_tests = [
        repo_root / rel
        for rel in changed
        if rel.startswith("tests/") and rel.endswith(".py")
    ]
    overall_ok = True
    reports: list[dict[str, Any]] = []

    for rel in pack_files:
        pack_path = repo_root / rel
        sibling_consent = pack_path.with_name(f"{pack_path.stem}.consent.json")
        dir_consent = pack_path.parent / "consent.json"
        shared_consent = repo_root / "contributions" / "consent.json"
        consent_path: Path | None = None
        for candidate in (sibling_consent, dir_consent, shared_consent):
            if candidate.is_file():
                consent_path = candidate
                break

        report = verify_contribution(
            pack_path,
            test_paths=changed_tests,
            consent_data=consent_path,
            target_repo=args.target_repo,
        )
        reports.append({"pack": rel, **report.to_dict()})
        if not report.ok:
            overall_ok = False

    if args.json:
        print(json.dumps({"ok": overall_ok, "reports": reports}, indent=2))
    else:
        for item in reports:
            status = "PASS" if item["ok"] else "FAIL"
            print(f"[{status}] {item['pack']} ({len(item['findings'])} findings)")
            for finding in item["findings"]:
                print(f"  - [{finding['code']}] {finding['message']}")

    return 0 if overall_ok else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="SmartScript Depot fail-closed contribution & provenance gate."
    )
    parser.add_argument("--pack", default=None, help="Path to SmartScript pack JSON.")
    parser.add_argument(
        "--tests", nargs="*", default=(), help="Paths to behavioral test files."
    )
    parser.add_argument(
        "--consent", default=None, help="Path to provenance consent JSON receipt."
    )
    parser.add_argument(
        "--sbom", default=None, help="Path to CycloneDX SBOM JSON file."
    )
    parser.add_argument(
        "--provenance", default=None, help="Path to SLSA provenance JSON file."
    )
    parser.add_argument(
        "--require-sbom-provenance",
        action="store_true",
        help="Fail closed if CycloneDX SBOM or SLSA provenance is missing.",
    )
    parser.add_argument(
        "--baseline-sbom",
        default=None,
        help="Path to baseline CycloneDX SBOM JSON for diff auditing.",
    )
    parser.add_argument(
        "--pack-archive",
        default=None,
        help="Path to reproducible pack .tar.gz archive to verify.",
    )
    parser.add_argument(
        "--pack-source-dir",
        default=None,
        help="Path to pack source directory used to rebuild and verify --pack-archive.",
    )
    parser.add_argument(
        "--expected-archive-sha384",
        default=None,
        help="Expected lowercase hex SHA-384 digest of --pack-archive.",
    )
    parser.add_argument(
        "--target-repo",
        default=DEFAULT_TARGET_REPO,
        help="Expected target repository name.",
    )
    parser.add_argument("--ci-diff", action="store_true", help="Run in CI diff mode.")
    parser.add_argument(
        "--base-ref", default="origin/main", help="Git base ref for --ci-diff."
    )
    parser.add_argument(
        "--repo-root", default=".", help="Repository root for --ci-diff."
    )
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="Fail closed if the pack lacks a valid FIPS 205 SLH-DSA signature.",
    )
    parser.add_argument(
        "--envelope",
        default=None,
        help="Path to detached PackEnvelopeV2 JSON file.",
    )
    parser.add_argument(
        "--public-key",
        default=None,
        help="Path to SLH-DSA public key JSON file.",
    )
    parser.add_argument(
        "--json", action="store_true", help="Emit JSON output instead of text."
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for single-contribution and CI-diff gate modes."""
    args = _build_parser().parse_args(argv)
    if args.ci_diff:
        return _run_ci_diff(args)

    if not args.pack:
        print("Error: --pack is required unless --ci-diff is set.", file=sys.stderr)
        return 2

    pub_key_bytes: bytes | None = None
    if args.public_key:
        pub_key_bytes, _, _ = load_public_key(args.public_key)

    report = verify_contribution(
        args.pack,
        test_paths=args.tests,
        consent_data=args.consent,
        target_repo=args.target_repo,
        sbom_data=args.sbom,
        provenance_data=args.provenance,
        require_sbom_provenance=args.require_sbom_provenance,
        baseline_sbom_data=args.baseline_sbom,
        pack_archive_path=args.pack_archive,
        pack_source_dir=args.pack_source_dir,
        expected_archive_sha384=args.expected_archive_sha384,
        require_signature=args.require_signature,
        public_key=pub_key_bytes,
        envelope_data=args.envelope,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.ok else "FAIL"
        print(
            f"[{status}] {args.pack} "
            f"(sha256={report.pack_sha256[:12]}..., findings={len(report.findings)})"
        )
        for finding in report.findings:
            print(f"  - [{finding.code}] {finding.message}")
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
