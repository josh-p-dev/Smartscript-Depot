"""AST anti-slop test auditor and Bucket-A/INVENTED_CAP scanners.

Extracted from :mod:`smartscript_depot.verification.contribution_gate` as part
of the Strangler-Fig decomposition. Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
