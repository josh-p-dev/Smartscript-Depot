"""Pure-stdlib multi-org pack license & SPDX compliance auditor.

Implements a recursive-descent SPDX license expression parser (supporting
``WITH`` > ``AND`` > ``OR`` precedence, parentheses, trailing ``+``, and
``LicenseRef-*`` / ``DocumentRef-*:LicenseRef-*`` identifiers), an immutable
multi-org allow/deny policy model with SHA-384 digests, and fail-closed
pack auditing emitting deterministic SHA-384 receipts.

Pure Python 3.11+ stdlib only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

__all__ = [
    "SPDXAuditReceipt",
    "SPDXBinaryExpression",
    "SPDXExpression",
    "SPDXLicenseId",
    "SPDXLicensePolicy",
    "SPDXPackAuditResult",
    "SPDXParseError",
    "SPDXWithExpression",
    "audit_pack_spdx_licenses",
    "extract_spdx_license_ids",
    "parse_spdx_expression",
    "validate_spdx_expression",
]

_OPERATORS: frozenset[str] = frozenset({"AND", "OR", "WITH"})
_BINARY_OPERATORS: frozenset[str] = frozenset({"AND", "OR"})
_SINGLE_PACK_KEYS: frozenset[str] = frozenset(
    {"pack_id", "id", "name", "license", "spdx_license", "metadata"}
)

_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    | (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<DOCREF>DocumentRef-[A-Za-z0-9.\-]+:LicenseRef-[A-Za-z0-9.\-]+\+?)
    | (?P<LICREF>LicenseRef-[A-Za-z0-9.\-]+\+?)
    | (?P<WORD>[A-Za-z0-9.\-]+\+?)
    | (?P<INVALID>.)
    """,
    re.VERBOSE,
)


class SPDXParseError(ValueError):
    """Raised when an SPDX license expression cannot be parsed."""


@dataclass(frozen=True)
class SPDXLicenseId:
    """AST leaf representing an SPDX license identifier (optional ``+``)."""

    identifier: str
    or_later: bool = False

    def __str__(self) -> str:
        """Render the SPDX license identifier."""
        return f"{self.identifier}+" if self.or_later else self.identifier


@dataclass(frozen=True)
class SPDXWithExpression:
    """AST node representing ``<license> WITH <exception>``."""

    license_expr: SPDXLicenseId
    exception_id: str

    def __str__(self) -> str:
        """Render the ``WITH`` expression."""
        return f"{self.license_expr} WITH {self.exception_id}"


@dataclass(frozen=True)
class SPDXBinaryExpression:
    """AST node representing a binary ``AND`` or ``OR`` expression."""

    operator: str
    left: SPDXExpression
    right: SPDXExpression

    def __post_init__(self) -> None:
        if self.operator not in _BINARY_OPERATORS:
            raise SPDXParseError(
                f"Invalid binary SPDX operator: {self.operator!r}"
            )

    def __str__(self) -> str:
        """Render the binary expression with explicit parentheses."""
        return f"({self.left} {self.operator} {self.right})"


SPDXExpression = SPDXLicenseId | SPDXWithExpression | SPDXBinaryExpression


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    or_later: bool = False


def _tokenize_spdx(expression: str) -> list[_Token]:
    """Tokenize a raw SPDX expression string, failing closed on bad chars."""
    tokens: list[_Token] = []
    for match in _TOKEN_RE.finditer(expression):
        kind = match.lastgroup
        raw = match.group()
        if kind == "WS":
            continue
        if kind in {"LPAREN", "RPAREN"}:
            tokens.append(_Token(kind=kind, value=raw))
        elif kind in {"DOCREF", "LICREF"}:
            or_later = raw.endswith("+")
            ident = raw[:-1] if or_later else raw
            tokens.append(_Token(kind="ID", value=ident, or_later=or_later))
        elif kind == "WORD":
            if raw in _OPERATORS:
                tokens.append(_Token(kind=raw, value=raw))
            else:
                or_later = raw.endswith("+")
                ident = raw[:-1] if or_later else raw
                if not ident or ident in _OPERATORS:
                    raise SPDXParseError(
                        f"Invalid SPDX token {raw!r} in expression: {expression!r}"
                    )
                tokens.append(_Token(kind="ID", value=ident, or_later=or_later))
        else:
            raise SPDXParseError(
                f"Invalid character {raw!r} in SPDX expression: {expression!r}"
            )
    return tokens


class _SPDXParser:
    """Recursive-descent parser enforcing ``WITH`` > ``AND`` > ``OR``."""

    def __init__(self, tokens: list[_Token], source: str) -> None:
        self._tokens = tokens
        self._source = source
        self._pos = 0

    def _peek(self) -> _Token | None:
        if self._pos < len(self._tokens):
            return self._tokens[self._pos]
        return None

    def _consume(self) -> _Token:
        token = self._tokens[self._pos]
        self._pos += 1
        return token

    def parse(self) -> SPDXExpression:
        if not self._tokens:
            raise SPDXParseError(f"Empty SPDX expression: {self._source!r}")
        expr = self._parse_or()
        trailing = self._peek()
        if trailing is not None:
            raise SPDXParseError(
                f"Unexpected token {trailing.value!r} in SPDX expression: "
                f"{self._source!r}"
            )
        return expr

    def _parse_or(self) -> SPDXExpression:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.kind == "OR":
            self._consume()
            right = self._parse_and()
            left = SPDXBinaryExpression(operator="OR", left=left, right=right)
        return left

    def _parse_and(self) -> SPDXExpression:
        left = self._parse_atom()
        while (tok := self._peek()) is not None and tok.kind == "AND":
            self._consume()
            right = self._parse_atom()
            left = SPDXBinaryExpression(operator="AND", left=left, right=right)
        return left

    def _parse_atom(self) -> SPDXExpression:
        tok = self._peek()
        if tok is None:
            raise SPDXParseError(
                f"Unexpected end of SPDX expression: {self._source!r}"
            )
        if tok.kind == "LPAREN":
            self._consume()
            if (nxt := self._peek()) is not None and nxt.kind == "RPAREN":
                raise SPDXParseError(
                    f"Empty parentheses in SPDX expression: {self._source!r}"
                )
            inner = self._parse_or()
            closing = self._peek()
            if closing is None or closing.kind != "RPAREN":
                raise SPDXParseError(
                    f"Unbalanced parentheses in SPDX expression: {self._source!r}"
                )
            self._consume()
            return inner
        if tok.kind != "ID":
            raise SPDXParseError(
                f"Expected license identifier, got {tok.value!r} in SPDX "
                f"expression: {self._source!r}"
            )
        self._consume()
        lic = SPDXLicenseId(identifier=tok.value, or_later=tok.or_later)
        if (nxt := self._peek()) is not None and nxt.kind == "WITH":
            self._consume()
            exc = self._peek()
            if exc is None or exc.kind != "ID" or exc.or_later:
                got = "EOF" if exc is None else repr(
                    f"{exc.value}+" if exc.or_later else exc.value
                )
                raise SPDXParseError(
                    f"Invalid WITH exception operand {got} in SPDX "
                    f"expression: {self._source!r}"
                )
            self._consume()
            return SPDXWithExpression(license_expr=lic, exception_id=exc.value)
        return lic


def parse_spdx_expression(expression: str) -> SPDXExpression:
    """Parse an SPDX license expression string into an immutable AST."""
    if not isinstance(expression, str):
        raise SPDXParseError(
            f"SPDX expression must be a string, got {type(expression).__name__}"
        )
    if not expression.strip():
        raise SPDXParseError("SPDX expression must not be empty or whitespace.")
    tokens = _tokenize_spdx(expression)
    return _SPDXParser(tokens, expression).parse()


def _collect_expression_ids(expr: SPDXExpression, target: set[str]) -> None:
    """Recursively collect SPDX license identifier tokens from an AST."""
    if isinstance(expr, SPDXLicenseId):
        target.add(str(expr))
        return
    if isinstance(expr, SPDXWithExpression):
        target.add(str(expr.license_expr))
        target.add(str(expr))
        return
    _collect_expression_ids(expr.left, target)
    _collect_expression_ids(expr.right, target)


def extract_spdx_license_ids(expression: str | SPDXExpression) -> tuple[str, ...]:
    """Return sorted unique SPDX license identifiers present in ``expression``."""
    ast = parse_spdx_expression(expression) if isinstance(expression, str) else expression
    collected: set[str] = set()
    _collect_expression_ids(ast, collected)
    return tuple(sorted(collected))


def validate_spdx_expression(expression: str) -> tuple[bool, str, tuple[str, ...]]:
    """Validate an SPDX license expression without raising.

    Returns ``(valid, detail, license_ids)`` where ``detail`` is the normalized
    expression string when valid or the parse error message when invalid.
    """
    if not isinstance(expression, str):
        return False, f"SPDX expression must be a string, got {type(expression).__name__}", ()
    stripped = expression.strip()
    if not stripped:
        return False, "SPDX expression must not be empty or whitespace.", ()
    try:
        ast = parse_spdx_expression(stripped)
    except SPDXParseError as exc:
        return False, str(exc), ()
    return True, str(ast), extract_spdx_license_ids(ast)


@dataclass(frozen=True)
class SPDXLicensePolicy:
    """Immutable multi-org SPDX license allow/deny policy."""

    allowed_licenses: frozenset[str] = frozenset()
    denied_licenses: frozenset[str] = frozenset()
    org_allowed_licenses: Mapping[str, frozenset[str]] = field(default_factory=dict)
    org_denied_licenses: Mapping[str, frozenset[str]] = field(default_factory=dict)
    org_policies: Mapping[str, SPDXLicensePolicy] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "allowed_licenses", frozenset(self.allowed_licenses)
        )
        object.__setattr__(
            self, "denied_licenses", frozenset(self.denied_licenses)
        )
        object.__setattr__(
            self,
            "org_allowed_licenses",
            MappingProxyType(
                {str(k): frozenset(v) for k, v in self.org_allowed_licenses.items()}
            ),
        )
        object.__setattr__(
            self,
            "org_denied_licenses",
            MappingProxyType(
                {str(k): frozenset(v) for k, v in self.org_denied_licenses.items()}
            ),
        )
        object.__setattr__(
            self,
            "org_policies",
            MappingProxyType(dict(self.org_policies)),
        )

    def effective_rules(
        self, org_id: str | None = None
    ) -> tuple[frozenset[str], frozenset[str]]:
        """Resolve effective ``(allowed, denied)`` license sets for ``org_id``."""
        if org_id is not None and org_id in self.org_policies:
            return self.org_policies[org_id].effective_rules(org_id=None)
        if org_id is not None and org_id in self.org_allowed_licenses:
            allowed = self.org_allowed_licenses[org_id]
        else:
            allowed = self.allowed_licenses
        org_denied = (
            self.org_denied_licenses.get(org_id, frozenset())
            if org_id is not None
            else frozenset()
        )
        denied = self.denied_licenses | org_denied
        return allowed, denied

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy into a canonical JSON-compatible dictionary."""
        return {
            "allowed_licenses": sorted(self.allowed_licenses),
            "denied_licenses": sorted(self.denied_licenses),
            "org_allowed_licenses": {
                k: sorted(v) for k, v in sorted(self.org_allowed_licenses.items())
            },
            "org_denied_licenses": {
                k: sorted(v) for k, v in sorted(self.org_denied_licenses.items())
            },
            "org_policies": {
                k: v.to_dict() for k, v in sorted(self.org_policies.items())
            },
        }

    def policy_sha384(self) -> str:
        """Compute deterministic SHA-384 hex digest of this policy."""
        canonical = json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        return hashlib.sha384(canonical).hexdigest()


@dataclass(frozen=True)
class SPDXPackAuditResult:
    """Compliance evaluation result for a single pack."""

    pack_id: str
    license_expr: str
    compliant: bool
    reason: str
    org_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize pack audit result to a JSON-compatible dictionary."""
        return {
            "pack_id": self.pack_id,
            "license_expr": self.license_expr,
            "compliant": self.compliant,
            "reason": self.reason,
            "org_id": self.org_id,
        }


@dataclass(frozen=True)
class SPDXAuditReceipt:
    """Signed-style deterministic receipt summarizing a pack license audit."""

    compliant: bool
    offending_pack_ids: tuple[str, ...]
    reasons: tuple[str, ...]
    findings: tuple[SPDXPackAuditResult, ...]
    policy_sha384: str
    audit_sha384: str
    audited_at: str
    org_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize receipt to a JSON-compatible dictionary."""
        return {
            "compliant": self.compliant,
            "offending_pack_ids": list(self.offending_pack_ids),
            "reasons": list(self.reasons),
            "findings": [finding.to_dict() for finding in self.findings],
            "policy_sha384": self.policy_sha384,
            "audit_sha384": self.audit_sha384,
            "audited_at": self.audited_at,
            "org_id": self.org_id,
        }


def _evaluate_expression(
    expr: SPDXExpression,
    allowed: frozenset[str],
    denied: frozenset[str],
) -> tuple[bool, str]:
    """Evaluate a parsed SPDX AST against effective allow/deny sets."""
    if isinstance(expr, SPDXLicenseId):
        token = str(expr)
        if token in denied:
            return False, f"denied license '{token}'"
        if token not in allowed:
            return False, f"license '{token}' is not in the allowed list"
        return True, f"allowed license '{token}'"

    if isinstance(expr, SPDXWithExpression):
        base = str(expr.license_expr)
        full = f"{base} WITH {expr.exception_id}"
        if base in denied:
            return False, f"denied base license '{base}' in '{full}'"
        if full in denied:
            return False, f"denied license expression '{full}'"
        if full in allowed or base in allowed:
            return True, f"allowed license expression '{full}'"
        return False, f"license expression '{full}' is not in the allowed list"

    left_ok, left_reason = _evaluate_expression(expr.left, allowed, denied)
    right_ok, right_reason = _evaluate_expression(expr.right, allowed, denied)
    if expr.operator == "OR":
        if left_ok:
            return True, f"OR satisfied by left branch ({left_reason})"
        if right_ok:
            return True, f"OR satisfied by right branch ({right_reason})"
        return False, f"OR failed: {left_reason}; {right_reason}"

    if left_ok and right_ok:
        return True, f"AND satisfied ({left_reason}; {right_reason})"
    failures: list[str] = []
    if not left_ok:
        failures.append(left_reason)
    if not right_ok:
        failures.append(right_reason)
    return False, f"AND failed: {'; '.join(failures)}"


def _is_single_pack_mapping(mapping: Mapping[Any, Any]) -> bool:
    """Return True if ``mapping`` looks like one pack object rather than a map of packs."""
    if not mapping:
        return False
    keys = set(mapping.keys())
    if not (keys & _SINGLE_PACK_KEYS):
        return False
    return all(
        key == "metadata" or not isinstance(value, Mapping)
        for key, value in mapping.items()
    )


def _extract_pack_id(mapping: Mapping[Any, Any], fallback: str) -> str:
    """Extract a pack identifier from standard pack keys."""
    for key in ("pack_id", "id", "name"):
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return fallback


def _extract_license_value(mapping: Mapping[Any, Any]) -> tuple[bool, Any]:
    """Extract ``license``/``spdx_license`` from top-level or ``metadata``."""
    for key in ("license", "spdx_license"):
        if key in mapping:
            return True, mapping[key]
    metadata = mapping.get("metadata")
    if isinstance(metadata, Mapping):
        for key in ("license", "spdx_license"):
            if key in metadata:
                return True, metadata[key]
    return False, None


def _extract_org_id(mapping: Mapping[Any, Any], fallback: str | None) -> str | None:
    """Extract per-pack ``org_id`` from top-level or ``metadata``."""
    value = mapping.get("org_id")
    if isinstance(value, str) and value.strip():
        return value.strip()
    metadata = mapping.get("metadata")
    if isinstance(metadata, Mapping):
        meta_value = metadata.get("org_id")
        if isinstance(meta_value, str) and meta_value.strip():
            return meta_value.strip()
    return fallback


def _audit_single_pack(
    pack_obj: Any,
    fallback_id: str,
    policy: SPDXLicensePolicy,
    org_id: str | None,
) -> SPDXPackAuditResult:
    """Audit a single pack mapping or file path against effective rules."""
    if isinstance(pack_obj, (Path, str)):
        path = Path(pack_obj)
        pack_id = fallback_id or str(path)
        try:
            raw_text = path.read_text(encoding="utf-8-sig")
            parsed = json.loads(raw_text)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return SPDXPackAuditResult(
                pack_id=pack_id,
                license_expr="",
                compliant=False,
                reason=f"failed to load pack JSON '{path}': {exc}",
                org_id=org_id,
            )
        if not isinstance(parsed, Mapping):
            return SPDXPackAuditResult(
                pack_id=pack_id,
                license_expr="",
                compliant=False,
                reason=f"pack JSON '{path}' root must be an object",
                org_id=org_id,
            )
        pack_mapping: Mapping[Any, Any] = parsed
        default_id = _extract_pack_id(parsed, path.stem or str(path))
    elif isinstance(pack_obj, Mapping):
        pack_mapping = pack_obj
        default_id = _extract_pack_id(pack_obj, fallback_id or "unknown-pack")
    else:
        return SPDXPackAuditResult(
            pack_id=fallback_id or "unknown-pack",
            license_expr="",
            compliant=False,
            reason=f"unsupported pack type: {type(pack_obj).__name__}",
            org_id=org_id,
        )

    pack_org_id = _extract_org_id(pack_mapping, org_id)
    allowed, denied = policy.effective_rules(org_id=pack_org_id)

    found, raw_license = _extract_license_value(pack_mapping)
    if not found or raw_license is None:
        return SPDXPackAuditResult(
            pack_id=default_id,
            license_expr="",
            compliant=False,
            reason="missing SPDX license declaration",
            org_id=pack_org_id,
        )
    if not isinstance(raw_license, str):
        return SPDXPackAuditResult(
            pack_id=default_id,
            license_expr="",
            compliant=False,
            reason=(
                f"SPDX license declaration must be a string, "
                f"got {type(raw_license).__name__}"
            ),
            org_id=pack_org_id,
        )
    license_expr = raw_license.strip()
    if not license_expr:
        return SPDXPackAuditResult(
            pack_id=default_id,
            license_expr="",
            compliant=False,
            reason="empty or whitespace SPDX license declaration",
            org_id=pack_org_id,
        )

    try:
        ast = parse_spdx_expression(license_expr)
    except SPDXParseError as exc:
        return SPDXPackAuditResult(
            pack_id=default_id,
            license_expr=license_expr,
            compliant=False,
            reason=f"malformed SPDX expression: {exc}",
            org_id=pack_org_id,
        )

    ok, reason = _evaluate_expression(ast, allowed, denied)
    return SPDXPackAuditResult(
        pack_id=default_id,
        license_expr=license_expr,
        compliant=ok,
        reason=reason,
        org_id=pack_org_id,
    )


def _normalize_pack_inputs(
    packs: Sequence[Any] | Mapping[Any, Any],
) -> list[tuple[str, Any]]:
    """Normalize sequence or mapping pack inputs into ``(fallback_id, obj)`` pairs."""
    if isinstance(packs, Mapping):
        if _is_single_pack_mapping(packs):
            return [("", packs)]
        return [(str(key), value) for key, value in packs.items()]
    if isinstance(packs, (str, bytes)):
        raise TypeError("packs must be a Sequence or Mapping of packs, not str/bytes")
    return [("", item) for item in packs]


def audit_pack_spdx_licenses(
    packs: Sequence[Any] | Mapping[Any, Any],
    policy: SPDXLicensePolicy,
    *,
    org_id: str | None = None,
) -> SPDXAuditReceipt:
    """Audit one or more packs against ``policy`` and return an immutable receipt."""
    normalized = _normalize_pack_inputs(packs)

    findings = tuple(
        _audit_single_pack(pack_obj, fallback_id, policy, org_id)
        for fallback_id, pack_obj in normalized
    )
    offending = tuple(f.pack_id for f in findings if not f.compliant)
    reasons = tuple(f"{f.pack_id}: {f.reason}" for f in findings if not f.compliant)
    compliant = not offending
    policy_digest = policy.policy_sha384()

    audit_payload = {
        "policy_sha384": policy_digest,
        "org_id": org_id,
        "compliant": compliant,
        "offending_pack_ids": list(offending),
        "findings": [f.to_dict() for f in findings],
    }
    audit_digest = hashlib.sha384(
        json.dumps(audit_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return SPDXAuditReceipt(
        compliant=compliant,
        offending_pack_ids=offending,
        reasons=reasons,
        findings=findings,
        policy_sha384=policy_digest,
        audit_sha384=audit_digest,
        audited_at=datetime.now(UTC).isoformat(),
        org_id=org_id,
    )
