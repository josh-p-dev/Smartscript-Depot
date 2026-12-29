"""Zero-trust federated pack admission gate for SmartScript Depot v0.3.0.

Combines four sequential fail-closed gates before admitting a remote or third-party
SmartScript pack bundle entry:
1. Content-addressed bundle signature & lockfile pin verification.
2. Airlock secret-leak & forbidden/traversal path hygiene scan.
3. Compile-time CaMeL/Fides 2-axis IFC static verification under macaroon bounds.
4. Cryptographic macaroon chain & caveat verification against inferred execution facts.

All logic uses pure Python 3.11+ stdlib and repository-local primitives only.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from smartscript_depot.agentic.safety import is_forbidden_path
from smartscript_depot.config.secrets import ConfigSecretLeakError, validate_no_secret_leaks
from smartscript_depot.constitution.kernel import AirlockViolationError, check_airlock
from smartscript_depot.core.verdicts import (
    canonical_json_dumps,
    compute_hmac_signature,
    verify_hmac_signature,
)
from smartscript_depot.federation.bundles import (
    BundleError,
    LockfileError,
    LockfileManager,
    PackBundleEntry,
    PackBundleV1,
    verify_bundle,
)
from smartscript_depot.federation.macaroons import (
    CapabilityMacaroon,
    EffectiveConstraints,
    MacaroonExecutionContext,
    MacaroonFormatError,
    MacaroonVerificationResult,
    verify_macaroon,
)
from smartscript_depot.verification import (
    TAINT_UNTRUSTED_EXTERNAL,
    StaticVerificationReport,
    VerificationPolicy,
    verify_manifest_static,
)

ADMISSION_RECEIPT_SCHEMA_VERSION = "pack_admission_receipt.v1"
VERDICT_ADMITTED = "ADMITTED"
VERDICT_DENIED = "DENIED"

_SENSITIVE_PATH_MARKERS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    "id_rsa",
    "id_ed25519",
    "secrets.json",
    "/etc/passwd",
    "/etc/shadow",
    ".env",
)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _compute_receipt_sha256(unsigned_payload: Mapping[str, Any]) -> str:
    canonical = canonical_json_dumps(unsigned_payload).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _receipt_signature_envelope(receipt_sha256: str, unsigned_payload: Mapping[str, Any]) -> dict[str, Any]:
    return {"receipt_sha256": receipt_sha256, "payload": unsigned_payload}


def _is_non_empty_key(key: str | bytes | None) -> bool:
    if isinstance(key, bytes):
        return len(key) > 0
    if isinstance(key, str):
        return bool(key.strip())
    return False


def _is_path_like(value: str) -> bool:
    lowered = value.lower()
    if "/" in value or "\\" in value or ".." in value:
        return True
    return any(lowered == marker or lowered.endswith(marker) for marker in _SENSITIVE_PATH_MARKERS)


def _has_sensitive_traversal(value: str) -> bool:
    normalized = value.replace("\\", "/").lower()
    if ".." in normalized:
        return any(marker in normalized for marker in _SENSITIVE_PATH_MARKERS)
    return "/etc/passwd" in normalized or "/etc/shadow" in normalized


def _scan_string_paths(data: Any, path: str, reasons: list[str]) -> None:
    if isinstance(data, str):
        if _is_path_like(data):
            location = path or "<root>"
            if _has_sensitive_traversal(data):
                reasons.append(f"airlock:path_traversal:{location}")
            elif is_forbidden_path(data):
                reasons.append(f"airlock:forbidden_path:{location}")
        return

    if isinstance(data, Mapping):
        for key, value in data.items():
            child_path = f"{path}.{key}" if path else str(key)
            _scan_string_paths(value, child_path, reasons)
        return

    if isinstance(data, Sequence) and not isinstance(data, (bytes, bytearray)):
        for index, item in enumerate(data):
            child_path = f"{path}[{index}]" if path else f"[{index}]"
            _scan_string_paths(item, child_path, reasons)


def scan_manifest_airlock(manifest: Mapping[str, Any]) -> tuple[bool, tuple[str, ...]]:
    """Scan a pack manifest for credential leaks, host paths, and forbidden/traversal paths.

    Raw secret tokens are never echoed in the returned rejection reasons.
    """
    reasons: list[str] = []

    try:
        check_airlock(canonical_json_dumps(manifest))
    except AirlockViolationError as exc:
        reasons.append(f"airlock:{exc.code.lower()}")

    try:
        validate_no_secret_leaks(manifest)
    except ConfigSecretLeakError:
        reasons.append("airlock:secret_leak_detected")

    _scan_string_paths(manifest, "", reasons)
    deduped = tuple(dict.fromkeys(reasons))
    return len(deduped) == 0, deduped


@dataclass(frozen=True)
class PackAdmissionReceiptV1:
    """Tamper-evident receipt emitted by :class:`PackAdmissionGate`."""

    schema_version: str = ADMISSION_RECEIPT_SCHEMA_VERSION
    verdict: str = VERDICT_DENIED
    admitted: bool = False
    pack_uri: str = ""
    pack_id: str = ""
    manifest_sha256: str = ""
    bundle_sha256: str = ""
    macaroon_identifier: str = ""
    signer_id: str = ""
    macaroon_ok: bool = False
    bundle_ok: bool = False
    lockfile_ok: bool = False
    static_verify_ok: bool = False
    airlock_ok: bool = False
    inferred_effects: tuple[str, ...] = ()
    effective_constraints: dict[str, Any] = field(default_factory=dict)
    rejection_reasons: tuple[str, ...] = ()
    static_certificate_sha256: str = ""
    elapsed_ms: float = 0.0
    issued_at_utc: str = ""
    receipt_sha256: str = ""
    hmac_signature: str = ""

    def unsigned_payload(self) -> dict[str, Any]:
        """Return the canonical payload covered by ``receipt_sha256``."""
        return {
            "schema_version": self.schema_version,
            "verdict": self.verdict,
            "admitted": self.admitted,
            "pack_uri": self.pack_uri,
            "pack_id": self.pack_id,
            "manifest_sha256": self.manifest_sha256,
            "bundle_sha256": self.bundle_sha256,
            "macaroon_identifier": self.macaroon_identifier,
            "signer_id": self.signer_id,
            "macaroon_ok": self.macaroon_ok,
            "bundle_ok": self.bundle_ok,
            "lockfile_ok": self.lockfile_ok,
            "static_verify_ok": self.static_verify_ok,
            "airlock_ok": self.airlock_ok,
            "inferred_effects": list(self.inferred_effects),
            "effective_constraints": dict(self.effective_constraints),
            "rejection_reasons": list(self.rejection_reasons),
            "static_certificate_sha256": self.static_certificate_sha256,
            "elapsed_ms": self.elapsed_ms,
            "issued_at_utc": self.issued_at_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete receipt including digest and optional HMAC signature."""
        payload = self.unsigned_payload()
        payload["receipt_sha256"] = self.receipt_sha256
        payload["hmac_signature"] = self.hmac_signature
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PackAdmissionReceiptV1:
        """Deserialize a :class:`PackAdmissionReceiptV1` from a mapping."""
        if not isinstance(data, Mapping):
            msg = "Admission receipt must be a mapping"
            raise TypeError(msg)
        raw_effects = data.get("inferred_effects") or ()
        raw_reasons = data.get("rejection_reasons") or ()
        raw_constraints = data.get("effective_constraints")
        return cls(
            schema_version=str(data.get("schema_version") or ADMISSION_RECEIPT_SCHEMA_VERSION),
            verdict=str(data.get("verdict") or VERDICT_DENIED),
            admitted=bool(data.get("admitted", False)),
            pack_uri=str(data.get("pack_uri") or ""),
            pack_id=str(data.get("pack_id") or ""),
            manifest_sha256=str(data.get("manifest_sha256") or ""),
            bundle_sha256=str(data.get("bundle_sha256") or ""),
            macaroon_identifier=str(data.get("macaroon_identifier") or ""),
            signer_id=str(data.get("signer_id") or ""),
            macaroon_ok=bool(data.get("macaroon_ok", False)),
            bundle_ok=bool(data.get("bundle_ok", False)),
            lockfile_ok=bool(data.get("lockfile_ok", False)),
            static_verify_ok=bool(data.get("static_verify_ok", False)),
            airlock_ok=bool(data.get("airlock_ok", False)),
            inferred_effects=tuple(str(item) for item in raw_effects),
            effective_constraints=dict(raw_constraints) if isinstance(raw_constraints, Mapping) else {},
            rejection_reasons=tuple(str(item) for item in raw_reasons),
            static_certificate_sha256=str(data.get("static_certificate_sha256") or ""),
            elapsed_ms=float(data.get("elapsed_ms", 0.0)),
            issued_at_utc=str(data.get("issued_at_utc") or ""),
            receipt_sha256=str(data.get("receipt_sha256") or ""),
            hmac_signature=str(data.get("hmac_signature") or ""),
        )

    def verify_integrity(self, *, receipt_hmac_key: str | bytes | None = None) -> bool:
        """Verify ``receipt_sha256`` and, when a key is provided, ``hmac_signature``."""
        if not self.receipt_sha256:
            return False
        unsigned = self.unsigned_payload()
        expected_digest = _compute_receipt_sha256(unsigned)
        if not hmac.compare_digest(expected_digest, self.receipt_sha256):
            return False
        if receipt_hmac_key is not None:
            if not _is_non_empty_key(receipt_hmac_key) or not self.hmac_signature:
                return False
            envelope = _receipt_signature_envelope(self.receipt_sha256, unsigned)
            return verify_hmac_signature(envelope, self.hmac_signature, key=receipt_hmac_key)
        return True


def verify_admission_receipt(
    receipt: PackAdmissionReceiptV1 | Mapping[str, Any],
    *,
    receipt_hmac_key: str | bytes | None = None,
) -> bool:
    """Verify integrity (and optional HMAC signature) of a pack admission receipt."""
    if isinstance(receipt, PackAdmissionReceiptV1):
        parsed = receipt
    else:
        try:
            parsed = PackAdmissionReceiptV1.from_dict(receipt)
        except (TypeError, ValueError):
            return False
    return parsed.verify_integrity(receipt_hmac_key=receipt_hmac_key)


def _try_parse_macaroon(raw: CapabilityMacaroon | str | Mapping[str, Any]) -> tuple[CapabilityMacaroon | None, str]:
    if isinstance(raw, CapabilityMacaroon):
        return raw, ""

    candidates = (
        ("deserialize", "from_token", "from_json", "decode")
        if isinstance(raw, str)
        else ("from_dict", "deserialize", "from_json")
        if isinstance(raw, Mapping)
        else ()
    )
    if not candidates:
        return None, f"unsupported_macaroon_type:{type(raw).__name__}"

    for method_name in candidates:
        parser = getattr(CapabilityMacaroon, method_name, None)
        if callable(parser):
            try:
                parsed = parser(raw)
            except (MacaroonFormatError, TypeError, ValueError) as exc:
                return None, f"invalid_macaroon:{exc}"
            if isinstance(parsed, CapabilityMacaroon):
                return parsed, ""
    return None, "macaroon_parser_unavailable"


def _extract_macaroon_errors(result: MacaroonVerificationResult) -> tuple[str, ...]:
    collected: list[str] = []
    for attr in ("errors", "failed_caveats", "rejection_reasons"):
        raw = getattr(result, attr, None)
        if isinstance(raw, (list, tuple)):
            collected.extend(str(item) for item in raw if str(item).strip())
    deduped = tuple(dict.fromkeys(collected))
    if not deduped and not result.valid:
        return ("verification_failed",)
    return deduped


def _constraints_to_dict(constraints: EffectiveConstraints | Any | None) -> dict[str, Any]:
    if constraints is None:
        return {}
    to_dict = getattr(constraints, "to_dict", None)
    if callable(to_dict):
        data = to_dict()
        if isinstance(data, Mapping):
            return dict(data)
    return {
        "allowed_effects": (
            list(constraints.allowed_effects) if getattr(constraints, "allowed_effects", None) is not None else None
        ),
        "read_only_only": bool(getattr(constraints, "read_only_only", False)),
        "max_depth": getattr(constraints, "max_depth", None),
        "max_cost_usd": getattr(constraints, "max_cost_usd", None),
    }


def _build_policy_from_constraints(
    constraints: EffectiveConstraints | Any | None,
    initial_taint: tuple[str, ...],
) -> VerificationPolicy:
    raw_allowed = getattr(constraints, "allowed_effects", None) if constraints is not None else None
    allowed_effects = tuple(str(item) for item in raw_allowed) if raw_allowed is not None else None
    read_only_only = bool(getattr(constraints, "read_only_only", False)) if constraints is not None else False
    if read_only_only and allowed_effects is None:
        allowed_effects = ("read_only",)

    raw_max_depth = getattr(constraints, "max_depth", None) if constraints is not None else None
    max_depth = int(raw_max_depth) if raw_max_depth is not None else 32
    max_cost_usd = getattr(constraints, "max_cost_usd", None) if constraints is not None else None

    return VerificationPolicy(
        allowed_effects=allowed_effects,
        initial_taint=initial_taint,
        max_depth=max_depth,
        max_cost_usd=max_cost_usd,
        strict_unknown_effects=True,
    )


def _collect_static_violations(report: StaticVerificationReport) -> list[str]:
    reasons: list[str] = []
    for violation in report.effect_result.violations:
        code = str(getattr(violation, "code", "effect_violation"))
        reasons.append(f"static:effect:{code}")
    for violation in report.taint_result.violations:
        code = str(getattr(violation, "code", "taint_violation"))
        reasons.append(f"static:taint:{code}")
    for violation in report.bounds_result.violations:
        code = str(getattr(violation, "code", "bounds_violation"))
        reasons.append(f"static:bounds:{code}")
    if not report.ok and not reasons:
        reasons.append("static:verification_failed")
    return reasons


_INIT_OPTION_KEYS = frozenset({"lockfile", "require_lockfile", "receipt_hmac_key", "custom_predicates"})
_ADMIT_OPTION_KEYS = frozenset({"now_utc", "lockfile", "initial_taint", "metadata", "issued_at_utc"})


def _validate_option_keys(owner: str, options: Mapping[str, Any], allowed: frozenset[str]) -> None:
    unknown = sorted(set(options) - allowed)
    if unknown:
        msg = f"{owner}() got unexpected keyword argument(s): {', '.join(unknown)}"
        raise TypeError(msg)


class PackAdmissionGate:
    """Four-gate zero-trust admission verifier emitting sealed receipts."""

    def __init__(
        self,
        *,
        macaroon_root_key: str | bytes,
        bundle_signing_key: str | bytes | None = None,
        trusted_signers: Mapping[str, str | bytes] | None = None,
        **options: Any,
    ) -> None:
        _validate_option_keys("PackAdmissionGate.__init__", options, _INIT_OPTION_KEYS)
        lockfile: Mapping[str, Any] | None = options.get("lockfile")
        require_lockfile: bool = bool(options.get("require_lockfile", False))
        receipt_hmac_key: str | bytes | None = options.get("receipt_hmac_key")
        custom_predicates: Mapping[str, Callable[[Any, MacaroonExecutionContext], bool]] | None = options.get(
            "custom_predicates"
        )
        self._macaroon_root_key = macaroon_root_key
        self._bundle_signing_key = bundle_signing_key
        self._trusted_signers = dict(trusted_signers) if trusted_signers is not None else None
        self._lockfile = dict(lockfile) if lockfile is not None else None
        self._require_lockfile = require_lockfile
        self._receipt_hmac_key = receipt_hmac_key
        self._custom_predicates = dict(custom_predicates) if custom_predicates is not None else None

    def _verify_bundle_and_lockfile(
        self,
        bundle: PackBundleV1 | Mapping[str, Any],
        pack_uri: str,
        lockfile: Mapping[str, Any] | None,
    ) -> tuple[bool, bool, PackBundleV1 | None, PackBundleEntry | None, list[str]]:
        reasons: list[str] = []
        parsed_bundle: PackBundleV1 | None = None
        if isinstance(bundle, PackBundleV1):
            parsed_bundle = bundle
        else:
            try:
                parsed_bundle = PackBundleV1.from_dict(bundle)
            except (BundleError, TypeError, ValueError) as exc:
                reasons.append(f"bundle:invalid_bundle:{exc}")

        bundle_result = verify_bundle(
            bundle,
            signing_key=self._bundle_signing_key,
            trusted_signers=self._trusted_signers,
        )
        bundle_ok = bundle_result.valid
        reasons.extend(f"bundle:{err}" for err in bundle_result.errors)

        entry: PackBundleEntry | None = None
        if parsed_bundle is not None:
            entry = parsed_bundle.get_entry(pack_uri)
            if entry is None:
                bundle_ok = False
                reasons.append(f"bundle:pack_uri_not_found:{pack_uri}")

        lockfile_ok, lock_reasons = self._check_lockfile(parsed_bundle, lockfile)
        reasons.extend(lock_reasons)
        return bundle_ok, lockfile_ok, parsed_bundle, entry, reasons

    def _check_lockfile(
        self,
        parsed_bundle: PackBundleV1 | None,
        override_lockfile: Mapping[str, Any] | None,
    ) -> tuple[bool, list[str]]:
        effective_lockfile = override_lockfile if override_lockfile is not None else self._lockfile
        if effective_lockfile is None:
            if self._require_lockfile:
                return False, ["lockfile:missing"]
            return True, []
        if parsed_bundle is None:
            return False, ["lockfile:bundle_unavailable"]
        try:
            lock_result = LockfileManager.verify_bundle_against_lockfile(parsed_bundle, effective_lockfile)
        except (LockfileError, TypeError, ValueError) as exc:
            return False, [f"lockfile:{exc}"]
        return lock_result.valid, [f"lockfile:{err}" for err in lock_result.errors]

    def _resolve_constraints(
        self,
        parsed_macaroon: CapabilityMacaroon | None,
        pack_uri: str,
        entry: PackBundleEntry | None,
        now_utc: str | None,
        metadata: Mapping[str, Any] | None,
    ) -> EffectiveConstraints | Any | None:
        if parsed_macaroon is None:
            return None
        direct = getattr(parsed_macaroon, "effective_constraints", None)
        if callable(direct):
            try:
                return direct()
            except (MacaroonFormatError, TypeError, ValueError):
                return None
        if direct is not None:
            return direct

        fallback_ctx = MacaroonExecutionContext(
            pack_uri=pack_uri,
            cost_usd=0.0,
            effects=entry.effect_row if entry is not None else (),
            depth=0,
            now_utc=now_utc,
            metadata=dict(metadata) if metadata else {},
        )
        try:
            pre_result = verify_macaroon(
                parsed_macaroon,
                root_key=self._macaroon_root_key,
                context=fallback_ctx,
                custom_predicates=self._custom_predicates,
            )
        except (MacaroonFormatError, TypeError, ValueError):
            return None
        return getattr(pre_result, "effective_constraints", None)

    def _run_macaroon_gate(
        self,
        parsed_macaroon: CapabilityMacaroon | None,
        parse_error: str,
        context: MacaroonExecutionContext,
    ) -> tuple[bool, str, EffectiveConstraints | Any | None, list[str]]:
        if parsed_macaroon is None:
            return False, "", None, [f"macaroon:{parse_error}"]

        try:
            result = verify_macaroon(
                parsed_macaroon,
                root_key=self._macaroon_root_key,
                context=context,
                custom_predicates=self._custom_predicates,
            )
        except (MacaroonFormatError, TypeError, ValueError) as exc:
            return False, "", None, [f"macaroon:{exc}"]

        identifier = str(getattr(result, "identifier", "") or getattr(parsed_macaroon, "identifier", "") or "")
        constraints = getattr(result, "effective_constraints", None)
        reasons = [f"macaroon:{err}" for err in _extract_macaroon_errors(result)]
        return bool(result.valid), identifier, constraints, reasons

    def _seal_receipt(self, draft: PackAdmissionReceiptV1) -> PackAdmissionReceiptV1:
        unsigned = draft.unsigned_payload()
        digest = _compute_receipt_sha256(unsigned)
        signature = ""
        if _is_non_empty_key(self._receipt_hmac_key):
            signature = compute_hmac_signature(
                _receipt_signature_envelope(digest, unsigned),
                key=self._receipt_hmac_key,
            )
        return replace(draft, receipt_sha256=digest, hmac_signature=signature)

    def admit_pack(
        self,
        *,
        bundle: PackBundleV1 | Mapping[str, Any],
        pack_uri: str,
        macaroon: CapabilityMacaroon | str | Mapping[str, Any],
        **options: Any,
    ) -> PackAdmissionReceiptV1:
        """Execute all four zero-trust admission gates and return a sealed receipt."""
        _validate_option_keys("PackAdmissionGate.admit_pack", options, _ADMIT_OPTION_KEYS)
        now_utc: str | None = options.get("now_utc")
        lockfile: Mapping[str, Any] | None = options.get("lockfile")
        initial_taint: tuple[str, ...] = options.get("initial_taint", (TAINT_UNTRUSTED_EXTERNAL,))
        metadata: Mapping[str, Any] | None = options.get("metadata")
        issued_at_utc: str | None = options.get("issued_at_utc")
        started = time.perf_counter()
        reasons: list[str] = []

        # Gate 1: Bundle & Lockfile
        bundle_ok, lockfile_ok, parsed_bundle, entry, g1_reasons = self._verify_bundle_and_lockfile(
            bundle,
            pack_uri,
            lockfile,
        )
        reasons.extend(g1_reasons)

        # Gate 2: Airlock Secret & Path Hygiene
        if entry is not None:
            airlock_ok, airlock_reasons = scan_manifest_airlock(entry.manifest)
            reasons.extend(airlock_reasons)
        else:
            airlock_ok = False
            reasons.append("airlock:manifest_unavailable")

        # Parse macaroon defensively before Gate 3 so bounds inform static policy
        parsed_macaroon, macaroon_parse_error = _try_parse_macaroon(macaroon)
        constraints = self._resolve_constraints(parsed_macaroon, pack_uri, entry, now_utc, metadata)

        # Gate 3: Compile-Time CaMeL/Fides 2-Axis IFC Static Verification
        static_report: StaticVerificationReport | None = None
        if entry is not None:
            policy = _build_policy_from_constraints(constraints, initial_taint)
            static_report = verify_manifest_static(entry.manifest, policy=policy)
            static_verify_ok = static_report.ok
            reasons.extend(_collect_static_violations(static_report))
        else:
            static_verify_ok = False
            reasons.append("static:manifest_unavailable")

        inferred_effects = (
            static_report.effect_result.inferred_effects
            if static_report is not None
            else (entry.effect_row if entry is not None else ())
        )
        inferred_cost = float(static_report.bounds_result.max_cost_usd_bound) if static_report is not None else 0.0
        inferred_depth = int(static_report.bounds_result.max_depth_bound) if static_report is not None else 0

        # Gate 4: Macaroon Cryptographic Chain & Caveat Verification
        exec_ctx = MacaroonExecutionContext(
            pack_uri=pack_uri,
            cost_usd=inferred_cost,
            effects=inferred_effects,
            depth=inferred_depth,
            now_utc=now_utc,
            metadata=dict(metadata) if metadata else {},
        )
        macaroon_ok, macaroon_id, verified_constraints, g4_reasons = self._run_macaroon_gate(
            parsed_macaroon,
            macaroon_parse_error,
            exec_ctx,
        )
        reasons.extend(g4_reasons)
        final_constraints = verified_constraints if verified_constraints is not None else constraints

        deduped_reasons = tuple(dict.fromkeys(reasons))
        admitted = bool(
            bundle_ok and lockfile_ok and airlock_ok and static_verify_ok and macaroon_ok and not deduped_reasons
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)

        draft = PackAdmissionReceiptV1(
            schema_version=ADMISSION_RECEIPT_SCHEMA_VERSION,
            verdict=VERDICT_ADMITTED if admitted else VERDICT_DENIED,
            admitted=admitted,
            pack_uri=pack_uri,
            pack_id=entry.pack_id if entry is not None else "",
            manifest_sha256=entry.manifest_sha256 if entry is not None else "",
            bundle_sha256=parsed_bundle.bundle_sha256 if parsed_bundle is not None else "",
            macaroon_identifier=macaroon_id,
            signer_id=parsed_bundle.signer_id if parsed_bundle is not None else "",
            macaroon_ok=macaroon_ok,
            bundle_ok=bundle_ok,
            lockfile_ok=lockfile_ok,
            static_verify_ok=static_verify_ok,
            airlock_ok=airlock_ok,
            inferred_effects=tuple(inferred_effects),
            effective_constraints=_constraints_to_dict(final_constraints),
            rejection_reasons=deduped_reasons,
            static_certificate_sha256=(
                static_report.certificate.certificate_sha256 if static_report is not None else ""
            ),
            elapsed_ms=elapsed_ms,
            issued_at_utc=issued_at_utc if issued_at_utc is not None else _utc_now_iso(),
        )
        return self._seal_receipt(draft)
