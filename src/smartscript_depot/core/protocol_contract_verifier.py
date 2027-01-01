"""Pure-stdlib runtime protocol conformance and deterministic factory verifier."""

from __future__ import annotations

import dataclasses
import hashlib
import inspect
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, get_type_hints

from smartscript_depot.core.canonical import sha384_canonical

__all__ = [
    "DEFAULT_SMARTSCRIPT_MEMBERS",
    "DEFAULT_SMARTSCRIPT_SIGNATURES",
    "ContractConformanceReceipt",
    "verify_factory_protocol_conformance",
]

DEFAULT_SMARTSCRIPT_MEMBERS: tuple[str, ...] = (
    "name",
    "version",
    "maturity_meta",
    "bindings",
)
DEFAULT_SMARTSCRIPT_SIGNATURES: dict[str, tuple[str, ...]] = {
    "execute": ("context",),
    "before_run": ("context",),
}

_MISSING = object()
_SELF_PARAMS = frozenset({"self", "cls"})
_IGNORED_PROTOCOL_ATTRS = frozenset(
    {
        "_abc_impl",
        "_is_protocol",
        "_is_runtime_protocol",
        "_protocol_attrs",
    }
)


@dataclasses.dataclass(frozen=True)
class ContractConformanceReceipt:
    """Immutable SHA-384-digested receipt for protocol and factory conformance."""

    conformant: bool
    target_name: str
    protocol_name: str
    missing_members: tuple[str, ...]
    signature_mismatches: tuple[str, ...]
    determinism_verified: bool
    failure_reasons: tuple[str, ...]
    receipt_sha384: str
    verified_utc: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize this receipt into a JSON-compatible dictionary."""
        return {
            "conformant": self.conformant,
            "target_name": self.target_name,
            "protocol_name": self.protocol_name,
            "missing_members": list(self.missing_members),
            "signature_mismatches": list(self.signature_mismatches),
            "determinism_verified": self.determinism_verified,
            "failure_reasons": list(self.failure_reasons),
            "receipt_sha384": self.receipt_sha384,
            "verified_utc": self.verified_utc,
        }


def _target_label(target: Any) -> str:
    """Return a concise human-readable label for a class, instance, or callable."""
    if target is None:
        return "None"
    if isinstance(target, type):
        return target.__name__
    name = getattr(target, "name", None)
    if isinstance(name, str) and name:
        return f"{type(target).__name__}({name})"
    return type(target).__name__


def _strip_implicit_receiver(
    params: list[inspect.Parameter],
    *,
    is_class_attr: bool,
) -> list[inspect.Parameter]:
    """Strip a leading `self` or `cls` parameter when inspecting class/protocol functions."""
    if is_class_attr and params and params[0].name in _SELF_PARAMS:
        return params[1:]
    return params


def _extract_protocol_spec(
    protocol: type[Any],
) -> tuple[list[str], dict[str, inspect.Signature]]:
    """Extract required attribute names and callable signatures from a Protocol/class."""
    members: list[str] = []
    signatures: dict[str, inspect.Signature] = {}
    seen: set[str] = set()

    for base in protocol.__mro__:
        if base is object:
            continue
        if base.__module__ == "typing" and base.__name__ in {"Protocol", "Generic"}:
            continue
        for attr_name, raw_value in base.__dict__.items():
            if attr_name.startswith("_") or attr_name in _IGNORED_PROTOCOL_ATTRS or attr_name in seen:
                continue
            seen.add(attr_name)
            unwrapped = raw_value.__func__ if isinstance(raw_value, classmethod | staticmethod) else raw_value
            if callable(unwrapped):
                try:
                    signatures[attr_name] = inspect.signature(unwrapped)
                except (TypeError, ValueError):
                    members.append(attr_name)
            else:
                members.append(attr_name)

    try:
        hints = get_type_hints(protocol)
    except Exception:  # noqa: BLE001
        hints = getattr(protocol, "__annotations__", {})

    for attr_name in hints:
        if attr_name.startswith("_") or attr_name in _IGNORED_PROTOCOL_ATTRS or attr_name in seen:
            continue
        seen.add(attr_name)
        members.append(attr_name)

    return members, signatures


def _compare_parameter_names(
    member_name: str,
    required_names: Sequence[str],
    actual_params: list[inspect.Parameter],
) -> list[str]:
    """Verify that every required parameter name is present on the target callable."""
    actual_by_name = {param.name: param for param in actual_params}
    issues: list[str] = []
    for req_name in required_names:
        if req_name not in actual_by_name:
            issues.append(f"{member_name}: missing required parameter '{req_name}'")
    return issues


def _compare_signatures(
    member_name: str,
    expected: inspect.Signature,
    actual: inspect.Signature,
    *,
    actual_is_class_attr: bool,
) -> list[str]:
    """Compare an expected protocol signature against a target callable signature."""
    exp_params = _strip_implicit_receiver(list(expected.parameters.values()), is_class_attr=True)
    act_params = _strip_implicit_receiver(list(actual.parameters.values()), is_class_attr=actual_is_class_attr)

    act_by_name = {p.name: p for p in act_params}
    has_var_pos = any(p.kind is inspect.Parameter.VAR_POSITIONAL for p in act_params)
    has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in act_params)
    exp_names = {p.name for p in exp_params}

    issues: list[str] = []
    pos_index = 0
    act_pos_params = [
        p
        for p in act_params
        if p.kind in {inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD}
    ]

    for exp_p in exp_params:
        if exp_p.kind is inspect.Parameter.VAR_POSITIONAL:
            if not has_var_pos:
                issues.append(f"{member_name}: missing variadic positional parameter '*{exp_p.name}'")
            continue
        if exp_p.kind is inspect.Parameter.VAR_KEYWORD:
            if not has_var_kw:
                issues.append(f"{member_name}: missing variadic keyword parameter '**{exp_p.name}'")
            continue

        if exp_p.kind is inspect.Parameter.POSITIONAL_ONLY:
            if pos_index >= len(act_pos_params) and not has_var_pos:
                issues.append(f"{member_name}: missing positional parameter '{exp_p.name}'")
            pos_index += 1
            continue

        act_p = act_by_name.get(exp_p.name)
        if act_p is None:
            if exp_p.kind is inspect.Parameter.KEYWORD_ONLY and has_var_kw:
                continue
            issues.append(f"{member_name}: missing required parameter '{exp_p.name}'")
            continue

        if exp_p.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD:
            pos_index += 1
            if act_p.kind is inspect.Parameter.KEYWORD_ONLY:
                issues.append(
                    f"{member_name}: parameter '{exp_p.name}' has incompatible kind "
                    f"(expected POSITIONAL_OR_KEYWORD, got KEYWORD_ONLY)"
                )
            elif act_p.kind is inspect.Parameter.POSITIONAL_ONLY:
                issues.append(
                    f"{member_name}: parameter '{exp_p.name}' has incompatible kind "
                    f"(expected POSITIONAL_OR_KEYWORD, got POSITIONAL_ONLY)"
                )
        elif exp_p.kind is inspect.Parameter.KEYWORD_ONLY and act_p.kind is inspect.Parameter.POSITIONAL_ONLY:
            issues.append(
                f"{member_name}: parameter '{exp_p.name}' has incompatible kind "
                f"(expected KEYWORD_ONLY, got POSITIONAL_ONLY)"
            )

    for act_p in act_params:
        if (
            act_p.name not in exp_names
            and act_p.default is inspect.Parameter.empty
            and act_p.kind
            in {
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            }
        ):
            issues.append(f"{member_name}: unexpected required parameter '{act_p.name}'")

    return issues


def _serialize_meta(raw: Any) -> Any:
    """Normalize maturity metadata for deterministic structural fingerprinting."""
    if raw is None:
        return None
    to_dict = getattr(raw, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    if dataclasses.is_dataclass(raw) and not isinstance(raw, type):
        return {f.name: getattr(raw, f.name) for f in dataclasses.fields(raw)}
    return repr(raw)


def _structural_fingerprint(
    target: Any,
    signature_members: Sequence[str],
) -> dict[str, Any]:
    """Extract a deterministic structural representation of a SmartScript class/instance."""
    is_cls = isinstance(target, type)
    sig_map: dict[str, str] = {}
    for member_name in sorted(set(signature_members)):
        attr = getattr(target, member_name, _MISSING)
        if attr is _MISSING:
            sig_map[member_name] = "<missing>"
        elif callable(attr):
            try:
                sig_map[member_name] = str(inspect.signature(attr))
            except (TypeError, ValueError):
                sig_map[member_name] = "<uninspectable>"
        else:
            sig_map[member_name] = f"<non-callable:{type(attr).__name__}>"

    mro_names = [base.__name__ for base in target.__mro__] if is_cls else [type(target).__name__]
    raw_bindings = getattr(target, "bindings", None)
    bindings_repr = dict(raw_bindings) if isinstance(raw_bindings, Mapping) else raw_bindings

    return {
        "target_type": "class" if is_cls else "instance",
        "class_name": target.__name__ if is_cls else type(target).__name__,
        "mro": mro_names,
        "name": getattr(target, "name", None),
        "version": getattr(target, "version", None),
        "ability": getattr(target, "ability", None),
        "extends": getattr(target, "extends", None),
        "uses": list(getattr(target, "uses", ()) or ()),
        "bindings": bindings_repr,
        "maturity_meta": _serialize_meta(getattr(target, "maturity_meta", None)),
        "signatures": sig_map,
    }


def _check_factory_determinism(
    factory_callable: Callable[..., Any],
    factory_args: tuple[Any, ...],
    factory_kwargs: Mapping[str, Any],
    determinism_runs: int,
    signature_members: Sequence[str],
) -> tuple[Any, bool, list[str]]:
    """Invoke factory_callable repeatedly and verify structurally identical outputs."""
    reasons: list[str] = []
    if determinism_runs < 2:
        reasons.append(f"determinism_runs must be >= 2 for verification, got {determinism_runs}")
        try:
            single = factory_callable(*factory_args, **factory_kwargs)
        except Exception as err:  # noqa: BLE001
            reasons.append(f"factory_callable raised {type(err).__name__}: {err}")
            return None, False, reasons
        return single, False, reasons

    outputs: list[Any] = []
    digests: list[str] = []
    fingerprints: list[dict[str, Any]] = []

    for run_idx in range(determinism_runs):
        try:
            out = factory_callable(*factory_args, **factory_kwargs)
        except Exception as err:  # noqa: BLE001
            reasons.append(
                f"factory_callable run {run_idx + 1} raised {type(err).__name__}: {err}"
            )
            return None, False, reasons
        fp = _structural_fingerprint(out, signature_members)
        outputs.append(out)
        fingerprints.append(fp)
        digests.append(sha384_canonical(fp))

    if len(set(digests)) == 1:
        return outputs[0], True, []

    baseline = fingerprints[0]
    divergent_keys = sorted(
        key
        for key in baseline
        if any(fp.get(key) != baseline.get(key) for fp in fingerprints[1:])
    )
    reasons.append(
        "non-deterministic factory output detected across "
        f"{determinism_runs} runs; divergent fields: {', '.join(divergent_keys) or 'unknown'}"
    )
    return outputs[0], False, reasons


def _compute_receipt_sha384(payload: dict[str, Any]) -> str:
    """Compute a deterministic SHA-384 hex digest for receipt fields."""
    digest_hex = sha384_canonical(payload)
    if len(digest_hex) != 96:
        return hashlib.sha384(digest_hex.encode("utf-8")).hexdigest()
    return digest_hex


def verify_factory_protocol_conformance(
    target: Any = None,
    *,
    protocol: type[Any] | None = None,
    required_members: Sequence[str] | None = None,
    required_signatures: Mapping[
        str, inspect.Signature | Callable[..., Any] | Sequence[str]
    ]
    | None = None,
    factory_callable: Callable[..., Any] | None = None,
    factory_args: tuple[Any, ...] = (),
    factory_kwargs: Mapping[str, Any] | None = None,
    determinism_runs: int = 2,
    protocol_name: str | None = None,
) -> ContractConformanceReceipt:
    """Verify runtime protocol conformance and deterministic factory instantiation.

    Fails closed with exact `missing_members`, `signature_mismatches`, and
    `failure_reasons` diagnostics on any contract or determinism violation.
    """
    verified_utc = datetime.now(UTC).isoformat()
    resolved_kwargs = dict(factory_kwargs) if factory_kwargs is not None else {}

    req_members: list[str] = []
    req_sigs: dict[str, inspect.Signature | Callable[..., Any] | Sequence[str]] = {}

    if protocol is not None:
        proto_members, proto_sigs = _extract_protocol_spec(protocol)
        req_members.extend(proto_members)
        req_sigs.update(proto_sigs)
        resolved_protocol_name = protocol_name or protocol.__name__
    elif required_members is None and required_signatures is None:
        req_members.extend(DEFAULT_SMARTSCRIPT_MEMBERS)
        req_sigs.update(DEFAULT_SMARTSCRIPT_SIGNATURES)
        resolved_protocol_name = protocol_name or "SmartScript"
    else:
        resolved_protocol_name = protocol_name or "CustomContract"

    if required_members is not None:
        for member in required_members:
            if member not in req_members:
                req_members.append(member)
    if required_signatures is not None:
        req_sigs.update(required_signatures)

    missing_members: list[str] = []
    signature_mismatches: list[str] = []
    failure_reasons: list[str] = []
    determinism_verified = True

    resolved_target = target
    if factory_callable is not None:
        produced, det_ok, det_reasons = _check_factory_determinism(
            factory_callable=factory_callable,
            factory_args=factory_args,
            factory_kwargs=resolved_kwargs,
            determinism_runs=determinism_runs,
            signature_members=list(req_sigs.keys()),
        )
        determinism_verified = det_ok
        failure_reasons.extend(det_reasons)
        if resolved_target is None:
            resolved_target = produced

    target_name = _target_label(resolved_target)

    if resolved_target is None:
        failure_reasons.append("no target class, instance, or factory output available to verify")
    else:
        target_is_cls = isinstance(resolved_target, type)

        for member_name in req_members:
            if getattr(resolved_target, member_name, _MISSING) is _MISSING:
                missing_members.append(member_name)

        for member_name, spec in req_sigs.items():
            attr = getattr(resolved_target, member_name, _MISSING)
            if attr is _MISSING:
                if member_name not in missing_members:
                    missing_members.append(member_name)
                continue
            if not callable(attr):
                signature_mismatches.append(
                    f"{member_name}: expected callable, got {type(attr).__name__}"
                )
                continue
            try:
                actual_sig = inspect.signature(attr)
            except (TypeError, ValueError) as err:
                signature_mismatches.append(f"{member_name}: uninspectable signature ({err})")
                continue

            if isinstance(spec, inspect.Signature):
                signature_mismatches.extend(
                    _compare_signatures(
                        member_name,
                        spec,
                        actual_sig,
                        actual_is_class_attr=target_is_cls,
                    )
                )
            elif callable(spec):
                try:
                    expected_sig = inspect.signature(spec)
                except (TypeError, ValueError) as err:
                    signature_mismatches.append(
                        f"{member_name}: uninspectable expected signature ({err})"
                    )
                    continue
                signature_mismatches.extend(
                    _compare_signatures(
                        member_name,
                        expected_sig,
                        actual_sig,
                        actual_is_class_attr=target_is_cls,
                    )
                )
            else:
                act_params = _strip_implicit_receiver(
                    list(actual_sig.parameters.values()),
                    is_class_attr=target_is_cls,
                )
                signature_mismatches.extend(
                    _compare_parameter_names(member_name, spec, act_params)
                )

    if missing_members:
        failure_reasons.append(f"missing protocol members: {', '.join(missing_members)}")
    if signature_mismatches:
        failure_reasons.append(f"signature mismatches: {'; '.join(signature_mismatches)}")

    conformant = (
        not missing_members
        and not signature_mismatches
        and determinism_verified
        and not failure_reasons
    )

    digest_payload = {
        "conformant": conformant,
        "target_name": target_name,
        "protocol_name": resolved_protocol_name,
        "missing_members": tuple(missing_members),
        "signature_mismatches": tuple(signature_mismatches),
        "determinism_verified": determinism_verified,
        "failure_reasons": tuple(failure_reasons),
        "verified_utc": verified_utc,
    }
    receipt_sha384 = _compute_receipt_sha384(digest_payload)

    return ContractConformanceReceipt(
        conformant=conformant,
        target_name=target_name,
        protocol_name=resolved_protocol_name,
        missing_members=tuple(missing_members),
        signature_mismatches=tuple(signature_mismatches),
        determinism_verified=determinism_verified,
        failure_reasons=tuple(failure_reasons),
        receipt_sha384=receipt_sha384,
        verified_utc=verified_utc,
    )
