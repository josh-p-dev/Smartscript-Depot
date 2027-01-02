"""Built-in offline composition presets, policies, and receipt helpers.

Pure Python 3.11+ stdlib helper extracted from ``compose_cli.py`` to keep
the CLI module slim and consolidate preset resolution, policy defaults,
report assembly, and atomic adoption-receipt persistence.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import atomic_write_json, sha384_canonical_json
from smartscript_depot.security.capability_policy_engine import (
    CapabilityPolicy,
    CapabilityPolicyRule,
    PolicyAction,
    load_capability_policy,
)

COMPOSE_SCHEMA_VERSION = "depot.bridge.compose.v1"
PRECEDENCE_RULE = "DENY > AUDIT > ALLOW"

DEFAULT_READ_ONLY_POLICY = CapabilityPolicy(
    policy_id="compose-default-read-only",
    rules=(
        CapabilityPolicyRule(
            rule_id="allow-read-only",
            action=PolicyAction.ALLOW,
            capabilities=("read_only",),
            reason="Default composition policy allows read_only effects only.",
        ),
    ),
    default_action=PolicyAction.DENY,
)

# Built-in offline-executable presets mapped strictly to bundled packs in
# src/smartscript_depot/packs/ that resolve and execute with status="ok" offline.
COMPOSE_PRESETS: dict[str, tuple[str, ...]] = {
    "pre-pr": (
        "depot://verify/slice",
        "depot://library/idea-distiller",
    ),
    "release": (
        "depot://meta/smartscript-composer",
        "depot://verify/slice",
        "depot://library/idea-distiller",
    ),
    "audit": (
        "depot://verify/slice",
        "depot://library/living-issue-auditor",
        "depot://library/release-asset-verifier",
    ),
    "hygiene": (
        "depot://library/public-hygiene-scrubber",
        "depot://verify/slice",
    ),
    "triage": (
        "depot://library/ci-failure-triage",
        "depot://library/discussion-triage-and-reply",
    ),
    "living-issue": (
        "depot://library/living-issue-author",
        "depot://library/living-issue-auditor",
        "depot://library/living-issue-memory-sync",
        "depot://library/living-issue-context-packer",
    ),
}

PRESET_OFFLINE_POLICY = CapabilityPolicy(
    policy_id="compose-preset-offline",
    rules=(
        CapabilityPolicyRule(
            rule_id="allow-preset-offline-3gear",
            action=PolicyAction.ALLOW,
            capabilities=("read_only", "s0_local", "s1_gate", "s2_fast", "net"),
            reason=(
                "Built-in offline presets run bundled packs with offline=True "
                "(no outbound network calls); static effect inference marks "
                "inherited 3-gear S1/S2 declarations as 'net'."
            ),
        ),
    ),
    default_action=PolicyAction.DENY,
)

__all__ = [
    "COMPOSE_PRESETS",
    "COMPOSE_SCHEMA_VERSION",
    "DEFAULT_READ_ONLY_POLICY",
    "PRECEDENCE_RULE",
    "PRESET_OFFLINE_POLICY",
    "add_compose_preset_args",
    "build_compose_report",
    "resolve_preset_packs",
    "select_compose_policy",
    "write_adoption_receipt",
]


def resolve_preset_packs(
    preset: str | None,
    packs: Sequence[str] | None,
    *,
    offline: bool,
) -> tuple[Sequence[str] | None, bool, str]:
    """Validate and expand a built-in ``--preset`` into packs, offline flag, and match source."""
    if preset is None:
        return packs, offline, "explicit_pack"
    if preset not in COMPOSE_PRESETS:
        msg = f"Unknown preset {preset!r}; expected one of: {', '.join(sorted(COMPOSE_PRESETS))}"
        raise ValueError(msg)
    if packs:
        return packs, True, "explicit_pack"
    return COMPOSE_PRESETS[preset], True, "preset"


def select_compose_policy(
    policy_path: str | None,
    preset: str | None,
    default_policy: CapabilityPolicy = DEFAULT_READ_ONLY_POLICY,
) -> CapabilityPolicy:
    """Resolve the active capability policy for a composition run."""
    if policy_path is not None:
        return load_capability_policy(policy_path)
    if preset is not None:
        return PRESET_OFFLINE_POLICY
    return default_policy


def build_compose_report(
    *,
    ok: bool,
    mode: str,
    goal: str,
    executed_at_utc: str,
    elapsed_ms: float,
    policy: CapabilityPolicy,
    policy_path: str | None,
    policy_reports: list[dict[str, Any]],
    violations: list[dict[str, Any]],
    plan_digest: str,
    plan_stages: list[dict[str, Any]],
    execution: dict[str, Any] | None,
    receipt_payload: Mapping[str, Any],
    adoption_receipt: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the standardized ``depot.bridge.compose.v1`` report payload."""
    policy_source = str(policy_path) if policy_path else f"builtin:{policy.policy_id}"
    report: dict[str, Any] = {
        "schema_version": COMPOSE_SCHEMA_VERSION,
        "ok": ok,
        "mode": mode,
        "goal": goal,
        "executed_at_utc": executed_at_utc,
        "elapsed_ms": elapsed_ms,
        "policy_gate": {
            "passed": not violations,
            "policy_id": policy.policy_id,
            "policy_source": policy_source,
            "precedence": PRECEDENCE_RULE,
            "pack_verdicts": policy_reports,
            "violations": violations,
        },
        "plan": {"plan_digest_sha384": plan_digest, "stage_count": len(plan_stages), "stages": plan_stages},
        "execution": execution,
        "receipt_digest_sha384": sha384_canonical_json(receipt_payload),
    }
    if adoption_receipt is not None:
        report["adoption_receipt"] = adoption_receipt
    return report


def write_adoption_receipt(path: str | Path, receipt: Mapping[str, Any]) -> Path | None:
    """Atomically write a ``depot.adoption_receipt.v1`` JSON payload with fsync.

    When ``path`` is ``"-"`` (inline flag mode), no file is written and ``None``
    is returned so callers emit ``adoption_receipt`` inline in JSON output.
    """
    if str(path) == "-":
        return None
    return atomic_write_json(Path(path), receipt, indent=2, fsync=True)


def add_compose_preset_args(parser: argparse.ArgumentParser) -> None:
    """Register ``--preset`` and ``--emit-adoption-receipt`` flags on the compose parser."""
    parser.add_argument(
        "--preset",
        choices=sorted(COMPOSE_PRESETS),
        default=None,
        help="Built-in offline preset mapping to bundled depot packs.",
    )
    parser.add_argument(
        "--emit-adoption-receipt",
        nargs="?",
        const="-",
        default=None,
        metavar="PATH",
        help=(
            "Emit the depot.adoption_receipt.v1 JSON telemetry receipt inline in "
            "report output, and atomically write it to PATH when provided (omit PATH "
            "or pass '-' for inline-only output without writing a file)."
        ),
    )
