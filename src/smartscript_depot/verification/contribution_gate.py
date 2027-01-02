"""Fail-closed contribution anti-slop & provenance gate for SmartScript Depot.

Orchestration facade re-exporting AST anti-slop auditing, Bucket-A/INVENTED_CAP
scanning, and CLI helpers from internal sibling modules. Pure Python 3.11+ stdlib.
"""

from __future__ import annotations

import hashlib
import json
import re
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
from smartscript_depot.verification._anti_slop_auditor import (
    _MOCK_ASSERT_ATTRS,
    _MOCK_ASSERT_METHODS,
    _MOCK_NAMES,
    ContributionFinding,
    _audit_test_function,
    _build_bucket_a_patterns,
    _build_invented_cap_patterns,
    _collect_test_functions,
    _expr_references_mock_attr,
    _is_mock_assert_call,
    _is_stub_stmt,
    _is_tautology_expr,
    _iter_scan_items,
    _node_uses_mock,
    _scan_with_patterns,
    audit_test_file_for_anti_slop,
    scan_bucket_a_hygiene,
    scan_invented_caps,
)
from smartscript_depot.verification._contribution_cli import (
    _PACK_DIR_PREFIXES,
    _build_parser,
    _git_diff_files,
    _run_ci_diff,
    _silent_subprocess_kwargs,
    main,
)
from smartscript_depot.verification.certificate import compute_manifest_sha256
from smartscript_depot.verification.sbom_provenance_verifier import (
    verify_sbom_and_provenance,
)

DEFAULT_TARGET_REPO = "josh-p-dev/Smartscript-Depot"
REQUIRED_SCHEMA_VERSION = "smartscript.v2.1"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

__all__ = [
    "DEFAULT_TARGET_REPO",
    "REQUIRED_SCHEMA_VERSION",
    "_MOCK_ASSERT_ATTRS",
    "_MOCK_ASSERT_METHODS",
    "_MOCK_NAMES",
    "_PACK_DIR_PREFIXES",
    "ContributionFinding",
    "ContributionGateReport",
    "_audit_test_function",
    "_build_bucket_a_patterns",
    "_build_invented_cap_patterns",
    "_build_parser",
    "_collect_test_functions",
    "_expr_references_mock_attr",
    "_git_diff_files",
    "_is_mock_assert_call",
    "_is_stub_stmt",
    "_is_tautology_expr",
    "_iter_scan_items",
    "_node_uses_mock",
    "_run_ci_diff",
    "_scan_with_patterns",
    "_silent_subprocess_kwargs",
    "audit_test_file_for_anti_slop",
    "compute_pack_sha256",
    "main",
    "scan_bucket_a_hygiene",
    "scan_invented_caps",
    "verify_contribution",
    "verify_provenance_consent",
]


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


def compute_pack_sha256(pack: Path | str | bytes | Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for a SmartScript pack."""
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


def _load_consent_mapping(
    consent_data: Mapping[str, Any] | Path | str | None,
) -> tuple[Mapping[str, Any] | None, str, list[ContributionFinding]]:
    """Load and type-check a consent receipt input."""
    if consent_data is None:
        return None, "", [ContributionFinding("provenance_consent", "error", "MISSING_CONSENT", "Provenance consent receipt is required.")]
    if isinstance(consent_data, Mapping):
        return consent_data, "", []
    if isinstance(consent_data, (Path, str)):
        path, path_str = Path(consent_data), str(consent_data)
        if not path.is_file():
            return None, path_str, [ContributionFinding("provenance_consent", "error", "MISSING_CONSENT_FILE", f"Consent file not found: {path_str}", path_str)]
        try:
            parsed = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, path_str, [ContributionFinding("provenance_consent", "error", "INVALID_CONSENT_JSON", f"Consent file is not valid JSON: {exc}", path_str)]
        if not isinstance(parsed, Mapping):
            return None, path_str, [ContributionFinding("provenance_consent", "error", "INVALID_CONSENT_TYPE", "Consent receipt must be a JSON object.", path_str)]
        return parsed, path_str, []
    return None, "", [ContributionFinding("provenance_consent", "error", "INVALID_CONSENT_TYPE", f"Unsupported consent_data type: {type(consent_data).__name__}")]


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
                "provenance_consent",
                "error",
                "MISSING_SOURCE_REPO",
                "source_repo_name must be a non-empty string.",
                path_str,
            )
        )

    target_repo = target_raw.strip() if isinstance(target_raw, str) else ""
    if not target_repo or target_repo != expected_target_repo:
        findings.append(
            ContributionFinding(
                "provenance_consent",
                "error",
                "TARGET_REPO_MISMATCH",
                f"target_repo must match '{expected_target_repo}', got '{target_repo}'.",
                path_str,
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
                "provenance_consent",
                "error",
                "PACK_SHA256_MISMATCH",
                f"pack_sha256 must be lowercase 64-hex matching '{expected_pack_sha256}'.",
                path_str,
            )
        )

    if source_repo and target_repo:
        expected_phrase = (
            f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo} TO {target_repo}"
        )
        if not isinstance(phrase_raw, str) or phrase_raw != expected_phrase:
            findings.append(
                ContributionFinding(
                    "provenance_consent",
                    "error",
                    "CONSENT_PHRASE_MISMATCH",
                    f"consent_phrase must match verbatim: '{expected_phrase}'.",
                    path_str,
                )
            )
    elif not isinstance(phrase_raw, str) or not phrase_raw:
        findings.append(
            ContributionFinding(
                "provenance_consent",
                "error",
                "MISSING_CONSENT_PHRASE",
                "consent_phrase is required.",
                path_str,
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
    """Load pack, compute SHA-256, validate signature, schema, and static checks."""
    path_str = str(pack_path)
    if not pack_path.is_file():
        return "", "", [ContributionFinding("schema_and_static", "error", "MISSING_PACK_FILE", f"Pack file does not exist: {path_str}", path_str)], False, False, None

    raw_bytes = pack_path.read_bytes()
    raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return raw_sha, raw_sha, [ContributionFinding("schema_and_static", "error", "INVALID_PACK_JSON", f"Pack is not valid JSON: {exc}", path_str)], False, False, None

    if not isinstance(parsed, Mapping):
        return raw_sha, raw_sha, [ContributionFinding("schema_and_static", "error", "INVALID_PACK_TYPE", "Pack JSON root must be an object.", path_str)], False, False, None

    canonical_sha = compute_manifest_sha256(parsed)
    findings: list[ContributionFinding] = []
    env_mapping, env_err = _load_envelope_mapping(envelope_data)
    if env_err is not None:
        findings.append(
            ContributionFinding(
                "signature", "error", "MALFORMED_SIGNATURE_FIELD", env_err, path_str
            )
        )
        sig_verified, sig_reason = False, "MALFORMED_SIGNATURE_FIELD"
    else:
        sig_gate = verify_signature_gate(
            parsed,
            raw_bytes=raw_bytes,
            envelope=env_mapping,
            public_key=public_key,
            trusted_keys=trusted_keys,
            require_signature=require_signature,
        )
        sig_verified, sig_reason = sig_gate.signature_verified, sig_gate.reason
        if not sig_gate.ok:
            findings.append(
                ContributionFinding(
                    "signature",
                    "error",
                    sig_gate.reason or "SIGNATURE_VERIFICATION_FAILED",
                    sig_gate.message,
                    path_str,
                )
            )

    schema_ver = parsed.get("schema_version")
    if schema_ver != REQUIRED_SCHEMA_VERSION:
        findings.append(
            ContributionFinding(
                "schema_and_static",
                "error",
                "INVALID_SCHEMA_VERSION",
                f"schema_version must be '{REQUIRED_SCHEMA_VERSION}', got {schema_ver!r}.",
                path_str,
            )
        )

    try:
        manifest = DagManifest.from_dict(dict(parsed))
    except (KeyError, TypeError, ValueError) as exc:
        findings.append(
            ContributionFinding(
                "schema_and_static",
                "error",
                "INVALID_DAG_MANIFEST",
                f"DagManifest.from_dict failed: {exc}",
                path_str,
            )
        )
        return canonical_sha, raw_sha, findings, False, sig_verified, sig_reason

    report = verify_manifest_static(manifest)
    static_policy_ok = report.static_policy_ok
    if not static_policy_ok:
        findings.append(
            ContributionFinding(
                "schema_and_static",
                "error",
                "STATIC_VERIFICATION_FAILED",
                (
                    f"verify_manifest_static failed "
                    f"(effect_ok={report.effect_result.ok}, "
                    f"taint_ok={report.taint_result.ok}, "
                    f"bounds_ok={report.bounds_result.ok})."
                ),
                path_str,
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
                "sbom_provenance",
                "error",
                "MISSING_SBOM_FILE",
                "CycloneDX SBOM is required for supply-chain verification.",
                str(pack),
            )
        )
    if provenance_data is None:
        findings.append(
            ContributionFinding(
                "sbom_provenance",
                "error",
                "MISSING_PROVENANCE_FILE",
                "SLSA provenance statement is required for supply-chain verification.",
                str(pack),
            )
        )
    if findings:
        return findings
    assert sbom_data is not None and provenance_data is not None
    expected_subjects = {pack.name: pack.read_bytes()} if pack.is_file() else None
    sc_report = verify_sbom_and_provenance(
        sbom_data,
        provenance_data,
        artifacts_root=artifacts_root or pack.parent,
        expected_subjects=expected_subjects,
    )
    return [
        ContributionFinding("sbom_provenance", f.severity, f.code, f.message, f.path)
        for f in sc_report.findings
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
        ContributionFinding("sbom_diff", "error", code, msg, sbom_path)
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
        pack_source_dir, pack_archive_path, expected_sha384=expected_archive_sha384
    )
    if verif.ok:
        return []
    arch_str = str(pack_archive_path)
    return [
        ContributionFinding(
            "reproducible_pack",
            "error",
            "ARCHIVE_SHA384_MISMATCH" if "sha384 mismatch" in err.lower() else "NON_REPRODUCIBLE_ARCHIVE",
            err,
            arch_str,
        )
        for err in verif.errors
    ]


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
                "spdx_license",
                "error",
                "MISSING_SPDX_POLICY",
                "SPDX license policy is required for license compliance verification.",
                str(pack),
            )
        ]
    receipt = audit_pack_spdx_licenses([pack], spdx_license_policy, org_id=org_id)
    if receipt.compliant:
        return []
    return [
        ContributionFinding(
            "spdx_license",
            "error",
            "SPDX_LICENSE_NON_COMPLIANT",
            f"{finding.pack_id}: {finding.reason}",
            str(pack),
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
    checked_paths: list[str] = [str(pack), *(str(p) for p in test_paths), *(str(p) for p in extra_files)]
    for opt in (consent_data, sbom_data, provenance_data):
        if isinstance(opt, (Path, str)):
            checked_paths.append(str(opt))

    if not test_paths:
        findings.append(
            ContributionFinding(
                "anti_slop_tests",
                "error",
                "NO_TEST_FILES",
                "At least one real behavioral test file is required.",
                str(pack),
            )
        )
    else:
        for tp in test_paths:
            findings.extend(audit_test_file_for_anti_slop(tp))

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

    hygiene_targets: list[Path | str] = list(scan_targets)
    for opt in (consent_data, sbom_data, provenance_data):
        if isinstance(opt, (Path, str)):
            hygiene_targets.append(opt)
    findings.extend(scan_bucket_a_hygiene(hygiene_targets))

    alternates = (raw_sha,) if raw_sha and raw_sha != canonical_sha else ()
    findings.extend(
        verify_provenance_consent(
            consent_data,
            expected_pack_sha256=canonical_sha,
            expected_target_repo=target_repo,
            alternate_pack_sha256s=alternates,
        )
    )
    findings.extend(
        _check_sbom_and_provenance_gate(
            pack,
            sbom_data=sbom_data,
            provenance_data=provenance_data,
            require_sbom_provenance=require_sbom_provenance,
            artifacts_root=artifacts_root,
        )
    )
    findings.extend(
        _check_sbom_diff_gate(baseline_sbom_data=baseline_sbom_data, sbom_data=sbom_data)
    )
    findings.extend(
        _check_reproducible_pack_gate(
            pack_archive_path=pack_archive_path,
            pack_source_dir=pack_source_dir,
            expected_archive_sha384=expected_archive_sha384,
        )
    )
    findings.extend(
        _check_spdx_license_gate(
            pack,
            spdx_license_policy=spdx_license_policy,
            require_spdx_license=require_spdx_license,
            org_id=org_id,
        )
    )

    return ContributionGateReport(
        ok=len(findings) == 0,
        findings=tuple(findings),
        pack_sha256=canonical_sha,
        checked_files=tuple(checked_paths),
        static_policy_ok=static_policy_ok,
        signature_verified=signature_verified,
        signature_reason=signature_reason,
    )


if __name__ == "__main__":
    raise SystemExit(main())
