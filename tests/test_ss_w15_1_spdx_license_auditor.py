"""Behavioral and adversarial tests for the SPDX license auditor (SS-W15-1)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.security.spdx_license_auditor import (
    SPDXAuditReceipt,
    SPDXBinaryExpression,
    SPDXLicenseId,
    SPDXLicensePolicy,
    SPDXPackAuditResult,
    SPDXParseError,
    SPDXWithExpression,
    audit_pack_spdx_licenses,
    parse_spdx_expression,
)
from smartscript_depot.verification.contribution_gate import (
    compute_pack_sha256,
    verify_contribution,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
ROUTER_MAX_LOC = 250
EXPECTED_PAIR_COUNT = 2
EXPECTED_TRIPLE_COUNT = 3


def _valid_pack_dict(
    *,
    pack_id: str = "community/spdx-pack",
    name: str = "spdx-pack",
    license_expr: str | None = "MIT",
    use_metadata_license: bool = False,
) -> dict[str, Any]:
    metadata: dict[str, Any] = {
        "role": "community",
        "description": "Valid 3-gear community pack for SPDX gate tests.",
    }
    pack: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "name": name,
        "version": "0.1.0",
        "ability": "canonical-3gear-execution",
        "extends": None,
        "uses": [],
        "mixins": [],
        "params": {},
        "steps": [
            {
                "id": "s0",
                "kind": "det",
                "ref": "",
                "params": {"action": "extract"},
                "depends_on": [],
                "on_error": "fail",
            },
            {
                "id": "s1",
                "kind": "jev_s1",
                "ref": "",
                "params": {"gate": "alignment"},
                "depends_on": ["s0"],
                "on_error": "fail",
            },
            {
                "id": "s2",
                "kind": "embedded_s2",
                "ref": "",
                "params": {"mode": "reason"},
                "depends_on": ["s1"],
                "on_error": "fail",
            },
        ],
        "metadata": metadata,
        "uri": f"depot://{pack_id}",
    }
    if license_expr is not None:
        if use_metadata_license:
            metadata["license"] = license_expr
        else:
            pack["license"] = license_expr
    return pack


def _write_pack(
    tmp_path: Path,
    data: dict[str, Any],
    filename: str = "spdx_sample.smartscript.json",
) -> Path:
    pack_path = tmp_path / filename
    pack_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return pack_path


def _write_real_test_file(
    tmp_path: Path,
    filename: str = "test_spdx_sample_pack.py",
) -> Path:
    test_path = tmp_path / filename
    test_path.write_text(
        "def test_spdx_sample_pack_behavior() -> None:\n"
        "    stages = ('extract', 'alignment', 'reason')\n"
        "    normalized = tuple(stage.upper() for stage in stages)\n"
        "    assert len(normalized) == 3\n"
        "    assert normalized[0] == 'EXTRACT'\n",
        encoding="utf-8",
    )
    return test_path


def _valid_consent(
    pack_path: Path,
    *,
    source_repo_name: str = "acme/smartscripts",
    target_repo: str = "josh-p-dev/Smartscript-Depot",
) -> dict[str, Any]:
    return {
        "source_repo_name": source_repo_name,
        "target_repo": target_repo,
        "consent_phrase": (
            f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo_name} TO {target_repo}"
        ),
        "pack_sha256": compute_pack_sha256(pack_path),
    }


@pytest.mark.parametrize(
    "expr",
    [
        "MIT",
        "Apache-2.0",
        "MIT OR GPL-3.0-only",
        "GPL-3.0-or-later",
        "GPL-2.0+",
        "LicenseRef-Internal-1",
    ],
)
def test_permissive_expressions_pass_under_allowlist(expr: str) -> None:
    policy = SPDXLicensePolicy(
        allowed_licenses=frozenset(
            {
                "MIT",
                "Apache-2.0",
                "GPL-3.0-or-later",
                "GPL-2.0+",
                "LicenseRef-Internal-1",
            }
        ),
    )
    receipt = audit_pack_spdx_licenses(
        [{"pack_id": "org/ok-pack", "license": expr}],
        policy,
    )
    assert isinstance(receipt, SPDXAuditReceipt)
    assert receipt.compliant is True
    assert receipt.offending_pack_ids == ()
    assert receipt.reasons == ()
    assert len(receipt.findings) == 1
    assert isinstance(receipt.findings[0], SPDXPackAuditResult)
    assert receipt.findings[0].compliant is True
    assert receipt.findings[0].pack_id == "org/ok-pack"


def test_parse_ast_shapes_and_string_rendering() -> None:
    lic = parse_spdx_expression("GPL-2.0+")
    assert isinstance(lic, SPDXLicenseId)
    assert lic.identifier == "GPL-2.0"
    assert lic.or_later is True
    assert str(lic) == "GPL-2.0+"

    with_expr = parse_spdx_expression("Apache-2.0 WITH LLVM-exception")
    assert isinstance(with_expr, SPDXWithExpression)
    assert with_expr.license_expr == SPDXLicenseId("Apache-2.0", or_later=False)
    assert with_expr.exception_id == "LLVM-exception"
    assert str(with_expr) == "Apache-2.0 WITH LLVM-exception"

    bin_expr = parse_spdx_expression("MIT OR Apache-2.0 AND GPL-3.0-only")
    assert isinstance(bin_expr, SPDXBinaryExpression)
    assert bin_expr.operator == "OR"
    assert bin_expr.left == SPDXLicenseId("MIT")
    assert isinstance(bin_expr.right, SPDXBinaryExpression)
    assert bin_expr.right.operator == "AND"
    assert bin_expr.right.left == SPDXLicenseId("Apache-2.0")
    assert bin_expr.right.right == SPDXLicenseId("GPL-3.0-only")


def test_fail_closed_compound_and_explicit_deny_overrides_allow() -> None:
    policy = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT", "Apache-2.0", "AGPL-3.0-only"}),
        denied_licenses=frozenset({"AGPL-3.0-only", "GPL-3.0-only"}),
    )
    packs = [
        {"pack_id": "pack/and-agpl", "license": "MIT AND AGPL-3.0-only"},
        {
            "pack_id": "pack/grouped-gpl",
            "license": "(MIT OR Apache-2.0) AND GPL-3.0-only",
        },
        {"pack_id": "pack/denied-also-allowed", "license": "AGPL-3.0-only"},
    ]
    receipt = audit_pack_spdx_licenses(packs, policy)
    assert receipt.compliant is False
    assert set(receipt.offending_pack_ids) == {
        "pack/and-agpl",
        "pack/grouped-gpl",
        "pack/denied-also-allowed",
    }
    assert len(receipt.findings) == EXPECTED_TRIPLE_COUNT
    assert all(not finding.compliant for finding in receipt.findings)


@pytest.mark.parametrize(
    ("pack_id", "pack_entry"),
    [
        ("pack/missing", {"pack_id": "pack/missing"}),
        ("pack/none", {"pack_id": "pack/none", "license": None}),
        ("pack/empty", {"pack_id": "pack/empty", "license": ""}),
        ("pack/whitespace", {"pack_id": "pack/whitespace", "license": "   \t  "}),
        ("pack/non-str-int", {"pack_id": "pack/non-str-int", "license": 123}),
        ("pack/non-str-list", {"pack_id": "pack/non-str-list", "license": ["MIT"]}),
    ],
)
def test_missing_empty_whitespace_and_non_string_license_fail_closed(
    pack_id: str,
    pack_entry: dict[str, Any],
) -> None:
    policy = SPDXLicensePolicy(allowed_licenses=frozenset({"MIT"}))
    receipt = audit_pack_spdx_licenses([pack_entry], policy)
    assert receipt.compliant is False
    assert receipt.offending_pack_ids == (pack_id,)
    assert len(receipt.findings) == 1
    assert receipt.findings[0].compliant is False
    assert receipt.findings[0].pack_id == pack_id


def test_unreadable_and_invalid_json_pack_files_fail_closed(tmp_path: Path) -> None:
    policy = SPDXLicensePolicy(allowed_licenses=frozenset({"MIT"}))
    missing_file = tmp_path / "does_not_exist.smartscript.json"
    bad_json_file = tmp_path / "corrupt.smartscript.json"
    bad_json_file.write_text("{not valid json", encoding="utf-8")

    receipt = audit_pack_spdx_licenses([missing_file, bad_json_file], policy)
    assert receipt.compliant is False
    assert len(receipt.offending_pack_ids) == EXPECTED_PAIR_COUNT
    assert len(receipt.findings) == EXPECTED_PAIR_COUNT
    assert all(not finding.compliant for finding in receipt.findings)
    assert any("does_not_exist" in pid for pid in receipt.offending_pack_ids)
    assert any("corrupt" in pid for pid in receipt.offending_pack_ids)


@pytest.mark.parametrize(
    "bad_expr",
    [
        "MIT AND",
        "AND MIT",
        "MIT OR",
        "OR MIT",
        "MIT WITH",
        "(MIT",
        "MIT)",
        "()",
        "MIT Apache-2.0",
        "(MIT OR Apache-2.0) WITH LLVM-exception",
        "",
        "   ",
    ],
)
def test_malformed_spdx_syntax_raises_and_fails_closed(bad_expr: str) -> None:
    with pytest.raises(SPDXParseError):
        parse_spdx_expression(bad_expr)

    policy = SPDXLicensePolicy(allowed_licenses=frozenset({"MIT", "Apache-2.0"}))
    receipt = audit_pack_spdx_licenses(
        [{"pack_id": "pack/bad-syntax", "license": bad_expr}],
        policy,
    )
    assert receipt.compliant is False
    assert receipt.offending_pack_ids == ("pack/bad-syntax",)
    assert len(receipt.findings) == 1
    assert receipt.findings[0].compliant is False


def test_unknown_unlisted_license_fails_closed_with_exact_pack_id() -> None:
    policy = SPDXLicensePolicy(allowed_licenses=frozenset({"MIT"}))
    receipt = audit_pack_spdx_licenses(
        [{"pack_id": "pack/unlisted-bsd", "license": "BSD-3-Clause"}],
        policy,
    )
    assert receipt.compliant is False
    assert receipt.offending_pack_ids == ("pack/unlisted-bsd",)
    assert receipt.findings[0].pack_id == "pack/unlisted-bsd"
    assert receipt.findings[0].compliant is False


def test_operator_precedence_and_over_or() -> None:
    policy = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT", "Apache-2.0"}),
        denied_licenses=frozenset({"GPL-3.0-only"}),
    )
    ungrouped = audit_pack_spdx_licenses(
        [{"pack_id": "pack/ungrouped", "license": "MIT OR Apache-2.0 AND GPL-3.0-only"}],
        policy,
    )
    assert ungrouped.compliant is True
    assert ungrouped.offending_pack_ids == ()

    grouped = audit_pack_spdx_licenses(
        [{"pack_id": "pack/grouped", "license": "(MIT OR Apache-2.0) AND GPL-3.0-only"}],
        policy,
    )
    assert grouped.compliant is False
    assert grouped.offending_pack_ids == ("pack/grouped",)


def test_with_exception_clause_evaluation_rules() -> None:
    base_allowed = SPDXLicensePolicy(allowed_licenses=frozenset({"Apache-2.0"}))
    assert (
        audit_pack_spdx_licenses(
            [{"pack_id": "p/base-ok", "license": "Apache-2.0 WITH LLVM-exception"}],
            base_allowed,
        ).compliant
        is True
    )

    full_allowed = SPDXLicensePolicy(
        allowed_licenses=frozenset({"Apache-2.0 WITH LLVM-exception"})
    )
    assert (
        audit_pack_spdx_licenses(
            [{"pack_id": "p/full-ok", "license": "Apache-2.0 WITH LLVM-exception"}],
            full_allowed,
        ).compliant
        is True
    )

    full_denied = SPDXLicensePolicy(
        allowed_licenses=frozenset({"Apache-2.0"}),
        denied_licenses=frozenset({"Apache-2.0 WITH LLVM-exception"}),
    )
    full_denied_receipt = audit_pack_spdx_licenses(
        [{"pack_id": "p/full-denied", "license": "Apache-2.0 WITH LLVM-exception"}],
        full_denied,
    )
    assert full_denied_receipt.compliant is False
    assert full_denied_receipt.offending_pack_ids == ("p/full-denied",)

    base_denied = SPDXLicensePolicy(
        allowed_licenses=frozenset({"Apache-2.0 WITH LLVM-exception"}),
        denied_licenses=frozenset({"Apache-2.0"}),
    )
    base_denied_receipt = audit_pack_spdx_licenses(
        [{"pack_id": "p/base-denied", "license": "Apache-2.0 WITH LLVM-exception"}],
        base_denied,
    )
    assert base_denied_receipt.compliant is False
    assert base_denied_receipt.offending_pack_ids == ("p/base-denied",)


def test_multi_org_policy_evaluation_kwarg_and_per_pack() -> None:
    policy = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT"}),
        denied_licenses=frozenset({"AGPL-3.0-only"}),
        org_allowed_licenses={
            "org-apache": frozenset({"Apache-2.0"}),
        },
        org_denied_licenses={
            "org-strict": frozenset({"MIT"}),
        },
        org_policies={
            "org-gpl": SPDXLicensePolicy(
                allowed_licenses=frozenset({"GPL-3.0-only"}),
            ),
        },
    )

    kwarg_ok = audit_pack_spdx_licenses(
        [{"pack_id": "p/apache", "license": "Apache-2.0"}],
        policy,
        org_id="org-apache",
    )
    assert kwarg_ok.compliant is True
    assert kwarg_ok.org_id == "org-apache"

    kwarg_strict_denied = audit_pack_spdx_licenses(
        [{"pack_id": "p/mit", "license": "MIT"}],
        policy,
        org_id="org-strict",
    )
    assert kwarg_strict_denied.compliant is False
    assert kwarg_strict_denied.offending_pack_ids == ("p/mit",)

    per_pack = audit_pack_spdx_licenses(
        [
            {"pack_id": "p/default", "license": "MIT"},
            {"pack_id": "p/org-apache", "license": "Apache-2.0", "org_id": "org-apache"},
            {
                "pack_id": "p/org-gpl",
                "license": "GPL-3.0-only",
                "metadata": {"org_id": "org-gpl"},
            },
            {"pack_id": "p/org-strict-fail", "license": "MIT", "org_id": "org-strict"},
        ],
        policy,
    )
    assert per_pack.compliant is False
    assert per_pack.offending_pack_ids == ("p/org-strict-fail",)


def test_deterministic_digests_utc_timestamp_and_json_serializable() -> None:
    policy_a = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT", "Apache-2.0", "BSD-3-Clause"}),
        denied_licenses=frozenset({"AGPL-3.0-only", "GPL-3.0-only"}),
    )
    policy_b = SPDXLicensePolicy(
        allowed_licenses=frozenset(["BSD-3-Clause", "MIT", "Apache-2.0"]),
        denied_licenses=frozenset(["GPL-3.0-only", "AGPL-3.0-only"]),
    )
    policy_c = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT"}),
        denied_licenses=frozenset({"AGPL-3.0-only"}),
    )
    assert policy_a.policy_sha384() == policy_b.policy_sha384()
    assert policy_a.policy_sha384() != policy_c.policy_sha384()

    packs = [{"pack_id": "p/one", "license": "MIT"}]
    receipt_1 = audit_pack_spdx_licenses(packs, policy_a)
    receipt_2 = audit_pack_spdx_licenses(packs, policy_b)
    receipt_diff = audit_pack_spdx_licenses(
        [{"pack_id": "p/one", "license": "Apache-2.0"}],
        policy_a,
    )
    assert receipt_1.audit_sha384 == receipt_2.audit_sha384
    assert receipt_1.audit_sha384 != receipt_diff.audit_sha384

    parsed_ts = datetime.fromisoformat(receipt_1.audited_at)
    assert parsed_ts.tzinfo == UTC

    serialized = json.dumps(receipt_1.to_dict())
    roundtrip = json.loads(serialized)
    assert roundtrip["audit_sha384"] == receipt_1.audit_sha384
    assert roundtrip["policy_sha384"] == policy_a.policy_sha384()
    assert json.loads(json.dumps(policy_a.to_dict()))["allowed_licenses"]


def test_pack_input_formats_list_dict_single_and_path(tmp_path: Path) -> None:
    policy = SPDXLicensePolicy(allowed_licenses=frozenset({"MIT", "Apache-2.0"}))

    list_receipt = audit_pack_spdx_licenses(
        [
            {"pack_id": "p/by-pack-id", "license": "MIT"},
            {"id": "p/by-id", "spdx_license": "Apache-2.0"},
            {"name": "p/by-name", "metadata": {"license": "MIT"}},
        ],
        policy,
    )
    assert list_receipt.compliant is True
    assert len(list_receipt.findings) == EXPECTED_TRIPLE_COUNT

    dict_receipt = audit_pack_spdx_licenses(
        {
            "map/one": {"license": "MIT"},
            "map/two": {"metadata": {"spdx_license": "Apache-2.0"}},
        },
        policy,
    )
    assert dict_receipt.compliant is True
    assert len(dict_receipt.findings) == EXPECTED_PAIR_COUNT

    single_receipt = audit_pack_spdx_licenses(
        {"pack_id": "p/single", "license": "MIT"},
        policy,
    )
    assert single_receipt.compliant is True
    assert len(single_receipt.findings) == 1
    assert single_receipt.findings[0].pack_id == "p/single"

    pack_path = _write_pack(
        tmp_path,
        _valid_pack_dict(
            pack_id="community/file-pack",
            license_expr="Apache-2.0",
            use_metadata_license=True,
        ),
    )
    path_receipt = audit_pack_spdx_licenses([pack_path], policy)
    assert path_receipt.compliant is True
    assert path_receipt.findings[0].pack_id == "community/file-pack"


def test_contribution_gate_spdx_integration(tmp_path: Path) -> None:
    policy = SPDXLicensePolicy(
        allowed_licenses=frozenset({"MIT"}),
        denied_licenses=frozenset({"AGPL-3.0-only"}),
    )
    pack_no_lic = _write_pack(
        tmp_path,
        _valid_pack_dict(pack_id="community/no-lic", license_expr=None),
        filename="no_lic.smartscript.json",
    )
    test_file = _write_real_test_file(tmp_path)

    # 1. Backward-compatible no-op when policy is None and not required.
    noop_report = verify_contribution(
        pack_no_lic,
        test_paths=[test_file],
        consent_data=_valid_consent(pack_no_lic),
    )
    assert noop_report.ok is True
    assert not any(f.gate == "spdx_license" for f in noop_report.findings)

    # 2. Fails with MISSING_SPDX_POLICY when require_spdx_license=True and policy is None.
    missing_policy_report = verify_contribution(
        pack_no_lic,
        test_paths=[test_file],
        consent_data=_valid_consent(pack_no_lic),
        require_spdx_license=True,
    )
    assert missing_policy_report.ok is False
    assert any(
        f.gate == "spdx_license"
        and f.severity == "error"
        and f.code == "MISSING_SPDX_POLICY"
        for f in missing_policy_report.findings
    )

    # 3. Passes when pack has compliant SPDX license under policy.
    pack_ok = _write_pack(
        tmp_path,
        _valid_pack_dict(pack_id="community/ok-lic", license_expr="MIT"),
        filename="ok_lic.smartscript.json",
    )
    ok_report = verify_contribution(
        pack_ok,
        test_paths=[test_file],
        consent_data=_valid_consent(pack_ok),
        spdx_license_policy=policy,
    )
    assert ok_report.ok is True
    assert not any(f.gate == "spdx_license" for f in ok_report.findings)

    # 4. Fails closed with gate="spdx_license" error finding on denied/missing license.
    pack_denied = _write_pack(
        tmp_path,
        _valid_pack_dict(pack_id="community/denied-lic", license_expr="AGPL-3.0-only"),
        filename="denied_lic.smartscript.json",
    )
    denied_report = verify_contribution(
        pack_denied,
        test_paths=[test_file],
        consent_data=_valid_consent(pack_denied),
        spdx_license_policy=policy,
    )
    assert denied_report.ok is False
    assert any(
        f.gate == "spdx_license" and f.severity == "error"
        for f in denied_report.findings
    )

    missing_lic_report = verify_contribution(
        pack_no_lic,
        test_paths=[test_file],
        consent_data=_valid_consent(pack_no_lic),
        spdx_license_policy=policy,
    )
    assert missing_lic_report.ok is False
    assert any(
        f.gate == "spdx_license" and f.severity == "error"
        for f in missing_lic_report.findings
    )


def test_repo_invariants_router_ceiling_and_zero_fractalpus_imports() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= ROUTER_MAX_LOC

    pkg_root = REPO_ROOT / "src" / "smartscript_depot"
    forbidden = "fractal" + "pus"
    hits = [
        str(py_file.relative_to(REPO_ROOT))
        for py_file in pkg_root.rglob("*.py")
        if forbidden in py_file.read_text(encoding="utf-8")
        and any(
            line.lstrip().startswith(("import ", "from ")) and forbidden in line
            for line in py_file.read_text(encoding="utf-8").splitlines()
        )
    ]
    assert hits == []
