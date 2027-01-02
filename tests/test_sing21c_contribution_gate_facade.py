"""Behavioral & facade compatibility tests for SING-21C contribution_gate split."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification import (
    _anti_slop_auditor,
    _contribution_cli,
    contribution_gate,
)
from smartscript_depot.verification.contribution_gate import (
    DEFAULT_TARGET_REPO,
    REQUIRED_SCHEMA_VERSION,
    ContributionFinding,
    ContributionGateReport,
    _audit_test_function,
    _build_parser,
    _collect_test_functions,
    _git_diff_files,
    _run_ci_diff,
    audit_test_file_for_anti_slop,
    compute_pack_sha256,
    main,
    scan_bucket_a_hygiene,
    scan_invented_caps,
    verify_contribution,
    verify_provenance_consent,
)

FACADE_MAX_LOC = 700
CLI_MISSING_PACK_EXIT = 2


def _valid_pack_dict() -> dict[str, Any]:
    return {
        "schema_version": REQUIRED_SCHEMA_VERSION,
        "id": "community/facade-check-pack",
        "name": "facade-check-pack",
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
    }


def _valid_consent(pack_sha256: str, source_repo: str = "org/sample") -> dict[str, Any]:
    return {
        "source_repo_name": source_repo,
        "target_repo": DEFAULT_TARGET_REPO,
        "pack_sha256": pack_sha256,
        "consent_phrase": (
            f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo} TO {DEFAULT_TARGET_REPO}"
        ),
    }


def test_facade_line_count_within_ceiling() -> None:
    facade_path = Path(contribution_gate.__file__)
    loc = len(facade_path.read_text(encoding="utf-8").splitlines())
    assert loc <= FACADE_MAX_LOC, (
        f"contribution_gate.py must be <= {FACADE_MAX_LOC} LOC, got {loc}."
    )


def test_facade_reexports_all_symbols_by_identity() -> None:
    assert "ContributionFinding" in contribution_gate.__all__
    assert "ContributionGateReport" in contribution_gate.__all__
    assert "audit_test_file_for_anti_slop" in contribution_gate.__all__
    assert "scan_bucket_a_hygiene" in contribution_gate.__all__
    assert "scan_invented_caps" in contribution_gate.__all__
    assert "verify_contribution" in contribution_gate.__all__
    assert "verify_provenance_consent" in contribution_gate.__all__
    assert "main" in contribution_gate.__all__

    assert ContributionFinding is _anti_slop_auditor.ContributionFinding
    assert audit_test_file_for_anti_slop is _anti_slop_auditor.audit_test_file_for_anti_slop
    assert _audit_test_function is _anti_slop_auditor._audit_test_function
    assert _collect_test_functions is _anti_slop_auditor._collect_test_functions
    assert scan_bucket_a_hygiene is _anti_slop_auditor.scan_bucket_a_hygiene
    assert scan_invented_caps is _anti_slop_auditor.scan_invented_caps

    assert main is _contribution_cli.main
    assert _build_parser is _contribution_cli._build_parser
    assert _git_diff_files is _contribution_cli._git_diff_files
    assert _run_ci_diff is _contribution_cli._run_ci_diff


def test_ast_anti_slop_auditor_real_behavior() -> None:
    good_src = "def test_adds():\n    assert 2 + 3 == 5\n"
    assert audit_test_file_for_anti_slop("good.py", source=good_src) == ()

    stub_src = "def test_stub():\n    pass\n"
    stub_codes = {f.code for f in audit_test_file_for_anti_slop("stub.py", source=stub_src)}
    assert "STUB_TEST" in stub_codes

    taut_src = "def test_taut():\n    assert True\n"
    taut_codes = {f.code for f in audit_test_file_for_anti_slop("taut.py", source=taut_src)}
    assert "TAUTOLOGY_ASSERT" in taut_codes

    mock_src = (
        "from unittest.mock import Mock\n"
        "def test_mock_only():\n"
        "    m = Mock()\n"
        "    m()\n"
        "    m.assert_called_once()\n"
    )
    mock_codes = {f.code for f in audit_test_file_for_anti_slop("mock.py", source=mock_src)}
    assert "MOCK_THEATER" in mock_codes


def test_bucket_a_and_invented_cap_scanners_detect_synthetic_violations() -> None:
    win_drive = "C" + ":" + "\\" + "Users" + "\\" + "alice" + "\\" + "proj"
    posix_home = "/" + "home" + "/" + "bob" + "/" + "code"
    synthetic_secret = "ghp" + "_" + ("A" * 24)

    hygiene_findings = scan_bucket_a_hygiene(
        {"a.py": f"{win_drive}\n{posix_home}\n{synthetic_secret}\n"}
    )
    hygiene_codes = {f.code for f in hygiene_findings}
    assert "HYGIENE_WINDOWS_USERS_PATH" in hygiene_codes
    assert "HYGIENE_POSIX_HOME_PATH" in hygiene_codes
    assert "HYGIENE_SECRET_GHP" in hygiene_codes

    cap_const = "HARD" + "_" + "CAP" + "_" + "JOBS"
    workers_const = "MAX" + "_" + "WORKERS"
    tabs_const = "MAX" + "_" + "TABS"
    clamp_fn = "clamp" + "_pool_" + "concurrency"

    cap_findings = scan_invented_caps(
        {"b.py": f"{cap_const} = 4\n{workers_const} = 8\n{tabs_const} = 2\ndef {clamp_fn}(): pass\n"}
    )
    cap_codes = {f.code for f in cap_findings}
    assert "INVENTED_CAP_HARD_CAP_CONST" in cap_codes
    assert "INVENTED_CAP_MAX_WORKERS_CONST" in cap_codes
    assert "INVENTED_CAP_MAX_TABS_CONST" in cap_codes
    assert "INVENTED_CAP_CLAMP_CONCURRENCY_FN" in cap_codes


def test_verify_contribution_end_to_end_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pack_path = tmp_path / "pack.json"
    pack_path.write_text(json.dumps(_valid_pack_dict()), encoding="utf-8")

    test_path = tmp_path / "test_pack.py"
    test_path.write_text("def test_behavior():\n    assert len([1, 2, 3]) == 3\n", encoding="utf-8")

    pack_sha = compute_pack_sha256(pack_path)
    assert verify_provenance_consent(_valid_consent(pack_sha), expected_pack_sha256=pack_sha) == ()

    consent_path = tmp_path / "consent.json"
    consent_path.write_text(json.dumps(_valid_consent(pack_sha)), encoding="utf-8")

    report = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
    )
    assert isinstance(report, ContributionGateReport)
    assert report.ok is True
    assert report.findings == ()

    rc = main(
        [
            "--pack",
            str(pack_path),
            "--tests",
            str(test_path),
            "--consent",
            str(consent_path),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True

    assert main([]) == CLI_MISSING_PACK_EXIT
