from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.verification.contribution_gate import (
    ContributionFinding,
    ContributionGateReport,
    audit_test_file_for_anti_slop,
    compute_pack_sha256,
    main,
    scan_bucket_a_hygiene,
    verify_contribution,
    verify_provenance_consent,
)


def _valid_pack_dict(
    *,
    pack_id: str = "community/sample-pack",
    name: str = "sample-pack",
    schema_version: str = "smartscript.v2.1",
) -> dict[str, Any]:
    return {
        "schema_version": schema_version,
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
        "metadata": {
            "role": "community",
            "description": "Valid 3-gear community pack for contribution gate tests.",
        },
        "uri": f"depot://{pack_id}",
    }


def _write_pack(tmp_path: Path, data: dict[str, Any], filename: str = "sample.smartscript.json") -> Path:
    pack_path = tmp_path / filename
    pack_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return pack_path


def _write_real_test_file(tmp_path: Path, filename: str = "test_sample_pack.py") -> Path:
    test_path = tmp_path / filename
    test_path.write_text(
        "def test_sample_pack_behavior() -> None:\n"
        "    items = ['extract', 'alignment', 'reason']\n"
        "    result = [item.upper() for item in items]\n"
        "    assert len(result) == 3\n"
        "    assert result[0] == 'EXTRACT'\n",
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
        "consent_phrase": f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo_name} TO {target_repo}",
        "pack_sha256": compute_pack_sha256(pack_path),
    }


def test_valid_complete_contribution_passes(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    test_path = _write_real_test_file(tmp_path)
    consent = _valid_consent(pack_path)

    report = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent,
    )

    assert isinstance(report, ContributionGateReport)
    assert report.ok is True
    assert report.findings == ()
    assert report.pack_sha256 == compute_pack_sha256(pack_path)
    payload = report.to_dict()
    assert payload["ok"] is True
    assert payload["findings"] == []


def test_finding_to_dict_round_trip() -> None:
    finding = ContributionFinding(
        gate="anti_slop",
        severity="error",
        code="TDD_THEATER",
        message="Stub test detected.",
        path="tests/test_bad.py",
        line=2,
    )
    assert finding.to_dict() == {
        "gate": "anti_slop",
        "severity": "error",
        "code": "TDD_THEATER",
        "message": "Stub test detected.",
        "path": "tests/test_bad.py",
        "line": 2,
    }


def test_missing_test_files_rejected(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    consent = _valid_consent(pack_path)

    report = verify_contribution(pack_path, test_paths=(), consent_data=consent)

    assert report.ok is False
    assert any(f.severity == "error" for f in report.findings)


@pytest.mark.parametrize(
    ("case_name", "source"),
    [
        ("empty_file", ""),
        ("zero_test_functions", "def helper() -> int:\n    return 42\n"),
        ("pass_only_stub", "def test_stub() -> None:\n    pass\n"),
        ("assert_true", "def test_tautology() -> None:\n    assert True\n"),
        ("assert_one_eq_one", "def test_tautology() -> None:\n    assert 1 == 1\n"),
        ("assert_x_eq_x", "def test_tautology() -> None:\n    x = 5\n    assert x == x\n"),
        (
            "mock_only_theater",
            (
                "from unittest.mock import MagicMock\n\n"
                "def test_mock_only() -> None:\n"
                "    mock_fn = MagicMock()\n"
                "    mock_fn()\n"
                "    mock_fn.assert_called_once()\n"
            ),
        ),
    ],
)
def test_anti_slop_rejects_tdd_theater_cases(tmp_path: Path, case_name: str, source: str) -> None:
    test_path = tmp_path / f"test_{case_name}.py"
    findings = audit_test_file_for_anti_slop(test_path, source=source)

    assert len(findings) >= 1
    assert any(f.severity == "error" for f in findings)


def test_wrong_schema_version_rejected(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict(schema_version="smartscript.v1"))
    test_path = _write_real_test_file(tmp_path)
    consent = _valid_consent(pack_path)

    report = verify_contribution(pack_path, test_paths=[test_path], consent_data=consent)

    assert report.ok is False
    assert any(f.severity == "error" for f in report.findings)


def test_invalid_cyclic_dag_rejected(tmp_path: Path) -> None:
    bad_pack = _valid_pack_dict()
    bad_pack["steps"] = [
        {
            "id": "a",
            "kind": "det",
            "ref": "",
            "params": {},
            "depends_on": ["b"],
            "on_error": "fail",
        },
        {
            "id": "b",
            "kind": "det",
            "ref": "",
            "params": {},
            "depends_on": ["a"],
            "on_error": "fail",
        },
    ]
    pack_path = _write_pack(tmp_path, bad_pack)
    test_path = _write_real_test_file(tmp_path)
    consent = _valid_consent(pack_path)

    report = verify_contribution(pack_path, test_paths=[test_path], consent_data=consent)

    assert report.ok is False
    assert any(f.severity == "error" for f in report.findings)


@pytest.mark.parametrize(
    "snippet",
    [
        "MAX_" + "WORKERS = 4\n",
        "HARD_" + "CAP_TABS = 8\n",
    ],
)
def test_invented_cap_rejected(tmp_path: Path, snippet: str) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    test_path = _write_real_test_file(tmp_path)
    extra_file = tmp_path / "helper.py"
    extra_file.write_text(snippet, encoding="utf-8")
    consent = _valid_consent(pack_path)

    report = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent,
        extra_files=[extra_file],
    )

    assert report.ok is False
    assert any(f.severity == "error" for f in report.findings)


@pytest.mark.parametrize(
    ("label", "content"),
    [
        ("openrouter_key", "key = '" + "sk" + "-or-" + "a" * 24 + "'\n"),
        ("github_token", "tok = '" + "ghp" + "_" + "B" * 24 + "'\n"),
        ("windows_path", "p = r'" + "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "repo'\n"),
        ("posix_home_path", "p = '" + "/" + "home" + "/" + "alice" + "/" + "repo'\n"),
    ],
)
def test_bucket_a_hygiene_rejects_leaks(label: str, content: str) -> None:
    findings = scan_bucket_a_hygiene({f"{label}.py": content})

    assert len(findings) >= 1
    assert any(f.severity == "error" for f in findings)


def test_provenance_consent_missing_rejected(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    findings = verify_provenance_consent(
        None,
        expected_pack_sha256=compute_pack_sha256(pack_path),
    )

    assert len(findings) >= 1
    assert any(f.severity == "error" for f in findings)


def test_provenance_consent_wrong_phrase_case_rejected(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    consent = _valid_consent(pack_path)
    consent["consent_phrase"] = consent["consent_phrase"].lower()

    findings = verify_provenance_consent(
        consent,
        expected_pack_sha256=compute_pack_sha256(pack_path),
    )

    assert len(findings) >= 1
    assert any(f.severity == "error" for f in findings)


def test_provenance_consent_wrong_target_repo_rejected(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    consent = _valid_consent(pack_path, target_repo="other-org/other-repo")

    findings = verify_provenance_consent(
        consent,
        expected_pack_sha256=compute_pack_sha256(pack_path),
    )

    assert len(findings) >= 1
    assert any(f.severity == "error" for f in findings)


def test_provenance_consent_tampered_sha_rejected(tmp_path: Path) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    consent = _valid_consent(pack_path)
    consent["pack_sha256"] = "0" * 64

    findings = verify_provenance_consent(
        consent,
        expected_pack_sha256=compute_pack_sha256(pack_path),
    )

    assert len(findings) >= 1
    assert any(f.severity == "error" for f in findings)


def test_cli_main_valid_contribution_returns_zero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    test_path = _write_real_test_file(tmp_path)
    consent_path = tmp_path / "consent.json"
    consent_path.write_text(json.dumps(_valid_consent(pack_path)), encoding="utf-8")

    exit_code = main(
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

    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["ok"] is True


def test_cli_main_invalid_contribution_returns_nonzero(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_pack(tmp_path, _valid_pack_dict())
    test_path = tmp_path / "test_bad.py"
    test_path.write_text("def test_bad() -> None:\n    pass\n", encoding="utf-8")
    consent_path = tmp_path / "consent.json"
    consent_path.write_text(json.dumps(_valid_consent(pack_path)), encoding="utf-8")

    exit_code = main(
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

    captured = capsys.readouterr()
    assert exit_code != 0
    payload = json.loads(captured.out)
    assert payload["ok"] is False


def test_cli_main_ci_diff_no_community_packs_returns_zero() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    exit_code = main(
        [
            "--ci-diff",
            "--base-ref",
            "HEAD",
            "--repo-root",
            str(repo_root),
        ]
    )
    assert exit_code == 0
