"""Tests for Goose-compatible pack audit formatter and catalog integration (#8277)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

import smartscript_depot.reporting as reporting_pkg
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.feed.catalog_builder_v2 import build_sharded_catalog_v2
from smartscript_depot.reporting import PackAuditSummary, format_goose_pack_audit_report
from smartscript_depot.reporting.pack_audit_formatter import (
    build_pack_audit_summary_from_entry,
    contains_disallowed_noise,
    format_catalog_audit_report,
    sanitize_plain_english,
)

_UUID_SAMPLE = "123e4567-e89b-12d3-a456-426614174000"
_URN_UUID_SAMPLE = "urn:uuid:550e8400-e29b-41d4-a716-446655440000"
_UUID_CHECK_RE = re.compile(
    r"(?:urn:uuid:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
_ETA_SAMPLES = (
    "ETA: 5m",
    "ETA 2h 10m",
    "ETA=12s",
    "ETA: 01:23:45",
    "ETA: TBD",
    "estimated time remaining: 4 minutes",
    "remaining: 90s",
)


def _write_pack(
    packs_dir: Path,
    rel_path: str,
    pack_data: dict[str, Any],
    *,
    with_consent: bool = False,
) -> Path:
    target = packs_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(pack_data, indent=2), encoding="utf-8")
    if with_consent:
        consent_path = target.with_name(f"{target.stem}.consent.json")
        consent_payload = {
            "source_repo_name": "example/source",
            "target_repo": "example/target",
            "pack_sha256": sha256_canonical(pack_data),
        }
        consent_path.write_text(json.dumps(consent_payload, indent=2), encoding="utf-8")
    return target


def _make_sample_catalog(packs_dir: Path) -> None:
    _write_pack(
        packs_dir,
        "library/alpha.smartscript.json",
        {
            "id": "library/alpha",
            "version": "1.0.0",
            "schema_version": "smartscript.v2.1",
            "abilities": ["lint", "test"],
            "summary": "Safe verification pack.",
        },
        with_consent=True,
    )
    _write_pack(
        packs_dir,
        "community/beta.smartscript.json",
        {
            "id": "community/beta",
            "version": "0.9.0",
            "schema_version": "smartscript.v2.1",
            "trust_tier": "community",
            "abilities": ["audit"],
            "deprecation_advisories": ["Use library/alpha instead."],
        },
    )


def test_reporting_package_exports() -> None:
    assert "PackAuditSummary" in reporting_pkg.__all__
    assert "format_goose_pack_audit_report" in reporting_pkg.__all__
    assert reporting_pkg.PackAuditSummary is PackAuditSummary
    assert reporting_pkg.format_goose_pack_audit_report is format_goose_pack_audit_report


@pytest.mark.parametrize("verdict", ["PASS", "WARN", "BLOCK"])
@pytest.mark.parametrize("output_format", ["markdown", "text"])
def test_format_verdicts_and_sections(verdict: str, output_format: str) -> None:
    summary = PackAuditSummary(
        pack_id="library/sample-pack",
        version="1.2.3",
        verdict=verdict,
        summary=f"Verdict explanation for {verdict}.",
        trust_tier="official",
        capabilities=("lint", "verify"),
        provenance_status="verified" if verdict != "BLOCK" else "failed",
        provenance_notes=("Checksum verified against manifest.",),
        consent_verified=True,
        signature_verified=verdict != "BLOCK",
        deprecation_advisories=("Deprecated alias v1 will be removed.",),
        findings=("Minor advisory noted.",) if verdict != "PASS" else (),
        namespace="library",
        audited_utc="1970-01-01T00:00:00Z",
    )
    rendered = format_goose_pack_audit_report(summary, output_format=output_format)

    assert f"[{verdict}]" in rendered
    assert "library/sample-pack" in rendered
    assert "1.2.3" in rendered
    assert f"Verdict explanation for {verdict}." in rendered
    assert "lint" in rendered
    assert "verify" in rendered
    assert "Checksum verified against manifest." in rendered
    assert "Deprecated alias v1 will be removed." in rendered
    if verdict == "PASS":
        assert "No blocking or warning issues found." in rendered
    else:
        assert "Minor advisory noted." in rendered
    assert contains_disallowed_noise(rendered) == ()


def test_invalid_verdict_raises_value_error() -> None:
    with pytest.raises(ValueError, match="verdict"):
        PackAuditSummary(pack_id="library/bad", verdict="UNKNOWN")


def test_invalid_output_format_raises_value_error() -> None:
    summary = PackAuditSummary(pack_id="library/ok", verdict="PASS")
    with pytest.raises(ValueError, match="output_format"):
        format_goose_pack_audit_report(summary, output_format="html")


@pytest.mark.parametrize("eta_text", _ETA_SAMPLES)
def test_eta_noise_stripped_in_default_mode(eta_text: str) -> None:
    summary = PackAuditSummary(
        pack_id="library/eta-pack",
        verdict="WARN",
        summary=f"Audit finished ({eta_text}).",
        capabilities=("scan", f"report {eta_text}"),
        provenance_notes=(f"Verified with {eta_text}",),
        deprecation_advisories=(f"Replace soon {eta_text}",),
        findings=(f"Check pending {eta_text}",),
    )
    rendered = format_goose_pack_audit_report(summary)
    assert contains_disallowed_noise(rendered) == ()
    assert eta_text.lower() not in rendered.lower()


@pytest.mark.parametrize("uuid_text", [_UUID_SAMPLE, _URN_UUID_SAMPLE])
def test_uuid_noise_stripped_in_default_mode(uuid_text: str) -> None:
    summary = PackAuditSummary(
        pack_id=f"library/pack-{uuid_text}",
        verdict="PASS",
        summary=f"Reviewed run {uuid_text}.",
        capabilities=(f"cap-{uuid_text}",),
        provenance_notes=(f"Signed ref {uuid_text}",),
        deprecation_advisories=(f"Legacy ref {uuid_text}",),
        findings=(f"Note {uuid_text}",),
    )
    rendered = format_goose_pack_audit_report(summary)
    assert _UUID_CHECK_RE.search(rendered) is None
    assert contains_disallowed_noise(rendered) == ()


def test_strict_mode_rejects_uuid_and_eta() -> None:
    uuid_summary = PackAuditSummary(
        pack_id="library/strict-uuid",
        verdict="PASS",
        summary=f"Run id {_UUID_SAMPLE} complete.",
    )
    with pytest.raises(ValueError, match="uuid"):
        format_goose_pack_audit_report(uuid_summary, strict=True)

    eta_summary = PackAuditSummary(
        pack_id="library/strict-eta",
        verdict="PASS",
        summary="Progress good, ETA: 5m.",
    )
    with pytest.raises(ValueError, match="eta"):
        format_goose_pack_audit_report(eta_summary, strict=True)


def test_contains_disallowed_noise_and_sanitize_plain_english() -> None:
    noisy = f"Pack verified ({_UUID_SAMPLE}) [ETA: 2m] — clean!"
    assert contains_disallowed_noise(noisy) == ("eta", "uuid")
    cleaned = sanitize_plain_english(noisy)
    assert contains_disallowed_noise(cleaned) == ()
    assert "Pack verified" in cleaned
    assert "clean!" in cleaned
    assert "()" not in cleaned
    assert "[]" not in cleaned


def test_to_dict_json_serializable_and_formatting_deterministic() -> None:
    summary = PackAuditSummary(
        pack_id=f"library/det-{_UUID_SAMPLE}",
        version="2.0.0",
        verdict="WARN",
        summary="Deterministic check, ETA: 3m.",
        capabilities=("lint",),
        provenance_notes=(f"Origin {_URN_UUID_SAMPLE}",),
        consent_verified=True,
        signature_verified=True,
        deprecation_advisories=("Use v3 schema.",),
        findings=("Advisory item.",),
    )
    data = summary.to_dict()
    encoded = json.dumps(data, sort_keys=True)
    assert _UUID_CHECK_RE.search(encoded) is None
    assert contains_disallowed_noise(encoded) == ()

    first = format_goose_pack_audit_report(summary, output_format="markdown")
    second = format_goose_pack_audit_report(summary, output_format="markdown")
    assert first == second

    catalog_first = format_catalog_audit_report([summary])
    catalog_second = format_catalog_audit_report([summary])
    assert catalog_first == catalog_second
    assert contains_disallowed_noise(catalog_first) == ()


def test_build_pack_audit_summary_from_entry_verdicts() -> None:
    passed = build_pack_audit_summary_from_entry(
        {
            "pack_id": "library/pass",
            "version": "1.0.0",
            "trust_tier": "official",
            "capabilities": ["lint"],
        },
        namespace="library",
        consent_verified=True,
        signature_verified=True,
    )
    assert passed.verdict == "PASS"

    warned = build_pack_audit_summary_from_entry(
        {
            "pack_id": "community/warn",
            "version": "0.5.0",
            "trust_tier": "community",
            "capabilities": ["audit"],
        },
        namespace="community",
        consent_verified=False,
    )
    assert warned.verdict == "WARN"

    warned_deprecated = build_pack_audit_summary_from_entry(
        {
            "pack_id": "library/dep",
            "version": "1.0.0",
            "trust_tier": "official",
            "deprecation_advisories": ["Deprecated in favor of v2."],
        },
        namespace="library",
        consent_verified=True,
    )
    assert warned_deprecated.verdict == "WARN"

    blocked_sig = build_pack_audit_summary_from_entry(
        {
            "pack_id": "library/bad-sig",
            "version": "1.0.0",
            "trust_tier": "official",
        },
        namespace="library",
        signature_verified=False,
    )
    assert blocked_sig.verdict == "BLOCK"

    blocked_prov = build_pack_audit_summary_from_entry(
        {
            "pack_id": "library/tampered",
            "version": "1.0.0",
            "trust_tier": "official",
            "provenance_status": "tampered",
        },
        namespace="library",
    )
    assert blocked_prov.verdict == "BLOCK"


def test_catalog_builder_v2_audit_report_integration(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    out_default = tmp_path / "out_default"
    out_report_a = tmp_path / "out_report_a"
    out_report_b = tmp_path / "out_report_b"
    _make_sample_catalog(packs_dir)

    receipt_default = build_sharded_catalog_v2(packs_dir, out_default)
    assert receipt_default.audit_report_path is None
    assert not (out_default / "AUDIT_REPORT.md").exists()

    receipt_a = build_sharded_catalog_v2(packs_dir, out_report_a, emit_audit_report=True)
    receipt_b = build_sharded_catalog_v2(packs_dir, out_report_b, emit_audit_report=True)

    assert receipt_a.audit_report_path == "AUDIT_REPORT.md"
    assert receipt_b.audit_report_path == "AUDIT_REPORT.md"
    assert receipt_a.root_etag == receipt_default.root_etag
    assert receipt_a.shard_etags == receipt_default.shard_etags
    assert receipt_a.root_sha256_canonical == receipt_default.root_sha256_canonical

    assert (out_report_a / "index.v2.json").read_bytes() == (
        out_default / "index.v2.json"
    ).read_bytes()
    for rel_shard in receipt_default.shards_written:
        assert (out_report_a / rel_shard).read_bytes() == (out_default / rel_shard).read_bytes()

    report_bytes_a = (out_report_a / "AUDIT_REPORT.md").read_bytes()
    report_bytes_b = (out_report_b / "AUDIT_REPORT.md").read_bytes()
    assert report_bytes_a == report_bytes_b

    report_text = report_bytes_a.decode("utf-8")
    assert "[PASS]" in report_text
    assert "[WARN]" in report_text
    assert "lint" in report_text
    assert "audit" in report_text
    assert "Provenance" in report_text
    assert "Deprecation" in report_text
    assert contains_disallowed_noise(report_text) == ()
    assert _UUID_CHECK_RE.search(report_text) is None


def test_repo_invariants_guard() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    router_path = repo_root / "src" / "smartscript_depot" / "meta" / "do_router.py"
    assert router_path.is_file()
    router_lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(router_lines) <= 250

    src_root = repo_root / "src" / "smartscript_depot"
    bad_imports: list[str] = []
    for py_file in src_root.rglob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith(("import fractalpus", "from fractalpus")):
                bad_imports.append(f"{py_file.relative_to(repo_root)}: {stripped}")
    assert bad_imports == []
