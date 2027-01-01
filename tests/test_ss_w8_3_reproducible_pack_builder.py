"""Behavioral, adversarial, and integration tests for SS-W8-3 (#180)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.packaging import (
    PackBuildError,
    ReproduciblePackReceipt,
    ReproduciblePackVerification,
    SbomDiffReport,
    build_reproducible_pack_tarball,
    diff_cyclonedx_sboms,
    verify_reproducible_pack_tarball,
)
from smartscript_depot.packaging.reproducible_pack_builder import _validate_rel_posix
from smartscript_depot.verification.contribution_gate import (
    DEFAULT_TARGET_REPO,
    compute_pack_sha256,
    verify_contribution,
)
from smartscript_depot.verification.sbom_provenance_verifier import CYCLONEDX_BOM_FORMAT

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha384(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _populate_sample_pack_tree(root: Path) -> None:
    (root / "nested" / "deep").mkdir(parents=True, exist_ok=True)
    (root / "zeta.txt").write_bytes(b"zeta-payload\n")
    (root / "alpha.json").write_bytes(b'{"name": "alpha", "version": "1.0.0"}\n')
    (root / "nested" / "beta.py").write_bytes(b"VALUE = 42\n")
    (root / "nested" / "deep" / "gamma.bin").write_bytes(bytes(range(16)))


def _make_valid_pack_dict() -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2.1",
        "name": "repro-pack-sample",
        "version": "1.0.0",
        "description": "Sample pack for reproducible tarball and SBOM diff integration tests.",
        "nodes": [
            {
                "id": "step_a",
                "gear": "S0",
                "op": "noop",
                "effects": ["pure"],
                "taint_in": [],
                "taint_out": [],
                "max_retries": 0,
                "timeout_ms": 1000,
            }
        ],
        "edges": [],
    }


def _make_valid_consent(pack_path: Path, source_repo: str = "acme/packs") -> dict[str, Any]:
    sha = compute_pack_sha256(pack_path)
    return {
        "source_repo_name": source_repo,
        "target_repo": DEFAULT_TARGET_REPO,
        "pack_sha256": sha,
        "consent_phrase": (
            f"I CONSENT TO SHARE SMARTSCRIPTS FROM {source_repo} TO {DEFAULT_TARGET_REPO}"
        ),
    }


def _make_valid_provenance(pack_name: str, pack_bytes: bytes) -> dict[str, Any]:
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {
                "name": pack_name,
                "digest": {
                    "sha256": _sha256(pack_bytes),
                    "sha384": _sha384(pack_bytes),
                },
            }
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {"buildType": "https://example.invalid/smartscript/v1"},
            "runDetails": {"builder": {"id": "https://example.invalid/builder/v1"}},
        },
    }


def _make_component(
    *,
    name: str,
    version: str = "1.0.0",
    group: str = "smartscript-depot",
    purl: str | None = None,
    payload: bytes = b"component-bytes",
    licenses: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": name,
        "name": name,
        "version": version,
        "hashes": [
            {"alg": "SHA-256", "content": _sha256(payload)},
            {"alg": "SHA-384", "content": _sha384(payload)},
        ],
    }
    if group:
        comp["group"] = group
    if purl is not None:
        comp["purl"] = purl
    if licenses is not None:
        comp["licenses"] = licenses
    return comp


def _make_sbom(components: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "bomFormat": CYCLONEDX_BOM_FORMAT,
        "specVersion": "1.5",
        "version": 1,
        "components": components,
        "dependencies": [],
    }


def _write_behavioral_test(path: Path) -> None:
    path.write_text(
        "def test_pack_behavioral_check():\n"
        "    items = [2, 4, 6]\n"
        "    assert sum(items) == 12\n",
        encoding="utf-8",
    )


def test_reproducible_build_identical_across_mtimes_and_timestamps(tmp_path: Path) -> None:
    src_a = tmp_path / "src_a"
    _populate_sample_pack_tree(src_a)

    # Set distinct initial mtimes across files and directories.
    early_ts = 1_609_459_200
    for item in src_a.rglob("*"):
        os.utime(item, (early_ts, early_ts))

    out_a = tmp_path / "out" / "pack_a.tar.gz"
    receipt_a = build_reproducible_pack_tarball(
        src_a,
        out_a,
        built_at_utc="2026-01-01T00:00:00+00:00",
    )

    # Shift every file and directory mtime forward by ~5 years and rebuild with a different built_at_utc.
    later_ts = 1_781_526_600
    for item in src_a.rglob("*"):
        os.utime(item, (later_ts, later_ts))

    out_b = tmp_path / "out" / "pack_b.tar.gz"
    receipt_b = build_reproducible_pack_tarball(
        src_a,
        out_b,
        built_at_utc="2027-02-02T12:34:56+00:00",
    )

    bytes_a = out_a.read_bytes()
    bytes_b = out_b.read_bytes()

    assert isinstance(receipt_a, ReproduciblePackReceipt)
    assert bytes_a == bytes_b
    assert receipt_a.sha384 == receipt_b.sha384
    assert receipt_a.sha384 == _sha384(bytes_a)
    assert receipt_a.size_bytes == len(bytes_a)
    assert receipt_a.file_count == 4
    assert receipt_a.built_at_utc == "2026-01-01T00:00:00+00:00"
    assert receipt_b.built_at_utc == "2027-02-02T12:34:56+00:00"
    assert receipt_a.manifest_entries == receipt_b.manifest_entries

    receipt_dict = receipt_a.to_dict()
    assert receipt_dict["sha384"] == receipt_a.sha384
    assert receipt_dict["file_count"] == 4
    assert len(receipt_dict["manifest_entries"]) == 4


def test_archive_metadata_and_gzip_header_normalized(tmp_path: Path) -> None:
    src = tmp_path / "pack"
    _populate_sample_pack_tree(src)
    archive_path = tmp_path / "normalized.tar.gz"
    build_reproducible_pack_tarball(src, archive_path)

    raw_gz = archive_path.read_bytes()
    # RFC 1952 gzip header: ID1=0x1f, ID2=0x8b, CM=8, FLG=raw_gz[3], MTIME=raw_gz[4:8].
    assert raw_gz[:2] == b"\x1f\x8b"
    assert raw_gz[3] & 0x08 == 0, "FNAME flag bit 0x08 must not be set"
    assert raw_gz[4:8] == b"\x00\x00\x00\x00", "gzip header MTIME must be 0"

    tar_bytes = gzip.decompress(raw_gz)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        assert names == sorted(names)
        assert names == [
            "alpha.json",
            "nested",
            "nested/beta.py",
            "nested/deep",
            "nested/deep/gamma.bin",
            "zeta.txt",
        ]
        for member in members:
            assert member.mtime == 0
            assert member.uid == 0
            assert member.gid == 0
            assert member.uname == ""
            assert member.gname == ""
            if member.isdir():
                assert member.mode == 0o755
            else:
                assert member.isfile()
                assert member.mode == 0o644


def test_one_byte_modification_breaks_verification_and_sha384(tmp_path: Path) -> None:
    src = tmp_path / "pack"
    _populate_sample_pack_tree(src)
    archive_path = tmp_path / "pack.tar.gz"
    receipt = build_reproducible_pack_tarball(src, archive_path)

    ok_verif = verify_reproducible_pack_tarball(
        src,
        archive_path,
        expected_sha384=receipt.sha384,
    )
    assert isinstance(ok_verif, ReproduciblePackVerification)
    assert ok_verif.ok is True
    assert ok_verif.actual_sha384 == receipt.sha384
    assert ok_verif.rebuilt_sha384 == receipt.sha384
    assert ok_verif.errors == ()
    assert ok_verif.to_dict()["ok"] is True

    # Mutate 1 byte in a source file.
    target = src / "alpha.json"
    orig_bytes = target.read_bytes()
    target.write_bytes(orig_bytes.replace(b"1.0.0", b"1.0.1"))

    tampered_verif = verify_reproducible_pack_tarball(src, archive_path)
    assert tampered_verif.ok is False
    assert tampered_verif.actual_sha384 == receipt.sha384
    assert tampered_verif.rebuilt_sha384 != receipt.sha384
    assert any("not reproducible" in err.lower() for err in tampered_verif.errors)

    # Restore source file, verify expected_sha384 mismatch fails closed.
    target.write_bytes(orig_bytes)
    wrong_sha384 = ("0" if receipt.sha384[0] != "0" else "1") + receipt.sha384[1:]
    mismatch_verif = verify_reproducible_pack_tarball(
        src,
        archive_path,
        expected_sha384=wrong_sha384,
    )
    assert mismatch_verif.ok is False
    assert any("sha384 mismatch" in err.lower() for err in mismatch_verif.errors)

    # Missing archive path also fails closed.
    missing_verif = verify_reproducible_pack_tarball(src, tmp_path / "does_not_exist.tar.gz")
    assert missing_verif.ok is False
    assert any("does not exist" in err.lower() for err in missing_verif.errors)


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "",
        "/etc/passwd",
        "../escape.txt",
        "sub/../../escape.txt",
        "sub/./file.txt",
        "bad\x00name.txt",
        "trailing/",
    ],
)
def test_validate_rel_posix_rejects_traversal_and_unsafe_paths(unsafe_path: str) -> None:
    with pytest.raises(PackBuildError):
        _validate_rel_posix(unsafe_path)


def test_nonexistent_or_non_directory_source_raises_pack_build_error(tmp_path: Path) -> None:
    with pytest.raises(PackBuildError):
        build_reproducible_pack_tarball(tmp_path / "missing_dir", tmp_path / "out.tar.gz")

    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("hello", encoding="utf-8")
    with pytest.raises(PackBuildError):
        build_reproducible_pack_tarball(regular_file, tmp_path / "out2.tar.gz")


def test_symlink_in_source_dir_rejected_with_pack_build_error(tmp_path: Path) -> None:
    src = tmp_path / "pack_with_symlink"
    src.mkdir()
    real_file = src / "real.txt"
    real_file.write_text("content", encoding="utf-8")

    link_path = src / "link.txt"
    try:
        os.symlink(real_file, link_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation blocked by OS privileges: {exc}")

    with pytest.raises(PackBuildError, match="Symlinks are not permitted"):
        build_reproducible_pack_tarball(src, tmp_path / "symlink_pack.tar.gz")


def test_diff_cyclonedx_sboms_identical_and_file_loading(tmp_path: Path) -> None:
    comp_a = _make_component(
        name="smartscript-depot-core",
        version="0.13.0",
        group="smartscript-depot",
        purl="pkg:smartscript/smartscript-depot-core@0.13.0",
        licenses=[{"license": {"id": "LicenseRef-MITNC-1.0"}}],
    )
    sbom = _make_sbom([comp_a])

    old_file = tmp_path / "old_sbom.json"
    new_file = tmp_path / "new_sbom.json"
    old_file.write_text(json.dumps(sbom), encoding="utf-8")
    new_file.write_text(json.dumps(sbom), encoding="utf-8")

    report = diff_cyclonedx_sboms(old_file, new_file)
    assert isinstance(report, SbomDiffReport)
    assert report.ok is True
    assert report.added == ()
    assert report.removed == ()
    assert report.changed == ()
    assert report.unexpected_third_party == ()
    assert report.findings == ()
    assert report.to_dict()["ok"] is True


def test_diff_cyclonedx_sboms_added_first_party_vs_third_party() -> None:
    base_comp = _make_component(
        name="smartscript-depot-core",
        version="0.13.0",
        group="smartscript-depot",
        purl="pkg:smartscript/smartscript-depot-core@0.13.0",
    )
    first_party_add = _make_component(
        name="smartscript_depot_helper",
        version="0.1.0",
        group="smartscript_depot",
        purl="pkg:smartscript/smartscript_depot_helper@0.1.0",
    )
    third_party_add = _make_component(
        name="requests",
        version="2.32.3",
        group="",
        purl="pkg:pypi/requests@2.32.3",
    )

    old_sbom = _make_sbom([base_comp])

    # Adding a first-party component keeps ok=True.
    first_party_report = diff_cyclonedx_sboms(
        old_sbom,
        _make_sbom([base_comp, first_party_add]),
    )
    assert first_party_report.ok is True
    assert len(first_party_report.added) == 1
    assert first_party_report.added[0].is_third_party is False
    assert first_party_report.added[0].risk_flag is None
    assert first_party_report.unexpected_third_party == ()

    # Adding a third-party dependency fails closed and populates unexpected_third_party.
    third_party_report = diff_cyclonedx_sboms(
        old_sbom,
        _make_sbom([base_comp, first_party_add, third_party_add]),
    )
    assert third_party_report.ok is False
    assert third_party_report.unexpected_third_party == ("pkg:pypi/requests@2.32.3",)
    added_by_id = {c.identity: c for c in third_party_report.added}
    req_change = added_by_id["pkg:pypi/requests@2.32.3"]
    assert req_change.change_type == "added"
    assert req_change.is_third_party is True
    assert req_change.risk_flag == "unexpected_third_party"
    assert any("requests" in finding for finding in third_party_report.findings)


def test_diff_cyclonedx_sboms_removed_and_changed_fields() -> None:
    kept_old = _make_component(
        name="smartscript-depot-kernel",
        version="1.0.0",
        group="smartscript-depot",
        purl="pkg:smartscript/smartscript-depot-kernel@1.0.0",
        payload=b"v1-kernel",
        licenses=[{"license": {"id": "MIT"}}],
    )
    kept_new = _make_component(
        name="smartscript-depot-kernel",
        version="1.1.0",
        group="smartscript-depot",
        purl="pkg:smartscript/smartscript-depot-kernel@1.0.0",
        payload=b"v2-kernel",
        licenses=[{"expression": "Apache-2.0"}],
    )
    removed_comp = _make_component(
        name="legacy-module",
        version="0.9.0",
        group="smartscript-depot",
        purl="pkg:smartscript/legacy-module@0.9.0",
    )

    report = diff_cyclonedx_sboms(
        _make_sbom([kept_old, removed_comp]),
        _make_sbom([kept_new]),
    )
    assert report.ok is True
    assert len(report.removed) == 1
    assert report.removed[0].identity == "pkg:smartscript/legacy-module@0.9.0"
    assert report.removed[0].change_type == "removed"
    assert report.removed[0].old_version == "0.9.0"
    assert report.removed[0].new_version is None

    assert len(report.changed) == 1
    drift = report.changed[0]
    assert drift.change_type == "changed"
    assert drift.old_version == "1.0.0"
    assert drift.new_version == "1.1.0"
    assert set(drift.changed_fields) == {"version", "hashes", "licenses"}


def test_diff_cyclonedx_sboms_missing_file_fails_closed(tmp_path: Path) -> None:
    valid = _make_sbom([])
    report = diff_cyclonedx_sboms(tmp_path / "missing.json", valid)
    assert report.ok is False
    assert any("not found" in f.lower() for f in report.findings)


def test_do_router_loc_ceiling_under_250() -> None:
    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    lines = router_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= 250, f"do_router.py exceeded 250 LOC ceiling: {len(lines)}"


def test_verify_contribution_integration_reproducible_pack_and_sbom_diff(
    tmp_path: Path,
) -> None:
    pack_path = tmp_path / "pack.json"
    pack_bytes = json.dumps(_make_valid_pack_dict(), indent=2).encode("utf-8")
    pack_path.write_bytes(pack_bytes)

    test_path = tmp_path / "test_pack_behavior.py"
    _write_behavioral_test(test_path)

    consent_path = tmp_path / "pack.consent.json"
    consent_path.write_text(
        json.dumps(_make_valid_consent(pack_path), indent=2),
        encoding="utf-8",
    )

    pack_src = tmp_path / "pack_bundle_src"
    _populate_sample_pack_tree(pack_src)
    archive_path = tmp_path / "pack_bundle.tar.gz"
    receipt = build_reproducible_pack_tarball(pack_src, archive_path)

    # First-party helper file stored alongside pack.json for SBOM artifact digest checks.
    helper_path = tmp_path / "helper.py"
    helper_bytes = b"def helper():\n    return 1\n"
    helper_path.write_bytes(helper_bytes)

    pack_comp = _make_component(
        name=pack_path.name,
        version="1.0.0",
        group="smartscript-depot",
        purl=f"pkg:smartscript/{pack_path.name}@1.0.0",
        payload=pack_bytes,
    )
    helper_comp = _make_component(
        name=helper_path.name,
        version="1.0.0",
        group="smartscript-depot",
        purl=f"pkg:smartscript/{helper_path.name}@1.0.0",
        payload=helper_bytes,
    )

    baseline_sbom = _make_sbom([pack_comp])
    target_sbom_ok = _make_sbom([pack_comp, helper_comp])
    prov_data = _make_valid_provenance(pack_path.name, pack_bytes)

    # Passing end-to-end integration: valid pack, consent, provenance, first-party SBOM diff, and tarball.
    pass_report = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        sbom_data=target_sbom_ok,
        provenance_data=prov_data,
        require_sbom_provenance=True,
        baseline_sbom_data=baseline_sbom,
        pack_archive_path=archive_path,
        pack_source_dir=pack_src,
        expected_archive_sha384=receipt.sha384,
    )
    assert pass_report.ok is True
    assert pass_report.findings == ()

    # Fail-closed: wrong expected_archive_sha384 triggers ARCHIVE_SHA384_MISMATCH.
    bad_sha = ("a" if receipt.sha384[0] != "a" else "b") + receipt.sha384[1:]
    sha_fail = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        pack_archive_path=archive_path,
        pack_source_dir=pack_src,
        expected_archive_sha384=bad_sha,
    )
    assert sha_fail.ok is False
    assert any(
        f.gate == "reproducible_pack" and f.code == "ARCHIVE_SHA384_MISMATCH"
        for f in sha_fail.findings
    )

    # Fail-closed: 1-byte source drift triggers NON_REPRODUCIBLE_ARCHIVE.
    alpha_file = pack_src / "alpha.json"
    orig_alpha = alpha_file.read_bytes()
    alpha_file.write_bytes(orig_alpha + b" ")
    repro_fail = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        pack_archive_path=archive_path,
        pack_source_dir=pack_src,
    )
    alpha_file.write_bytes(orig_alpha)
    assert repro_fail.ok is False
    assert any(
        f.gate == "reproducible_pack" and f.code == "NON_REPRODUCIBLE_ARCHIVE"
        for f in repro_fail.findings
    )

    # Fail-closed: introducing an unexpected third-party dep fails gate="sbom_diff".
    third_party_comp = _make_component(
        name="urllib3",
        version="2.2.0",
        group="",
        purl="pkg:pypi/urllib3@2.2.0",
        payload=b"urllib3-stub",
    )
    target_sbom_bad = _make_sbom([pack_comp, third_party_comp])
    sbom_diff_fail = verify_contribution(
        pack_path,
        test_paths=[test_path],
        consent_data=consent_path,
        sbom_data=target_sbom_bad,
        provenance_data=prov_data,
        baseline_sbom_data=baseline_sbom,
    )
    assert sbom_diff_fail.ok is False
    assert any(
        f.gate == "sbom_diff" and f.code == "UNEXPECTED_THIRD_PARTY_DEPENDENCY"
        for f in sbom_diff_fail.findings
    )
