from __future__ import annotations

import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

from smartscript_depot.feed import (
    DEPOT_INDEX_SCHEMA_VERSION,
    DepotIndexVerificationReport,
    build_depot_index_manifest,
    serialize_depot_index_manifest,
    verify_depot_index_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs"
SCRIPT_PATH = REPO_ROOT / "scripts" / "build_depot_index.py"

FIXED_UTC = "2026-01-01T00:00:00Z"
MIN_BUNDLED_PACK_COUNT = 20
HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")


def test_build_and_verify_bundled_packs() -> None:
    manifest = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)
    assert manifest["schema_version"] == DEPOT_INDEX_SCHEMA_VERSION

    report = verify_depot_index_manifest(manifest, packs_root=PACKS_DIR)
    assert isinstance(report, DepotIndexVerificationReport)
    assert report.ok is True
    assert report.errors == ()
    assert report.pack_count >= MIN_BUNDLED_PACK_COUNT
    assert HEX_64_RE.fullmatch(report.etag) is not None


def test_determinism_identical_bytes_etag_and_manifest_sha256() -> None:
    first = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)
    second = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    first_bytes = serialize_depot_index_manifest(first)
    second_bytes = serialize_depot_index_manifest(second)

    assert first_bytes == second_bytes
    assert first["etag"] == second["etag"]
    assert first["manifest_sha256"] == second["manifest_sha256"]


def test_rejects_tampered_per_pack_sha256_invalid_hex_and_mismatch() -> None:
    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    invalid_hex = copy.deepcopy(base)
    invalid_hex["packs"][0]["sha256"] = "not-valid-hex"
    invalid_report = verify_depot_index_manifest(invalid_hex, packs_root=PACKS_DIR)
    assert invalid_report.ok is False
    assert invalid_report.errors

    mismatched_hex = copy.deepcopy(base)
    original_sha = mismatched_hex["packs"][0]["sha256"]
    replacement_char = "0" if original_sha[0] != "0" else "1"
    mismatched_hex["packs"][0]["sha256"] = replacement_char + original_sha[1:]
    mismatch_report = verify_depot_index_manifest(mismatched_hex, packs_root=PACKS_DIR)
    assert mismatch_report.ok is False
    assert mismatch_report.errors


def test_rejects_tampered_top_level_etag_and_manifest_sha256() -> None:
    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    bad_etag = copy.deepcopy(base)
    bad_etag["etag"] = "0" * 64
    etag_report = verify_depot_index_manifest(bad_etag, packs_root=PACKS_DIR)
    assert etag_report.ok is False
    assert etag_report.errors

    bad_manifest_sha = copy.deepcopy(base)
    bad_manifest_sha["manifest_sha256"] = "f" * 64
    sha_report = verify_depot_index_manifest(bad_manifest_sha, packs_root=PACKS_DIR)
    assert sha_report.ok is False
    assert sha_report.errors


def test_rejects_duplicate_pack_id() -> None:
    manifest = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)
    duplicate_entry = copy.deepcopy(manifest["packs"][0])
    manifest["packs"].append(duplicate_entry)

    report = verify_depot_index_manifest(manifest, packs_root=PACKS_DIR)
    assert report.ok is False
    assert report.errors


def test_rejects_wrong_and_missing_schema_version() -> None:
    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    wrong_schema = copy.deepcopy(base)
    wrong_schema["schema_version"] = "depot_index.v999"
    wrong_report = verify_depot_index_manifest(wrong_schema, packs_root=PACKS_DIR)
    assert wrong_report.ok is False
    assert wrong_report.errors

    missing_schema = copy.deepcopy(base)
    missing_schema.pop("schema_version", None)
    missing_report = verify_depot_index_manifest(missing_schema, packs_root=PACKS_DIR)
    assert missing_report.ok is False
    assert missing_report.errors


def test_rejects_path_traversal_and_absolute_paths() -> None:
    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    traversal = copy.deepcopy(base)
    traversal["packs"][0]["path"] = "../secret.json"
    traversal_report = verify_depot_index_manifest(traversal, packs_root=PACKS_DIR)
    assert traversal_report.ok is False
    assert traversal_report.errors

    abs_path = copy.deepcopy(base)
    abs_path["packs"][0]["path"] = "/abs/path.json"
    abs_report = verify_depot_index_manifest(abs_path, packs_root=PACKS_DIR)
    assert abs_report.ok is False
    assert abs_report.errors


def test_rejects_bucket_a_host_path_leaks() -> None:
    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    win_parts = ("C:", "Users", "alice", "pack.json")
    win_host_path = "\\".join(win_parts)
    win_leak = copy.deepcopy(base)
    win_leak["packs"][0]["path"] = win_host_path
    win_report = verify_depot_index_manifest(win_leak)
    assert win_report.ok is False
    assert win_report.errors

    mac_parts = ("", "Users", "alice", "pack.json")
    mac_host_path = "/".join(mac_parts)
    mac_leak = copy.deepcopy(base)
    mac_leak["packs"][0]["path"] = mac_host_path
    mac_report = verify_depot_index_manifest(mac_leak)
    assert mac_report.ok is False
    assert mac_report.errors


def test_rejects_secret_token_leaks() -> None:
    base = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)

    gh_token = "".join(["ghp", "_", "A" * 24])
    gh_leak = copy.deepcopy(base)
    gh_leak["depot_version"] = gh_token
    gh_report = verify_depot_index_manifest(gh_leak)
    assert gh_report.ok is False
    assert gh_report.errors

    sk_token = "".join(["sk", "-", "B" * 20])
    sk_leak = copy.deepcopy(base)
    sk_leak["depot_version"] = sk_token
    sk_report = verify_depot_index_manifest(sk_leak)
    assert sk_report.ok is False
    assert sk_report.errors


def test_hmac_signing_and_verification() -> None:
    signing_key = "test-depot-index-signing-key"
    wrong_key = "wrong-depot-index-signing-key"

    signed = build_depot_index_manifest(
        PACKS_DIR,
        generated_utc=FIXED_UTC,
        hmac_key=signing_key,
    )
    assert "signature" in signed

    valid_report = verify_depot_index_manifest(
        signed,
        packs_root=PACKS_DIR,
        hmac_key=signing_key,
        require_signature=True,
    )
    assert valid_report.ok is True
    assert valid_report.errors == ()

    tampered = copy.deepcopy(signed)
    tampered["generated_utc"] = "2026-01-02T00:00:00Z"
    tampered_report = verify_depot_index_manifest(
        tampered,
        packs_root=PACKS_DIR,
        hmac_key=signing_key,
        require_signature=True,
    )
    assert tampered_report.ok is False
    assert tampered_report.errors

    wrong_key_report = verify_depot_index_manifest(
        signed,
        packs_root=PACKS_DIR,
        hmac_key=wrong_key,
        require_signature=True,
    )
    assert wrong_key_report.ok is False
    assert wrong_key_report.errors

    unsigned = build_depot_index_manifest(PACKS_DIR, generated_utc=FIXED_UTC)
    missing_sig_report = verify_depot_index_manifest(
        unsigned,
        packs_root=PACKS_DIR,
        hmac_key=signing_key,
        require_signature=True,
    )
    assert missing_sig_report.ok is False
    assert missing_sig_report.errors


def test_cli_build_and_verify_end_to_end(tmp_path: Path) -> None:
    output_path = tmp_path / "depot_index.v1.json"
    checksums_path = tmp_path / "SHA256SUMS.txt"

    build_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--packs-dir",
            str(PACKS_DIR),
            "--output",
            str(output_path),
            "--checksums-output",
            str(checksums_path),
            "--generated-utc",
            FIXED_UTC,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert build_proc.returncode == 0, build_proc.stderr
    assert output_path.is_file()
    assert checksums_path.is_file()

    manifest_bytes = output_path.read_bytes()
    expected_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    checksum_line = checksums_path.read_text(encoding="utf-8").strip()
    assert checksum_line == f"{expected_sha256}  {output_path.name}"

    verify_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--packs-dir",
            str(PACKS_DIR),
            "--verify",
            str(output_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_proc.returncode == 0, verify_proc.stderr

    tampered_data = json.loads(manifest_bytes.decode("utf-8"))
    tampered_data["etag"] = "0" * 64
    output_path.write_text(json.dumps(tampered_data), encoding="utf-8")

    tampered_verify_proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--packs-dir",
            str(PACKS_DIR),
            "--verify",
            str(output_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert tampered_verify_proc.returncode != 0
