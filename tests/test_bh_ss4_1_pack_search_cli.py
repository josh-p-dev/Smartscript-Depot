"""Behavioral tests for BH-SS4-1 live pack search and capability discovery CLI."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import search_cli, trust_cli
from smartscript_depot.feed.index_manifest import (
    PACK_SEARCH_SCHEMA_VERSION,
    build_depot_index_manifest,
    discover_pack_catalog,
    search_index_packs,
    serialize_depot_index_manifest,
)
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_key_rotation import (
    load_public_key,
    load_secret_key,
    rotate_signing_epoch,
)
from smartscript_depot.verification.pqc_slh_dsa import (
    compute_public_key_fingerprint_sha384,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BUNDLED_PACKS_DIR = REPO_ROOT / "src" / "smartscript_depot" / "packs"
FIXED_UTC = "2026-06-01T00:00:00Z"
_ETA_RE = re.compile(r"\b(eta|remaining|estimated\s+time)\b", re.IGNORECASE)
_SHA384_HEX_RE = re.compile(r"^[0-9a-f]{96}$")

_UNTRUSTED_KEY_ID = "ss4-untrusted-signer"


@pytest.fixture(scope="module")
def keypairs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, dict[str, Any]]:
    trusted_dir = tmp_path_factory.mktemp("trusted_keys")
    revoked_dir = tmp_path_factory.mktemp("revoked_keys")
    trusted_rec = rotate_signing_epoch(trusted_dir, current_epoch=0)
    revoked_rec = rotate_signing_epoch(revoked_dir, current_epoch=0)
    trusted_pk, trusted_id, _ = load_public_key(Path(str(trusted_rec["public_key_path"])))
    trusted_sk, _, _ = load_secret_key(Path(str(trusted_rec["secret_key_path"])))
    revoked_pk, revoked_id, _ = load_public_key(Path(str(revoked_rec["public_key_path"])))
    revoked_sk, _, _ = load_secret_key(Path(str(revoked_rec["secret_key_path"])))
    return {
        "trusted": {
            "pk": trusted_pk,
            "sk": trusted_sk,
            "key_id": trusted_id,
            "pk_path": Path(str(trusted_rec["public_key_path"])),
        },
        "revoked": {
            "pk": revoked_pk,
            "sk": revoked_sk,
            "key_id": revoked_id,
            "pk_path": Path(str(revoked_rec["public_key_path"])),
        },
    }


def _assert_no_eta(text: str) -> None:
    match = _ETA_RE.search(text)
    assert match is None, f"Unexpected ETA text {match.group(0)!r} in output: {text!r}"


def _write_pack(
    directory: Path,
    filename: str,
    payload: dict[str, Any],
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    path.write_text(json.dumps(payload, sort_keys=True, indent=2), encoding="utf-8")
    return path


def _write_signed_pack(
    directory: Path,
    filename: str,
    payload: dict[str, Any],
    *,
    secret_key: bytes,
    key_id: str,
    tamper_after_sign: bool = False,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    raw_bytes = json.dumps(payload, sort_keys=True, indent=2).encode("utf-8")
    path.write_bytes(raw_bytes)
    envelope = sign_pack_envelope(
        raw_bytes,
        secret_key=secret_key,
        key_id=key_id,
        deterministic=True,
    )
    sidecar = path.with_suffix(path.suffix + ".envelope.json")
    sidecar.write_text(json.dumps(envelope.to_dict(), indent=2), encoding="utf-8")
    if tamper_after_sign:
        tampered = dict(payload)
        tampered["description"] = f"{payload.get('description', '')} tampered"
        path.write_text(json.dumps(tampered, sort_keys=True, indent=2), encoding="utf-8")
    return path


def test_builtin_library_search_plain_and_json_deterministic(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert search_cli.main(["search", "ci-failure-triage", "--json"]) == 0
    first_out = capsys.readouterr().out
    _assert_no_eta(first_out)
    first_data = json.loads(first_out)

    assert search_cli.main(["ci-failure-triage", "--json"]) == 0
    second_out = capsys.readouterr().out
    _assert_no_eta(second_out)
    second_data = json.loads(second_out)

    assert first_out == second_out
    assert first_data["schema_version"] == PACK_SEARCH_SCHEMA_VERSION
    assert first_data["total_scanned"] >= 20
    assert first_data["match_count"] >= 1
    top = first_data["results"][0]
    assert top["pack_id"] == "library/ci-failure-triage"
    assert top["uri"] == "depot://library/ci-failure-triage"
    assert top["rank"] == 1
    assert top["pqc_badge"] == "[PQC:UNSIGNED]"
    assert top["pqc_status"] == "unsigned"
    assert _SHA384_HEX_RE.fullmatch(top["payload_sha384"]) is not None

    assert search_cli.main(["ci", "triage"]) == 0
    plain_out = capsys.readouterr().out
    _assert_no_eta(plain_out)
    assert "depot://library/ci-failure-triage" in plain_out
    assert "[PQC:UNSIGNED]" in plain_out
    assert second_data["results"][0]["uri"] == top["uri"]


def test_search_index_manifest_and_custom_roots(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_dir = tmp_path / "packs"
    _write_pack(
        packs_dir / "ops",
        "log-scrub.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "ops/log-scrub",
            "name": "Log Scrubber",
            "version": "1.2.0",
            "description": "Redacts tokens from CI logs deterministically.",
            "abilities": ["s0_local", "redact"],
            "tags": ["ops", "security", "logs"],
            "effect_row": ["read_only"],
        },
    )
    extra_dir = tmp_path / "extra_ns"
    _write_pack(
        extra_dir,
        "synth-audit.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "custom/synth-audit",
            "name": "Synth Audit",
            "version": "2.0.0",
            "description": "Audits synthetic artifacts for policy compliance.",
            "abilities": ["audit_scan", "s1_gate"],
            "tags": ["compliance", "audit"],
            "effect_row": ["read_only"],
        },
    )

    manifest = build_depot_index_manifest(packs_dir, generated_utc=FIXED_UTC)
    index_path = packs_dir / "depot_index.v1.json"
    index_path.write_bytes(serialize_depot_index_manifest(manifest))

    assert search_cli.main(["--index", str(index_path), "--tag", "security", "--json"]) == 0
    idx_out = capsys.readouterr().out
    _assert_no_eta(idx_out)
    idx_data = json.loads(idx_out)
    assert idx_data["match_count"] == 1
    assert idx_data["results"][0]["pack_id"] == "ops/log-scrub"

    assert (
        search_cli.main(
            [
                "--packs-dir",
                str(packs_dir),
                "--registry-root",
                f"custom={extra_dir}",
                "--capability",
                "audit_scan",
                "--json",
            ]
        )
        == 0
    )
    root_out = capsys.readouterr().out
    _assert_no_eta(root_out)
    root_data = json.loads(root_out)
    assert root_data["total_scanned"] == 2
    assert root_data["match_count"] == 1
    assert root_data["results"][0]["pack_id"] == "custom/synth-audit"
    assert root_data["results"][0]["uri"] == "depot://custom/synth-audit"


def test_pqc_status_badges_verified_unsigned_untrusted_invalid_revoked(
    tmp_path: Path,
    keypairs: dict[str, dict[str, Any]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    trusted_sk: bytes = keypairs["trusted"]["sk"]
    trusted_key_id: str = keypairs["trusted"]["key_id"]
    trusted_pk_path: Path = keypairs["trusted"]["pk_path"]

    revoked_pk: bytes = keypairs["revoked"]["pk"]
    revoked_sk: bytes = keypairs["revoked"]["sk"]
    revoked_key_id: str = keypairs["revoked"]["key_id"]
    revoked_pk_path: Path = keypairs["revoked"]["pk_path"]

    trust_dir = tmp_path / "trust_keys"
    trust_dir.mkdir()
    (trust_dir / "trusted.pk.json").write_bytes(trusted_pk_path.read_bytes())
    (trust_dir / "revoked.pk.json").write_bytes(revoked_pk_path.read_bytes())

    store_path = tmp_path / "trust_store.json"
    revoked_fp = compute_public_key_fingerprint_sha384(revoked_pk)
    assert (
        trust_cli.main(
            [
                "pin",
                "--store",
                str(store_path),
                "--key-id",
                revoked_key_id,
                "--algorithm",
                "slh-dsa-shake-256f",
                "--digest",
                revoked_fp,
                "--epoch",
                "1",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        trust_cli.main(
            [
                "revoke",
                "--store",
                str(store_path),
                "--key-id",
                revoked_key_id,
                "--reason",
                "compromised_key_test",
                "--json",
            ]
        )
        == 0
    )
    capsys.readouterr()

    packs_dir = tmp_path / "pqc_packs"
    base_ns = packs_dir / "demo"
    _write_signed_pack(
        base_ns,
        "alpha-verified.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo/alpha-verified",
            "name": "Alpha Verified",
            "version": "1.0.0",
            "description": "Valid FIPS 205 signed pack.",
            "abilities": ["s0_local"],
            "tags": ["pqc", "demo"],
        },
        secret_key=trusted_sk,
        key_id=trusted_key_id,
    )
    _write_pack(
        base_ns,
        "beta-unsigned.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo/beta-unsigned",
            "name": "Beta Unsigned",
            "version": "1.0.0",
            "description": "Unsigned pack.",
            "abilities": ["s0_local"],
            "tags": ["pqc", "demo"],
        },
    )
    _write_signed_pack(
        base_ns,
        "gamma-untrusted.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo/gamma-untrusted",
            "name": "Gamma Untrusted",
            "version": "1.0.0",
            "description": "Signed with unknown key.",
            "abilities": ["s0_local"],
            "tags": ["pqc", "demo"],
        },
        secret_key=revoked_sk,
        key_id=_UNTRUSTED_KEY_ID,
    )
    _write_signed_pack(
        base_ns,
        "delta-tampered.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo/delta-tampered",
            "name": "Delta Tampered",
            "version": "1.0.0",
            "description": "Original payload before tampering.",
            "abilities": ["s0_local"],
            "tags": ["pqc", "demo"],
        },
        secret_key=trusted_sk,
        key_id=trusted_key_id,
        tamper_after_sign=True,
    )
    _write_signed_pack(
        base_ns,
        "epsilon-revoked.smartscript.json",
        {
            "schema_version": "smartscript.v2.1",
            "id": "demo/epsilon-revoked",
            "name": "Epsilon Revoked",
            "version": "1.0.0",
            "description": "Signed with revoked key.",
            "abilities": ["s0_local"],
            "tags": ["pqc", "demo"],
        },
        secret_key=revoked_sk,
        key_id=revoked_key_id,
    )

    assert (
        search_cli.main(
            [
                "--packs-dir",
                str(packs_dir),
                "--trust-store-dir",
                str(trust_dir),
                "--trust-store",
                str(store_path),
                "--json",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    _assert_no_eta(out)
    payload = json.loads(out)
    assert payload["total_scanned"] == 5
    by_id = {row["pack_id"]: row for row in payload["results"]}
    assert by_id["demo/alpha-verified"]["pqc_status"] == "verified"
    assert by_id["demo/alpha-verified"]["pqc_badge"] == "[PQC:VERIFIED]"
    assert by_id["demo/beta-unsigned"]["pqc_status"] == "unsigned"
    assert by_id["demo/beta-unsigned"]["pqc_badge"] == "[PQC:UNSIGNED]"
    assert by_id["demo/gamma-untrusted"]["pqc_status"] == "untrusted"
    assert by_id["demo/gamma-untrusted"]["pqc_badge"] == "[PQC:UNTRUSTED]"
    assert by_id["demo/delta-tampered"]["pqc_status"] == "invalid"
    assert by_id["demo/delta-tampered"]["pqc_badge"] == "[PQC:INVALID]"
    assert by_id["demo/epsilon-revoked"]["pqc_status"] == "revoked"
    assert by_id["demo/epsilon-revoked"]["pqc_badge"] == "[PQC:REVOKED]"

    # --pqc-only / --verified-only keeps strictly verified packs
    assert (
        search_cli.main(
            [
                "--packs-dir",
                str(packs_dir),
                "--trust-store-dir",
                str(trust_dir),
                "--trust-store",
                str(store_path),
                "--pqc-only",
                "--json",
            ]
        )
        == 0
    )
    pqc_only = json.loads(capsys.readouterr().out)
    assert pqc_only["match_count"] == 1
    assert pqc_only["results"][0]["pack_id"] == "demo/alpha-verified"


def test_empty_query_zero_matches_limit_and_api_helpers(
    capsys: pytest.CaptureFixture[str],
) -> None:
    catalog = discover_pack_catalog(include_defaults=True)
    assert len(catalog) >= 20

    limited = search_index_packs("", packs=catalog, limit=3)
    assert len(limited) == 3
    assert [r.rank for r in limited] == [1, 2, 3]

    # Repeated calls return identical ordering
    repeat = search_index_packs("", packs=catalog, limit=3)
    assert [r.to_dict() for r in limited] == [r.to_dict() for r in repeat]

    assert search_cli.main(["no-such-pack-xyz-999"]) == 0
    zero_plain = capsys.readouterr().out
    _assert_no_eta(zero_plain)
    assert "No matching packs found" in zero_plain

    assert search_cli.main(["--limit", "2", "--json"]) == 0
    limited_json = json.loads(capsys.readouterr().out)
    assert limited_json["match_count"] == 2


def test_fail_closed_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing_index = tmp_path / "does_not_exist.json"
    assert search_cli.main(["--index", str(missing_index), "--json"]) == 1
    err_missing = capsys.readouterr().err
    assert "error" in err_missing.lower()

    bad_index = tmp_path / "bad_index.json"
    bad_index.write_text("{not valid json", encoding="utf-8")
    assert search_cli.main(["--index", str(bad_index)]) == 1
    assert "ERROR" in capsys.readouterr().err

    assert search_cli.main(["--limit", "0"]) == 1
    assert "ERROR" in capsys.readouterr().err

    corrupt_store = tmp_path / "corrupt_store.json"
    corrupt_store.write_text('{"schema_version":"bad"}', encoding="utf-8")
    assert search_cli.main(["--trust-store", str(corrupt_store)]) == 1
    assert "ERROR" in capsys.readouterr().err

    assert search_cli.main(["--registry-root", "missing_equals_sign"]) == 1
    assert "ERROR" in capsys.readouterr().err

    with pytest.raises(ValueError, match="positive integer"):
        search_index_packs("", packs=[], limit=0)
