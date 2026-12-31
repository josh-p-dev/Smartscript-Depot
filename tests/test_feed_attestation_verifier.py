from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.bridge.mcp_server import McpServer
from smartscript_depot.core.canonical import sha256_canonical
from smartscript_depot.feed.attestation import (
    ATTESTATION_SCHEMA_VERSION,
    AttestationVerificationReport,
    build_bundle_attestation,
    verify_bundle_attestation,
)

ISSUED_UTC = "2026-01-01T00:00:00Z"
EXPIRES_UTC = "2026-01-02T00:00:00Z"
VALID_NOW_UTC = "2026-01-01T12:00:00Z"
EXPIRED_NOW_UTC = "2026-01-03T00:00:00Z"

SECOND_ISSUED_UTC = "2026-01-02T00:00:00Z"
SECOND_EXPIRES_UTC = "2026-01-03T00:00:00Z"

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
TEST_HMAC_KEY = "unit-test-hmac-key-value"
WRONG_HMAC_KEY = "wrong-unit-test-hmac-key"
SECRET_ENV_NAME = "SMARTSCRIPT_DEPOT_TEST_ATTEST_KEY"
EXPECTED_CHAIN_LENGTH = 2


def _make_manifest() -> dict[str, Any]:
    core: dict[str, Any] = {
        "schema_version": "depot_index.v1",
        "generated_utc": ISSUED_UTC,
        "packs": [
            {"pack_id": "alpha-pack", "sha256": DIGEST_A, "trust_tier": "official"},
            {"pack_id": "beta-pack", "sha256": DIGEST_B, "trust_tier": "official"},
        ],
    }
    core["manifest_sha256"] = sha256_canonical(core)
    return core


def _resign_bundle_digest(bundle: dict[str, Any]) -> None:
    unsigned_core = {
        k: v for k, v in bundle.items() if k not in {"bundle_sha256", "signature"}
    }
    bundle["bundle_sha256"] = sha256_canonical(unsigned_core)


def test_valid_single_entry_unsigned_and_hmac_signed() -> None:
    manifest = _make_manifest()

    unsigned = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )
    assert unsigned["schema_version"] == ATTESTATION_SCHEMA_VERSION

    report = verify_bundle_attestation(
        unsigned,
        manifest=manifest,
        now_utc=VALID_NOW_UTC,
    )
    assert isinstance(report, AttestationVerificationReport)
    assert report.ok is True
    assert report.errors == ()
    assert report.chain_length == 1
    assert report.pack_count == len(manifest["packs"])
    assert report.manifest_sha256 == manifest["manifest_sha256"]

    signed = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
        hmac_key=TEST_HMAC_KEY,
    )
    signed_report = verify_bundle_attestation(
        signed,
        manifest=manifest,
        hmac_key=TEST_HMAC_KEY,
        require_signature=True,
        now_utc=VALID_NOW_UTC,
    )
    assert signed_report.ok is True
    assert signed_report.errors == ()

    unsigned_required = verify_bundle_attestation(
        unsigned,
        manifest=manifest,
        require_signature=True,
        now_utc=VALID_NOW_UTC,
    )
    assert unsigned_required.ok is False
    assert unsigned_required.errors


def test_valid_multi_entry_hash_linked_chain() -> None:
    manifest = _make_manifest()

    first = build_bundle_attestation(
        manifest,
        issuer="issuer-one",
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )
    second = build_bundle_attestation(
        manifest,
        issuer="issuer-two",
        issued_utc=SECOND_ISSUED_UTC,
        expires_utc=SECOND_EXPIRES_UTC,
        previous_attestation=first,
    )

    assert len(second["chain"]) == EXPECTED_CHAIN_LENGTH
    assert second["chain"][0]["prev_digest"] == "0" * 64
    assert second["chain"][1]["prev_digest"] == second["chain"][0]["entry_digest"]

    report = verify_bundle_attestation(
        second,
        manifest=manifest,
        now_utc=VALID_NOW_UTC,
    )
    assert report.ok is True
    assert report.errors == ()
    assert report.chain_length == EXPECTED_CHAIN_LENGTH


def test_rejects_tampered_manifest_and_pack_digests() -> None:
    manifest = _make_manifest()
    base = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )

    bad_manifest_sha = copy.deepcopy(base)
    bad_manifest_sha["manifest_sha256"] = "0" * 64
    self_report = verify_bundle_attestation(bad_manifest_sha, now_utc=VALID_NOW_UTC)
    assert self_report.ok is False
    assert self_report.errors

    _resign_bundle_digest(bad_manifest_sha)
    against_manifest = verify_bundle_attestation(
        bad_manifest_sha,
        manifest=manifest,
        now_utc=VALID_NOW_UTC,
    )
    assert against_manifest.ok is False
    assert against_manifest.errors

    bad_pack_sha = copy.deepcopy(base)
    bad_pack_sha["packs"][0]["sha256"] = "f" * 64
    pack_self_report = verify_bundle_attestation(bad_pack_sha, now_utc=VALID_NOW_UTC)
    assert pack_self_report.ok is False
    assert pack_self_report.errors

    _resign_bundle_digest(bad_pack_sha)
    pack_manifest_report = verify_bundle_attestation(
        bad_pack_sha,
        manifest=manifest,
        now_utc=VALID_NOW_UTC,
    )
    assert pack_manifest_report.ok is False
    assert pack_manifest_report.errors


def test_rejects_broken_or_missing_chain_links() -> None:
    manifest = _make_manifest()
    first = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )
    second = build_bundle_attestation(
        manifest,
        issued_utc=SECOND_ISSUED_UTC,
        expires_utc=SECOND_EXPIRES_UTC,
        previous_attestation=first,
    )

    bad_prev = copy.deepcopy(second)
    bad_prev["chain"][1]["prev_digest"] = "1" * 64
    _resign_bundle_digest(bad_prev)
    assert verify_bundle_attestation(bad_prev, now_utc=VALID_NOW_UTC).ok is False

    bad_entry_digest = copy.deepcopy(second)
    bad_entry_digest["chain"][0]["entry_digest"] = "2" * 64
    _resign_bundle_digest(bad_entry_digest)
    assert verify_bundle_attestation(bad_entry_digest, now_utc=VALID_NOW_UTC).ok is False

    non_contiguous = copy.deepcopy(second)
    non_contiguous["chain"][1]["index"] = 5
    _resign_bundle_digest(non_contiguous)
    assert verify_bundle_attestation(non_contiguous, now_utc=VALID_NOW_UTC).ok is False

    empty_chain = copy.deepcopy(first)
    empty_chain["chain"] = []
    _resign_bundle_digest(empty_chain)
    assert verify_bundle_attestation(empty_chain, now_utc=VALID_NOW_UTC).ok is False


def test_rejects_duplicate_pack_id_and_missing_pack_from_manifest() -> None:
    manifest = _make_manifest()
    base = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )

    dup = copy.deepcopy(base)
    dup["packs"].append(copy.deepcopy(dup["packs"][0]))
    _resign_bundle_digest(dup)
    dup_report = verify_bundle_attestation(
        dup,
        manifest=manifest,
        now_utc=VALID_NOW_UTC,
    )
    assert dup_report.ok is False
    assert dup_report.errors

    missing = copy.deepcopy(base)
    missing["packs"] = [missing["packs"][0]]
    _resign_bundle_digest(missing)
    missing_report = verify_bundle_attestation(
        missing,
        manifest=manifest,
        now_utc=VALID_NOW_UTC,
    )
    assert missing_report.ok is False
    assert missing_report.errors


def test_rejects_expired_and_invalid_time_window() -> None:
    manifest = _make_manifest()
    bundle = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )

    expired_report = verify_bundle_attestation(
        bundle,
        manifest=manifest,
        now_utc=EXPIRED_NOW_UTC,
    )
    assert expired_report.ok is False
    assert expired_report.errors

    with pytest.raises(ValueError, match="expires"):
        build_bundle_attestation(
            manifest,
            issued_utc=EXPIRES_UTC,
            expires_utc=ISSUED_UTC,
        )

    inverted = copy.deepcopy(bundle)
    inverted["issued_utc"] = EXPIRES_UTC
    inverted["expires_utc"] = ISSUED_UTC
    _resign_bundle_digest(inverted)
    inverted_report = verify_bundle_attestation(inverted, now_utc=VALID_NOW_UTC)
    assert inverted_report.ok is False
    assert inverted_report.errors


def test_rejects_invalid_schema_version_and_non_mapping() -> None:
    manifest = _make_manifest()
    bundle = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )

    bad_schema = copy.deepcopy(bundle)
    bad_schema["schema_version"] = "attestation.v999"
    _resign_bundle_digest(bad_schema)
    schema_report = verify_bundle_attestation(bad_schema, now_utc=VALID_NOW_UTC)
    assert schema_report.ok is False
    assert schema_report.errors

    non_mapping_input: Any = ["not", "a", "mapping"]
    non_map_report = verify_bundle_attestation(non_mapping_input, now_utc=VALID_NOW_UTC)
    assert non_map_report.ok is False
    assert non_map_report.errors


def test_rejects_bucket_a_host_path_leak() -> None:
    manifest = _make_manifest()
    bundle = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
    )

    win_parts = ("C:", "Users", "alice", "secret.txt")
    win_leak_path = "\\".join(win_parts)
    leaked_win = copy.deepcopy(bundle)
    leaked_win["chain"][0]["issuer"] = win_leak_path
    _resign_bundle_digest(leaked_win)
    win_report = verify_bundle_attestation(leaked_win, now_utc=VALID_NOW_UTC)
    assert win_report.ok is False
    assert win_report.errors

    posix_parts = ("", "Users", "alice", "secret.txt")
    posix_leak_path = "/".join(posix_parts)
    leaked_posix = copy.deepcopy(bundle)
    leaked_posix["chain"][0]["issuer"] = posix_leak_path
    _resign_bundle_digest(leaked_posix)
    posix_report = verify_bundle_attestation(leaked_posix, now_utc=VALID_NOW_UTC)
    assert posix_report.ok is False
    assert posix_report.errors


def test_cli_attestation_verify(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manifest = _make_manifest()
    signed = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
        hmac_key=TEST_HMAC_KEY,
    )

    manifest_path = tmp_path / "manifest.json"
    bundle_path = tmp_path / "bundle.json"
    tampered_path = tmp_path / "tampered.json"

    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    bundle_path.write_text(json.dumps(signed), encoding="utf-8")

    tampered = copy.deepcopy(signed)
    tampered["manifest_sha256"] = "0" * 64
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

    code_ok = cli_main([
        "attestation",
        "verify",
        str(bundle_path),
        "--manifest",
        str(manifest_path),
        "--now-utc",
        VALID_NOW_UTC,
        "--json",
    ])
    assert code_ok == 0
    payload_ok = json.loads(capsys.readouterr().out)
    assert payload_ok["ok"] is True

    code_tampered = cli_main([
        "attestation",
        "verify",
        str(tampered_path),
        "--now-utc",
        VALID_NOW_UTC,
        "--json",
    ])
    assert code_tampered == 1
    capsys.readouterr()

    code_expired = cli_main([
        "attestation",
        "verify",
        str(bundle_path),
        "--now-utc",
        EXPIRED_NOW_UTC,
        "--json",
    ])
    assert code_expired == 1
    capsys.readouterr()

    monkeypatch.setenv(SECRET_ENV_NAME, TEST_HMAC_KEY)
    code_secret_ok = cli_main([
        "attestation",
        "verify",
        str(bundle_path),
        "--manifest",
        str(manifest_path),
        "--secret-env",
        SECRET_ENV_NAME,
        "--require-signature",
        "--now-utc",
        VALID_NOW_UTC,
        "--json",
    ])
    assert code_secret_ok == 0
    capsys.readouterr()

    monkeypatch.setenv(SECRET_ENV_NAME, WRONG_HMAC_KEY)
    code_secret_wrong = cli_main([
        "attestation",
        "verify",
        str(bundle_path),
        "--secret-env",
        SECRET_ENV_NAME,
        "--require-signature",
        "--now-utc",
        VALID_NOW_UTC,
        "--json",
    ])
    assert code_secret_wrong == 1
    capsys.readouterr()

    monkeypatch.delenv(SECRET_ENV_NAME, raising=False)
    code_secret_unset = cli_main([
        "attestation",
        "verify",
        str(bundle_path),
        "--secret-env",
        SECRET_ENV_NAME,
        "--now-utc",
        VALID_NOW_UTC,
        "--json",
    ])
    assert code_secret_unset == 1
    capsys.readouterr()


def test_mcp_depot_verify_attestation(tmp_path: Path) -> None:
    server = McpServer()

    list_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert list_resp is not None
    tools = list_resp["result"]["tools"]
    tool_entry = next(
        (item for item in tools if item.get("name") == "depot_verify_attestation"),
        None,
    )
    assert tool_entry is not None
    assert tool_entry["annotations"]["readOnlyHint"] is True

    manifest = _make_manifest()
    signed = build_bundle_attestation(
        manifest,
        issued_utc=ISSUED_UTC,
        expires_utc=EXPIRES_UTC,
        hmac_key=TEST_HMAC_KEY,
    )

    inline_resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "depot_verify_attestation",
            "arguments": {
                "attestation": signed,
                "manifest": manifest,
                "hmac_key": TEST_HMAC_KEY,
                "require_signature": True,
                "now_utc": VALID_NOW_UTC,
            },
        },
    })
    assert inline_resp is not None
    inline_text = inline_resp["result"]["content"][0]["text"]
    assert TEST_HMAC_KEY not in inline_text
    inline_data = json.loads(inline_text)
    assert inline_data["ok"] is True

    bundle_path = tmp_path / "attestation.json"
    bundle_path.write_text(json.dumps(signed), encoding="utf-8")
    path_resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "depot_verify_attestation",
            "arguments": {
                "attestation_path": str(bundle_path),
                "hmac_key": TEST_HMAC_KEY,
                "require_signature": True,
                "now_utc": VALID_NOW_UTC,
            },
        },
    })
    assert path_resp is not None
    path_text = path_resp["result"]["content"][0]["text"]
    assert TEST_HMAC_KEY not in path_text
    path_data = json.loads(path_text)
    assert path_data["ok"] is True

    invalid_resp = server.handle_request({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "depot_verify_attestation",
            "arguments": {
                "attestation": signed,
                "hmac_key": WRONG_HMAC_KEY,
                "require_signature": True,
                "now_utc": VALID_NOW_UTC,
            },
        },
    })
    assert invalid_resp is not None
    invalid_text = invalid_resp["result"]["content"][0]["text"]
    assert WRONG_HMAC_KEY not in invalid_text
    invalid_data = json.loads(invalid_text)
    assert invalid_data["ok"] is False
    assert invalid_data["errors"]
