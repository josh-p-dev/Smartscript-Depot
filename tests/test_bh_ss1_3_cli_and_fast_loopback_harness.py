"""Behavioral tests for human-friendly CLI, PQC-strict verify/install, README currency, and fast loopback teardown."""

from __future__ import annotations

import http.server
import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.cli import _format_human
from smartscript_depot.bridge.cli import main as cli_main
from smartscript_depot.verification.pqc_key_rotation import rotate_signing_epoch, sign_pack_file

REPO_ROOT = Path(__file__).resolve().parents[1]
_FAST_TEARDOWN_BUDGET_S = 2.0
_LOOPBACK_FILES = (
    "test_ss_w23_2_loopback_delta_sync_crucible.py",
    "test_ss_w24_1_loopback_cdn_shard_crucible.py",
    "test_ss_w24_2_disk_mirror_heal_crucible.py",
    "test_ss_w25_1_loopback_airgap_bundle_crucible.py",
    "test_ss_w25_2_loopback_transparency_log_crucible.py",
    "test_ss_w26_2_loopback_federated_trust_crucible.py",
)


def _write_sample_pack(path: Path, pack_id: str = "demo.pqc_sample") -> bytes:
    manifest: dict[str, Any] = {
        "schema_version": "smartscript.v2.1",
        "id": pack_id,
        "name": pack_id.split(".")[-1],
        "version": "0.1.0",
        "effect_row": ["read_only"],
        "steps": [
            {
                "id": "canon",
                "kind": "det",
                "params": {"action": "json_codec", "mode": "canonicalize", "payload": {"ok": True}},
            }
        ],
    }
    raw = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return raw


def _make_signed_fixture(tmp_path: Path) -> tuple[Path, Path, Path]:
    key_dir = tmp_path / "keys"
    rot = rotate_signing_epoch(
        key_dir,
        sk_seed=b"\x12" * 32,
        sk_prf=b"\x34" * 32,
        pk_seed=b"\x56" * 32,
    )
    pack_path = tmp_path / "sample.smartscript.json"
    _write_sample_pack(pack_path)
    env_path = tmp_path / "sample.envelope.json"
    sign_pack_file(
        pack_path,
        secret_key_path=rot["secret_key_path"],
        out_path=env_path,
        deterministic=True,
    )
    return pack_path, env_path, Path(rot["public_key_path"])


def _run_cli(capsys: pytest.CaptureFixture[str], argv: list[str]) -> tuple[int, str, str]:
    rc = cli_main(argv)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_format_human_avoids_raw_nested_repr() -> None:
    sample = {
        "ok": True,
        "pqc": {"alg": "slh-dsa-shake-256f", "digest_alg": "sha384"},
        "items": ["alpha", "beta"],
        "nested_list": [{"name": "step1", "status": "ok"}],
    }
    rendered = _format_human(sample)
    assert "ok: True" in rendered
    assert "alg: slh-dsa-shake-256f" in rendered
    assert "items: alpha, beta" in rendered
    assert "name: step1" in rendered
    assert "{'alg':" not in rendered
    assert "[{'name':" not in rendered


def test_verify_human_and_json_with_pqc_strict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path, env_path, pk_path = _make_signed_fixture(tmp_path)

    # Human output default
    rc_h, out_h, err_h = _run_cli(
        capsys,
        ["verify", str(pack_path), "--envelope", str(env_path), "--public-key", str(pk_path), "--pqc-strict"],
    )
    assert rc_h == 0, err_h
    assert "ok: True" in out_h
    assert "pqc_ok: True" in out_h
    assert "slh-dsa-shake-256f" in out_h

    # Structured JSON output
    rc_j, out_j, err_j = _run_cli(
        capsys,
        [
            "verify",
            str(pack_path),
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--pqc-strict",
            "--json",
        ],
    )
    assert rc_j == 0, err_j
    payload = json.loads(out_j)
    assert payload["ok"] is True
    assert payload["pqc"]["ok"] is True
    assert payload["pqc"]["alg"] == "slh-dsa-shake-256f"
    assert payload["pqc"]["digest_alg"] == "sha384"


def test_verify_pqc_strict_fails_closed_on_missing_or_invalid_inputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path, env_path, pk_path = _make_signed_fixture(tmp_path)

    # Missing envelope
    rc_no_env, out_no_env, _ = _run_cli(capsys, ["verify", str(pack_path), "--pqc-strict", "--json"])
    assert rc_no_env == 1
    assert json.loads(out_no_env)["pqc"]["error"] == "MISSING_PQC_ENVELOPE"

    # Missing public key
    rc_no_pk, out_no_pk, _ = _run_cli(
        capsys,
        ["verify", str(pack_path), "--envelope", str(env_path), "--pqc-strict", "--json"],
    )
    assert rc_no_pk == 1
    assert json.loads(out_no_pk)["pqc"]["error"] == "MISSING_PUBLIC_KEY"

    # Deprecated ed25519 envelope blocked under --pqc-strict
    ed_env = json.loads(env_path.read_text(encoding="utf-8"))
    ed_env["alg"] = "ed25519"
    ed_env_path = tmp_path / "ed25519.envelope.json"
    ed_env_path.write_text(json.dumps(ed_env), encoding="utf-8")
    rc_ed, out_ed, _ = _run_cli(
        capsys,
        ["verify", str(pack_path), "--envelope", str(ed_env_path), "--public-key", str(pk_path), "--pqc-strict", "--json"],
    )
    assert rc_ed == 1
    assert json.loads(out_ed)["pqc"]["error"] == "DEPRECATED_ALG_BLOCKED"

    # Tampered pack payload rejected (valid JSON with 1-byte version mutation)
    tampered_pack = tmp_path / "tampered.smartscript.json"
    tampered_bytes = pack_path.read_bytes().replace(b'"0.1.0"', b'"0.1.1"', 1)
    assert tampered_bytes != pack_path.read_bytes()
    tampered_pack.write_bytes(tampered_bytes)
    rc_t, out_t, _ = _run_cli(
        capsys,
        ["verify", str(tampered_pack), "--envelope", str(env_path), "--public-key", str(pk_path), "--pqc-strict", "--json"],
    )
    assert rc_t == 1
    assert json.loads(out_t)["pqc"]["error"] == "SIGNATURE_INVALID"


def test_install_pqc_strict_fail_closed_and_atomic_install(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path, env_path, pk_path = _make_signed_fixture(tmp_path)
    dest_dir = tmp_path / "installed_packs"

    # Fail closed without envelope: dest remains empty/non-existent
    rc_fail, out_fail, _ = _run_cli(
        capsys,
        ["install", str(pack_path), "--dest", str(dest_dir), "--pqc-strict", "--json"],
    )
    assert rc_fail == 1
    assert json.loads(out_fail)["error"] == "MISSING_PQC_ENVELOPE"
    assert not (dest_dir / pack_path.name).exists()

    # Valid PQC-strict install succeeds atomically
    rc_ok, out_ok, err_ok = _run_cli(
        capsys,
        [
            "install",
            str(pack_path),
            "--dest",
            str(dest_dir),
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--pqc-strict",
            "--json",
        ],
    )
    assert rc_ok == 0, err_ok
    ok_payload = json.loads(out_ok)
    assert ok_payload["ok"] is True
    assert ok_payload["pqc_verified"] is True
    assert ok_payload["pqc_strict"] is True
    installed_file = Path(ok_payload["installed_path"])
    assert installed_file.is_file()
    assert installed_file.read_bytes() == pack_path.read_bytes()

    # Refuse overwrite without --force
    rc_dup, _, err_dup = _run_cli(
        capsys,
        [
            "install",
            str(pack_path),
            "--dest",
            str(dest_dir),
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--pqc-strict",
        ],
    )
    assert rc_dup == 1
    assert "already exists" in err_dup

    # Allow overwrite with --force
    rc_force, out_force, err_force = _run_cli(
        capsys,
        [
            "install",
            str(pack_path),
            "--dest",
            str(dest_dir),
            "--envelope",
            str(env_path),
            "--public-key",
            str(pk_path),
            "--pqc-strict",
            "--force",
        ],
    )
    assert rc_force == 0, err_force
    assert "ok: True" in out_force
    assert "installed_path:" in out_force


def test_readme_currency_v028_plus() -> None:
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "v0.28.0" in readme
    assert "SLH-DSA" in readme
    assert "pqc-strict" in readme
    assert "verify" in readme
    assert "install" in readme
    assert "--json" in readme
    assert "mcp" in readme
    assert "All 10 `v0.4.0` CLI subcommands" not in readme


def test_fast_bounded_loopback_teardown() -> None:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.timeout = 5.0
    server.daemon_threads = True
    thread = threading.Thread(
        target=server.serve_forever,
        kwargs={"poll_interval": 0.05},
        daemon=True,
    )
    thread.start()
    t0 = time.monotonic()
    try:
        server.shutdown()
    finally:
        server.server_close()
        thread.join(timeout=5.0)
    elapsed = time.monotonic() - t0
    assert not thread.is_alive()
    assert elapsed < _FAST_TEARDOWN_BUDGET_S

    tests_dir = REPO_ROOT / "tests"
    for filename in _LOOPBACK_FILES:
        content = (tests_dir / filename).read_text(encoding="utf-8")
        assert "poll_interval" in content, f"Missing poll_interval in {filename}"
        assert "server_close()" in content, f"Missing server_close() in {filename}"
