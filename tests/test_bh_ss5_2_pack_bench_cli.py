"""Behavioral tests for BH-SS5-2 live pack cold/warm/PQC latency profiler CLI."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import bench_cli, trust_cli
from smartscript_depot.verification.pqc_key_rotation import (
    load_public_key,
    rotate_signing_epoch,
    sign_pack_file,
)

_ETA_FORBIDDEN_RE = re.compile(r"\b(?:eta|remaining|estimated\s+time)\b", re.IGNORECASE)
_REQUIRED_PHASES = ("cold_load", "warm_load", "pqc_verify", "dry_run_plan")
_REQUIRED_STAT_KEYS = ("min_ms", "p50_ms", "p95_ms", "max_ms", "mean_ms", "samples")


def _assert_no_eta(text: str) -> None:
    match = _ETA_FORBIDDEN_RE.search(text)
    assert match is None, f"Forbidden ETA-like text found: {match.group(0)!r} in:\n{text}"


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return path


def _sample_manifest() -> dict[str, Any]:
    return {
        "schema_version": "smartscript.v2",
        "id": "demo/bench-sample",
        "uri": "depot://demo/bench-sample",
        "name": "Bench Sample",
        "version": "1.0.0",
        "description": "Sample pack for cold/warm/PQC/dry-run latency profiling.",
        "abilities": ["s0_local"],
        "effect_row": ["read_only"],
        "steps": [
            {"id": "step_a", "kind": "det", "ref": "s0:read", "depends_on": [], "params": {}},
            {"id": "step_b", "kind": "det", "ref": "s0:format", "depends_on": ["step_a"], "params": {}},
        ],
    }


def _create_rotated_trust_store(store_dir: Path, *, key_id: str) -> dict[str, Any]:
    store_dir.mkdir(parents=True, exist_ok=True)
    return rotate_signing_epoch(
        store_dir,
        current_epoch=0,
        key_id=key_id,
        sk_seed=bytes(range(10, 42)),
        sk_prf=bytes(range(42, 74)),
        pk_seed=bytes(range(74, 106)),
    )


def test_bench_cli_json_schema_and_stats(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    pack_path = _write_json(tmp_path / "bench_sample.json", _sample_manifest())
    expected_sha384 = hashlib.sha384(pack_path.read_bytes()).hexdigest()

    exit_code = bench_cli.main([
        "bench",
        str(pack_path),
        "--iterations",
        "4",
        "--warmup",
        "2",
        "--json",
    ])
    captured = capsys.readouterr()

    assert exit_code == 0
    _assert_no_eta(captured.out)
    payload = json.loads(captured.out)

    assert payload["schema_version"] == bench_cli.BENCH_SCHEMA_VERSION
    assert payload["benchmarked_utc"].endswith("Z")
    assert payload["pack"]["sha384"] == expected_sha384
    assert payload["pack"]["step_count"] == 2
    assert payload["config"] == {"iterations": 4, "warmup": 2}
    assert payload["trust"]["status"] == "unsigned"
    assert payload["total_mean_ms"] >= 0.0

    for phase in _REQUIRED_PHASES:
        stats = payload["phases"][phase]
        for key in _REQUIRED_STAT_KEYS:
            assert key in stats
        assert stats["min_ms"] <= stats["p50_ms"] <= stats["p95_ms"] <= stats["max_ms"]
        assert all(sample >= 0.0 for sample in stats["samples"])

    assert len(payload["phases"]["cold_load"]["samples"]) == 1
    assert len(payload["phases"]["warm_load"]["samples"]) == 4
    assert len(payload["phases"]["pqc_verify"]["samples"]) == 4
    assert len(payload["phases"]["dry_run_plan"]["samples"]) == 4


def test_bench_cli_plain_text_and_direct_ergonomics(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pack_path = _write_json(tmp_path / "direct_pack.json", _sample_manifest())

    exit_code = bench_cli.main([str(pack_path), "--iterations", "2", "--warmup", "0"])
    captured = capsys.readouterr()

    assert exit_code == 0
    _assert_no_eta(captured.out)
    assert "Smartscript-Depot Pack Latency Profile" in captured.out
    for phase in _REQUIRED_PHASES:
        assert phase in captured.out
    assert "Total mean latency" in captured.out


def test_bench_cli_signed_pack_pqc_verified_and_revocation_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    trust_dir = tmp_path / "trust_keys"
    key_id = "slh-bench-key-1"
    rotated = _create_rotated_trust_store(trust_dir, key_id=key_id)

    pack_path = _write_json(tmp_path / "signed_pack.json", _sample_manifest())
    sign_pack_file(
        pack_path,
        secret_key_path=rotated["secret_key_path"],
        out_path=pack_path.with_suffix(pack_path.suffix + ".envelope.json"),
        deterministic=True,
    )

    exit_code = bench_cli.main([
        "bench",
        str(pack_path),
        "--iterations",
        "2",
        "--warmup",
        "1",
        "--trust-store-dir",
        str(trust_dir),
        "--json",
    ])
    captured = capsys.readouterr()
    assert exit_code == 0
    verified = json.loads(captured.out)
    assert verified["trust"]["status"] == "verified"
    assert verified["trust"]["revoked"] is False
    assert verified["trust"]["key_id"] == key_id

    # Now revoke the key via trust_cli and pass explicit --revocation-log.
    store_path = tmp_path / "store" / "trust_store.json"
    rev_log = tmp_path / "store" / "revocation_log.json"
    pk_bytes, _loaded_key_id, _alg = load_public_key(rotated["public_key_path"])
    pk_sha384 = hashlib.sha384(pk_bytes).hexdigest()
    assert trust_cli.main([
        "pin",
        "--store",
        str(store_path),
        "--key-id",
        key_id,
        "--digest",
        pk_sha384,
        "--json",
    ]) == 0
    capsys.readouterr()
    assert trust_cli.main([
        "revoke",
        "--store",
        str(store_path),
        "--key-id",
        key_id,
        "--reason",
        "bench-rotation-test",
        "--json",
    ]) == 0
    capsys.readouterr()

    rev_exit = bench_cli.main([
        "bench",
        str(pack_path),
        "--iterations",
        "1",
        "--warmup",
        "0",
        "--trust-store-dir",
        str(trust_dir),
        "--revocation-log",
        str(rev_log),
        "--json",
    ])
    rev_captured = capsys.readouterr()
    assert rev_exit == 0
    rev_payload = json.loads(rev_captured.out)
    assert rev_payload["trust"]["status"] == "revoked"
    assert rev_payload["trust"]["revoked"] is True


def test_bench_cli_registry_root_uri_resolution(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ns_dir = tmp_path / "custom_packs"
    _write_json(ns_dir / "my-pack.json", _sample_manifest())

    exit_code = bench_cli.main([
        "bench",
        "depot://custom/my-pack",
        "--registry-root",
        f"custom={ns_dir}",
        "--iterations",
        "2",
        "--json",
    ])
    captured = capsys.readouterr()
    assert exit_code == 0
    payload = json.loads(captured.out)
    assert payload["pack"]["target"] == "depot://custom/my-pack"
    assert payload["pack"]["name"] == "Bench Sample"


@pytest.mark.parametrize(
    ("extra_args", "expected_error_code"),
    [
        (["--iterations", "0"], "bench_error"),
        (["--iterations", "-2"], "bench_error"),
        (["--warmup", "-1"], "bench_error"),
        (["--registry-root", "missing-equals"], "bench_error"),
    ],
)
def test_bench_cli_rejects_invalid_args(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    extra_args: list[str],
    expected_error_code: str,
) -> None:
    pack_path = _write_json(tmp_path / "valid.json", _sample_manifest())
    exit_code = bench_cli.main(["bench", str(pack_path), *extra_args, "--json"])
    captured = capsys.readouterr()

    assert exit_code != 0
    err = json.loads(captured.err)
    assert err["ok"] is False
    assert err["error_code"] == expected_error_code


def test_bench_cli_missing_pack_and_revocation_log(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing_pack = tmp_path / "does_not_exist.json"
    exit_code = bench_cli.main(["bench", str(missing_pack), "--json"])
    captured = capsys.readouterr()
    assert exit_code != 0
    assert json.loads(captured.err)["error_code"] == "pack_not_found"

    valid_pack = _write_json(tmp_path / "ok.json", _sample_manifest())
    missing_log = tmp_path / "missing_revocation_log.json"
    log_exit = bench_cli.main([
        "bench",
        str(valid_pack),
        "--revocation-log",
        str(missing_log),
        "--json",
    ])
    log_captured = capsys.readouterr()
    assert log_exit != 0
    assert json.loads(log_captured.err)["error_code"] == "trust_error"


def test_compute_phase_stats_linear_percentiles() -> None:
    stats = bench_cli.compute_phase_stats([10.0, 2.0, 4.0, 6.0, 8.0])
    assert stats["min_ms"] == 2.0
    assert stats["p50_ms"] == 6.0
    assert stats["p95_ms"] == 9.6
    assert stats["max_ms"] == 10.0
    assert stats["mean_ms"] == 6.0
    assert stats["samples"] == [10.0, 2.0, 4.0, 6.0, 8.0]

    with pytest.raises(ValueError, match="empty"):
        bench_cli.compute_phase_stats([])
