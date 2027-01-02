"""Behavioral and adversarial tests for SS-SING-35-2 doctor library-speed probe."""

from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import doctor_cli
from smartscript_depot.core import registry as registry_mod
from smartscript_depot.core.registry import PackNotFoundError, PackRegistry

_PROBE_ID = "offline_library_and_registry_speed"
_EXPECTED_CHECK_KEYS = {
    "id",
    "title",
    "status",
    "message",
    "remediation",
    "evidence",
}


def _get_probe(receipt: dict[str, Any]) -> dict[str, Any]:
    checks = receipt["checks"]
    assert isinstance(checks, list)
    assert len(checks) == 5
    matches = [check for check in checks if check["id"] == _PROBE_ID]
    assert len(matches) == 1
    probe = matches[0]
    assert set(probe.keys()) == _EXPECTED_CHECK_KEYS
    return probe


def _snapshot_tree(root: Path) -> dict[str, tuple[int, int, str]]:
    """Capture relative path -> (size, mtime_ns, sha256_hex) for zero-mutation checks."""
    snap: dict[str, tuple[int, int, str]] = {}
    if not root.exists():
        return snap
    for path in sorted(root.rglob("*")):
        if path.is_file():
            stat = path.stat()
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            snap[path.relative_to(root).as_posix()] = (stat.st_size, stat.st_mtime_ns, digest)
    return snap


def _write_temp_library_pack(lib_dir: Path, name: str, content: str) -> Path:
    lib_dir.mkdir(parents=True, exist_ok=True)
    target = lib_dir / f"{name}.smartscript.json"
    target.write_text(content, encoding="utf-8")
    return target


def _valid_pack_json(pack_id: str) -> str:
    return json.dumps(
        {
            "schema_version": "smartscript.v2",
            "id": pack_id,
            "name": pack_id,
            "version": "1.0.0",
            "ability": "test",
            "steps": [],
        },
        sort_keys=True,
    )


def test_doctor_emits_five_probes_with_healthy_bundled_library(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _deny_network(*_args: Any, **_kwargs: Any) -> Any:
        msg = "network access is forbidden during offline library probe"
        raise AssertionError(msg)

    monkeypatch.setattr(socket.socket, "connect", _deny_network)
    monkeypatch.setattr(socket, "create_connection", _deny_network)

    probe_tmp = tmp_path / "tmp"
    probe_tmp.mkdir()
    missing_store = tmp_path / "missing_trust_store.json"

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(missing_store),
            "--temp-dir",
            str(probe_tmp),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    assert rc == 0
    receipt = json.loads(out)
    assert receipt["summary"]["total"] == 5

    probe = _get_probe(receipt)
    assert probe["status"] == "pass"
    assert probe["remediation"] == ""

    ev = probe["evidence"]
    assert ev["ok"] is True
    assert isinstance(ev["bundled_library_count"], int)
    assert ev["bundled_library_count"] >= 20
    assert ev["resolved_count"] == ev["bundled_library_count"]
    assert isinstance(ev["cold_ms"], float)
    assert ev["cold_ms"] >= 0.0
    assert isinstance(ev["warm_ms"], float)
    assert ev["warm_ms"] >= 0.0
    assert ev["failed_uris"] == []
    assert ev["errors"] == []
    assert isinstance(ev["cache_telemetry"], dict)
    assert ev["cache_telemetry"]["resolve_hits"] > 0
    assert ev["cache_telemetry"]["manifests_parsed"] == 0

    rc_plain = doctor_cli.main(
        [
            "--trust-store",
            str(missing_store),
            "--temp-dir",
            str(probe_tmp),
        ]
    )
    plain = capsys.readouterr().out
    assert rc_plain == 0
    assert "[PASS] Offline Library & Registry Lookup Speed" in plain


def test_corrupt_library_pack_fails_closed_with_zero_disk_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    packs_root = tmp_path / "packs"
    lib_dir = packs_root / "library"
    _write_temp_library_pack(lib_dir, "healthy-pack", _valid_pack_json("library/healthy-pack"))
    _write_temp_library_pack(lib_dir, "corrupt-pack", "{not valid json")
    monkeypatch.setattr(registry_mod, "_DEFAULT_PACKS_DIR", packs_root)

    before = _snapshot_tree(packs_root)
    probe_tmp = tmp_path / "tmp"
    probe_tmp.mkdir()

    rc = doctor_cli.main(
        [
            "--trust-store",
            str(tmp_path / "missing_trust_store.json"),
            "--temp-dir",
            str(probe_tmp),
            "--json",
        ]
    )
    out = capsys.readouterr().out
    after = _snapshot_tree(packs_root)

    assert after == before
    assert rc == 1
    receipt = json.loads(out)
    assert receipt["overall_status"] == "fail"

    probe = _get_probe(receipt)
    assert probe["status"] == "fail"
    assert probe["remediation"]
    assert "failed" in probe["message"].lower()

    ev = probe["evidence"]
    assert ev["ok"] is False
    assert ev["bundled_library_count"] == 2
    assert ev["resolved_count"] == 1
    assert ev["failed_uris"] == ["depot://library/corrupt-pack"]
    assert any("corrupt" in err.lower() for err in ev["errors"])
    assert ev["cold_ms"] >= 0.0
    assert ev["warm_ms"] >= 0.0


def test_non_object_library_pack_json_fails_closed_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packs_root = tmp_path / "packs"
    lib_dir = packs_root / "library"
    _write_temp_library_pack(lib_dir, "array-pack", "[1, 2, 3]")
    monkeypatch.setattr(registry_mod, "_DEFAULT_PACKS_DIR", packs_root)

    before = _snapshot_tree(packs_root)
    probe_tmp = tmp_path / "tmp"
    probe_tmp.mkdir()

    receipt = doctor_cli.run_doctor(
        trust_store=tmp_path / "missing_trust_store.json",
        include_builtin=False,
        temp_dir=probe_tmp,
    )
    after = _snapshot_tree(packs_root)

    assert after == before
    probe = _get_probe(receipt)
    assert probe["status"] == "fail"
    assert probe["evidence"]["ok"] is False
    assert probe["evidence"]["failed_uris"] == ["depot://library/array-pack"]
    assert any("object" in err.lower() for err in probe["evidence"]["errors"])


def test_unresolvable_library_uri_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packs_root = tmp_path / "packs"
    lib_dir = packs_root / "library"
    _write_temp_library_pack(lib_dir, "alpha", _valid_pack_json("library/alpha"))
    _write_temp_library_pack(lib_dir, "beta", _valid_pack_json("library/beta"))
    monkeypatch.setattr(registry_mod, "_DEFAULT_PACKS_DIR", packs_root)

    orig_resolve = PackRegistry.resolve_uri

    def _flaky_resolve(self: PackRegistry, uri_or_path: str) -> Path:
        if uri_or_path == "depot://library/beta":
            msg = "simulated unresolvable library pack"
            raise PackNotFoundError(msg)
        return orig_resolve(self, uri_or_path)

    monkeypatch.setattr(PackRegistry, "resolve_uri", _flaky_resolve)
    before = _snapshot_tree(packs_root)
    probe_tmp = tmp_path / "tmp"
    probe_tmp.mkdir()

    receipt = doctor_cli.run_doctor(
        trust_store=tmp_path / "missing_trust_store.json",
        include_builtin=False,
        temp_dir=probe_tmp,
    )
    assert _snapshot_tree(packs_root) == before

    probe = _get_probe(receipt)
    assert probe["status"] == "fail"
    assert probe["evidence"]["ok"] is False
    assert probe["evidence"]["bundled_library_count"] == 2
    assert probe["evidence"]["resolved_count"] == 1
    assert probe["evidence"]["failed_uris"] == ["depot://library/beta"]
    assert any("simulated unresolvable" in err for err in probe["evidence"]["errors"])


def test_empty_bundled_library_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    empty_packs = tmp_path / "empty_packs"
    empty_packs.mkdir()
    monkeypatch.setattr(registry_mod, "_DEFAULT_PACKS_DIR", empty_packs)

    probe_tmp = tmp_path / "tmp"
    probe_tmp.mkdir()

    receipt = doctor_cli.run_doctor(
        trust_store=tmp_path / "missing_trust_store.json",
        include_builtin=False,
        temp_dir=probe_tmp,
    )
    probe = _get_probe(receipt)
    assert probe["status"] == "fail"
    assert probe["evidence"]["ok"] is False
    assert probe["evidence"]["bundled_library_count"] == 0
    assert probe["evidence"]["resolved_count"] == 0
    assert probe["remediation"]
