"""Tests for RSI-SS1-2 (#429): shared bridge CLI helpers and LOC consolidation."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pytest

from smartscript_depot.bridge import (
    _cli_shared,
    compat_cli,
    compose_cli,
    dev_check_cli,
    diff_cli,
    fuzz_cli,
    graph_cli,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "src" / "smartscript_depot" / "bridge"
DO_ROUTER_PATH = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"

REFACTORED_CLI_FILES = (
    "compat_cli.py",
    "dev_check_cli.py",
    "fuzz_cli.py",
    "compose_cli.py",
    "diff_cli.py",
    "graph_cli.py",
)
BASELINE_COMBINED_LOC = 5358


def test_utc_now_iso_and_sha384_helpers(tmp_path: Path) -> None:
    ts = _cli_shared.utc_now_iso()
    assert ts.endswith("Z")
    assert "T" in ts

    payload = {"b": 2, "a": 1}
    raw = _cli_shared.canonical_json_bytes(payload)
    assert raw == b'{"a":1,"b":2}'
    expected = hashlib.sha384(raw).hexdigest()
    assert _cli_shared.sha384_bytes(raw) == expected
    assert _cli_shared.sha384_canonical_json(payload) == expected

    sample = tmp_path / "sample.json"
    sample.write_bytes(raw)
    assert _cli_shared.sha384_file(sample) == expected


def test_atomic_write_and_emit_helpers(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_file = tmp_path / "nested" / "report.json"
    rendered = _cli_shared.emit_json_or_text(
        {"ok": True, "count": 3},
        as_json=True,
        plain_formatter=lambda _: "plain",
        out_path=out_file,
    )
    assert out_file.is_file()
    assert json.loads(out_file.read_text(encoding="utf-8")) == {"ok": True, "count": 3}
    assert json.loads(rendered) == {"ok": True, "count": 3}

    _cli_shared.emit_json_or_text(
        {"ok": True},
        as_json=False,
        plain_formatter=lambda _: "hello plain",
    )
    assert capsys.readouterr().out.strip() == "hello plain"

    rc_json = _cli_shared.emit_error(
        "sample_err",
        "boom",
        as_json=True,
        extra_fields={"schema_version": "test.v1"},
    )
    assert rc_json == 1
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload == {
        "schema_version": "test.v1",
        "ok": False,
        "error_code": "sample_err",
        "error": "boom",
    }

    rc_plain = _cli_shared.emit_error("sample_err", "boom", as_json=False)
    assert rc_plain == 1
    assert "ERROR [sample_err]: boom" in capsys.readouterr().err


def test_argv_registry_root_and_positive_int_helpers() -> None:
    assert _cli_shared.normalize_argv(["diff", "a.json", "b.json"], "diff") == ["a.json", "b.json"]
    assert _cli_shared.normalize_argv(["--json", "diff", "a.json"], "diff") == ["--json", "a.json"]
    assert _cli_shared.normalize_argv(["a.json", "b.json"], "diff") == ["a.json", "b.json"]

    ns, path = _cli_shared.parse_registry_root("custom/=packs/dir")
    assert ns == "custom"
    assert path == Path("packs/dir")
    with pytest.raises(ValueError, match="expected namespace=dir"):
        _cli_shared.parse_registry_root("no_equals")

    assert _cli_shared.positive_int("7", "--cases") == 7
    with pytest.raises(ValueError, match="positive integer"):
        _cli_shared.positive_int("0", "--cases")
    with pytest.raises(ValueError, match="positive integer"):
        _cli_shared.positive_int("abc", "--cases")

    assert _cli_shared.has_traversal_segments("../escape.json")
    assert not _cli_shared.has_traversal_segments("packs/demo.json")


def test_manifest_and_envelope_helpers(tmp_path: Path) -> None:
    pack_dir = tmp_path / "pack"
    pack_dir.mkdir()
    manifest = pack_dir / "demo.smartscript.json"
    manifest.write_text(
        json.dumps({"id": "acme/demo", "version": "1.2.3", "requires_python": ">=3.11", "uses": ["base@1.0"]}),
        encoding="utf-8-sig",
    )
    sidecar = pack_dir / "demo.smartscript.json.envelope.json"
    sidecar.write_text(json.dumps({"schema_version": "2.0", "alg": "slh-dsa-shake-256f"}), encoding="utf-8")

    assert _cli_shared.is_skipped_json(sidecar)
    assert _cli_shared.is_envelope_sidecar(sidecar)
    assert not _cli_shared.is_skipped_json(manifest)
    assert _cli_shared.find_envelope_sidecar(manifest) == sidecar
    assert _cli_shared.locate_manifest_in_dir(pack_dir) == manifest

    loaded = _cli_shared.load_json_object(manifest)
    assert loaded["id"] == "acme/demo"
    env_dict, found_sidecar, err = _cli_shared.extract_envelope_data(manifest, loaded)
    assert err is None
    assert found_sidecar == sidecar
    assert env_dict is not None and env_dict["alg"] == "slh-dsa-shake-256f"

    spec = _cli_shared.extract_compat_spec(loaded, "fallback")
    assert spec.org == "acme"
    assert spec.name == "demo"
    assert spec.dependencies == {"base": "1.0"}

    keys, key_err = _cli_shared.load_trusted_keys(None)
    assert keys == {}
    assert key_err is None

    parser = argparse.ArgumentParser()
    _cli_shared.add_common_cli_args(parser, registry_root=True, json_flag=True)
    parsed_args = parser.parse_args(["--json", "--registry-root", "ns=dir"])
    assert parsed_args.json is True
    assert parsed_args.registry_root == ["ns=dir"]


def test_all_six_clis_import_shared_and_smoke_invoke() -> None:
    for filename in REFACTORED_CLI_FILES:
        src = (BRIDGE_DIR / filename).read_text(encoding="utf-8")
        assert "from smartscript_depot.bridge._cli_shared import" in src, filename

    for mod in (compat_cli, dev_check_cli, fuzz_cli, compose_cli, diff_cli, graph_cli):
        assert callable(mod.main)
        with pytest.raises(SystemExit) as exc_info:
            mod.main(["--help"])
        assert exc_info.value.code == 0


def test_consolidation_loc_gate_and_router_ceiling() -> None:
    shared_loc = len((BRIDGE_DIR / "_cli_shared.py").read_text(encoding="utf-8").splitlines())
    refactored_loc = sum(
        len((BRIDGE_DIR / name).read_text(encoding="utf-8").splitlines())
        for name in REFACTORED_CLI_FILES
    )
    combined_loc = shared_loc + refactored_loc
    net_loc_deleted = BASELINE_COMBINED_LOC - combined_loc
    assert net_loc_deleted > 500, (
        f"Expected net_loc_deleted > 500, got {net_loc_deleted} "
        f"(shared={shared_loc}, refactored={refactored_loc}, combined={combined_loc})"
    )

    do_router_loc = len(DO_ROUTER_PATH.read_text(encoding="utf-8").splitlines())
    assert do_router_loc <= 250, f"do_router.py exceeded 250 LOC ceiling: {do_router_loc}"
