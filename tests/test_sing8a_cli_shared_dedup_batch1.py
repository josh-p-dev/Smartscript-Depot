"""Behavioral and architecture-gate tests for SING-8A CLI shared dedup batch 1."""

from __future__ import annotations

import ast
import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import _cli_shared as shared
from smartscript_depot.bridge import (
    bench_cli,
    doctor_cli,
    lock_cli,
    migrate_cli,
    mirror_cli,
    plan_cli,
    policy_cli,
)
from smartscript_depot.bridge.trust_cli import (
    DEFAULT_REGISTRY_ID,
    TRUST_STORE_SCHEMA_VERSION,
    save_trust_store,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "src" / "smartscript_depot" / "bridge"
B1_CLI_MODULES = (
    bench_cli,
    doctor_cli,
    lock_cli,
    migrate_cli,
    mirror_cli,
    plan_cli,
    policy_cli,
)
B1_CLI_FILES = (
    "bench_cli.py",
    "doctor_cli.py",
    "lock_cli.py",
    "migrate_cli.py",
    "mirror_cli.py",
    "plan_cli.py",
    "policy_cli.py",
)
BASELINE_B1_LOC = 4156
CLI_SHARED_MAX_LOC = 380
MIN_NET_LOC_REDUCTION = 700
DO_ROUTER_MAX_LOC = 250


def _line_count(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


class _CodedError(ValueError):
    error_code = "custom_code"


def test_build_cli_parser_and_run_cli_main_normal_and_subcommand() -> None:
    seen: list[tuple[str, bool]] = []

    def _handler(args: Any) -> int:
        seen.append((args.item, args.json))
        return 0

    spec = shared.CliSpec(
        prog="demo-cli",
        description="Demo CLI",
        handler=_handler,
        subcommand="run",
        args=((("item",), {"help": "Target item"}),),
        add_json=True,
    )
    parser = shared.build_cli_parser(spec)
    parsed = parser.parse_args(["alpha", "--json"])
    assert parsed.item == "alpha"
    assert parsed.json is True

    assert shared.run_cli_main(spec, ["run", "beta", "--json"]) == 0
    assert seen == [("beta", True)]


def test_run_cli_main_subparsers() -> None:
    spec = shared.CliSpec(
        prog="sub-cli",
        description="Subparser CLI",
        handler=lambda args: 0 if args.command == "inspect" and args.target == "x" else 2,
        subparsers=(
            shared.SubparserSpec(
                name="inspect",
                help="Inspect a target",
                args=((("target",), {"help": "Target name"}),),
                add_json=True,
                add_registry_root=True,
            ),
        ),
    )
    assert shared.run_cli_main(spec, ["inspect", "x", "--json"]) == 0


def test_run_cli_main_error_handling_json_and_plain(
    capsys: pytest.CaptureFixture[str],
) -> None:
    def _fail(_args: Any) -> int:
        msg = "boom"
        raise _CodedError(msg)

    spec = shared.CliSpec(
        prog="err-cli",
        description="Error CLI",
        handler=_fail,
        add_json=True,
        error_types=(ValueError,),
        default_error_code="fallback",
        schema_version="demo.v1",
        error_extra_fields={"component": "demo"},
    )

    assert shared.run_cli_main(spec, ["--json"]) == 1
    json_payload = json.loads(capsys.readouterr().err)
    assert json_payload == {
        "component": "demo",
        "error": "boom",
        "error_code": "custom_code",
        "ok": False,
        "schema_version": "demo.v1",
    }

    assert shared.run_cli_main(spec, []) == 1
    plain_err = capsys.readouterr().err
    assert "ERROR [custom_code]: boom" in plain_err


def test_atomic_writes_bytes_text_and_json(tmp_path: Path) -> None:
    raw_file = tmp_path / "nested" / "data.bin"
    shared.atomic_write_bytes(raw_file, b"abc", fsync=False)
    assert raw_file.read_bytes() == b"abc"

    txt_file = tmp_path / "nested" / "notes.txt"
    shared.atomic_write_text(txt_file, "line1\r\nline2\r\n")
    assert txt_file.read_bytes() == b"line1\nline2\n"

    pretty_file = tmp_path / "nested" / "pretty.json"
    shared.atomic_write_json(pretty_file, {"b": 1, "a": 2}, indent=2, canonical=False)
    assert pretty_file.read_text(encoding="utf-8") == '{\n  "a": 2,\n  "b": 1\n}\n'

    canon_file = tmp_path / "nested" / "canon.json"
    shared.atomic_write_json(canon_file, {"b": 1, "a": 2}, canonical=True)
    assert canon_file.read_bytes() == b'{"a":2,"b":1}'


def test_is_valid_sha384_hex() -> None:
    valid = "ab" * 48
    assert shared.is_valid_sha384_hex(valid) is True
    assert shared.is_valid_sha384_hex(valid.upper()) is True
    assert shared.is_valid_sha384_hex("ab" * 47) is False
    assert shared.is_valid_sha384_hex("zz" * 48) is False
    assert shared.is_valid_sha384_hex(12345) is False


def test_validate_safe_rel_path() -> None:
    assert shared.validate_safe_rel_path("a/b/c.json") == "a/b/c.json"
    assert shared.validate_safe_rel_path("", allow_empty=True) == ""

    with pytest.raises(TypeError):
        shared.validate_safe_rel_path(123)  # type: ignore[arg-type]

    synthetic_drive = "C" + ":/foo/bar"
    bad_paths = [
        "",
        "a\x00b",
        "a\\b",
        "/leading/slash",
        synthetic_drive,
        "./dot",
        "a/../escape",
        "a//double",
    ]
    for bad in bad_paths:
        with pytest.raises(ValueError):
            shared.validate_safe_rel_path(bad)


def test_resolve_confined_path(tmp_path: Path) -> None:
    root = tmp_path / "root"
    root.mkdir()
    resolved = shared.resolve_confined_path(root, "sub/file.json")
    assert resolved == (root / "sub" / "file.json").resolve(strict=False)

    with pytest.raises(ValueError):
        shared.resolve_confined_path(root, "../outside.json")


def test_merge_raw_manifests_ignores_none_overlay() -> None:
    base = {"name": "base", "version": "1.0.0", "keep": True}
    overlay = {"name": "child", "version": None, "extra": 42}
    assert shared.merge_raw_manifests(base, overlay) == {
        "name": "child",
        "version": "1.0.0",
        "keep": True,
        "extra": 42,
    }


def test_airlock_and_resolve_raw_metadata_with_extends_and_cycle(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    packs_dir.mkdir()
    base_pack = packs_dir / "base.json"
    child_pack = packs_dir / "child.json"
    base_pack.write_text(
        json.dumps(
            {
                "id": "demo/base",
                "version": "1.0.0",
                "description": "from-base",
                "extends": str(child_pack),
            }
        ),
        encoding="utf-8",
    )
    child_pack.write_text(
        json.dumps(
            {
                "id": "demo/child",
                "version": None,
                "extends": "depot://demo/base",
            }
        ),
        encoding="utf-8",
    )
    registry = shared.build_registry([f"demo={packs_dir}"])
    resolved = shared.airlock_and_resolve("depot://demo/child", registry)
    assert resolved == child_pack.resolve()

    merged = shared.resolve_raw_metadata(resolved, registry)
    assert merged["id"] == "demo/child"
    assert merged["version"] == "1.0.0"
    assert merged["description"] == "from-base"


def test_load_explicit_revocations(tmp_path: Path) -> None:
    assert shared.load_explicit_revocations(None) == (set(), set())

    digest = "ab" * 48
    store_path = tmp_path / "trust_store.json"
    save_trust_store(
        {
            "schema_version": TRUST_STORE_SCHEMA_VERSION,
            "registry_id": DEFAULT_REGISTRY_ID,
            "epoch": 1,
            "updated_at": shared.utc_now_iso(),
            "keys": [
                {
                    "key_id": "revoked-key-1",
                    "root_sha384": digest,
                    "status": "revoked",
                    "pqc_algorithm": "slh-dsa-shake-128f",
                    "epoch": 1,
                }
            ],
        },
        store_path,
    )
    revoked_ids, revoked_digests = shared.load_explicit_revocations(store_path)
    assert "revoked-key-1" in revoked_ids
    assert digest in revoked_digests


@pytest.mark.parametrize("filename", B1_CLI_FILES)
def test_b1_cli_imports_from_cli_shared(filename: str) -> None:
    tree = ast.parse((BRIDGE_DIR / filename).read_text(encoding="utf-8"))
    imported_shared = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "smartscript_depot.bridge._cli_shared"
        for node in ast.walk(tree)
    )
    assert imported_shared, f"{filename} must import from smartscript_depot.bridge._cli_shared"


@pytest.mark.parametrize("module", B1_CLI_MODULES)
def test_b1_cli_help_exits_zero(module: Any) -> None:
    with pytest.raises(SystemExit) as exc_info:
        module.main(["--help"])
    assert exc_info.value.code == 0


def test_plan_cli_preserves_reexport_aliases() -> None:
    assert callable(plan_cli._airlock_and_resolve)
    assert callable(plan_cli._build_registry)
    assert callable(plan_cli._resolve_raw_metadata)


def test_selected_clis_emit_json_error_on_invalid_input(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = str(tmp_path / "does-not-exist.json")

    assert (
        lock_cli.main(
            ["verify-lock", "--packs-dir", str(tmp_path), "--lockfile", missing, "--json"]
        )
        == 1
    )
    lock_err = json.loads(capsys.readouterr().err)
    assert lock_err["ok"] is False
    assert "error_code" in lock_err

    assert policy_cli.main(["check", missing, "--policy", missing, "--json"]) == 1
    policy_err = json.loads(capsys.readouterr().err)
    assert policy_err["ok"] is False
    assert "error_code" in policy_err

    assert mirror_cli.main([missing, str(tmp_path / "dest"), "--json"]) == 1
    mirror_err = json.loads(capsys.readouterr().err)
    assert isinstance(mirror_err, dict)
    assert "error_code" in mirror_err or "error" in mirror_err


def test_loc_and_architecture_gates() -> None:
    shared_loc = _line_count(BRIDGE_DIR / "_cli_shared.py")
    assert shared_loc <= CLI_SHARED_MAX_LOC

    b1_total_loc = sum(_line_count(BRIDGE_DIR / name) for name in B1_CLI_FILES)
    net_reduction = BASELINE_B1_LOC - (shared_loc + b1_total_loc)
    assert net_reduction > MIN_NET_LOC_REDUCTION, (
        f"Expected > {MIN_NET_LOC_REDUCTION} net LOC reduction, got {net_reduction} "
        f"(shared={shared_loc}, b1_clis={b1_total_loc})"
    )

    router_path = REPO_ROOT / "src" / "smartscript_depot" / "meta" / "do_router.py"
    assert _line_count(router_path) <= DO_ROUTER_MAX_LOC

    src_root = REPO_ROOT / "src" / "smartscript_depot"
    offenders: list[str] = []
    for py_file in sorted(src_root.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Import)
                and any(
                    alias.name == "fractalpus" or alias.name.startswith("fractalpus.")
                    for alias in node.names
                )
            ) or (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (
                    node.module == "fractalpus"
                    or node.module.startswith("fractalpus.")
                )
            ):
                offenders.append(str(py_file.relative_to(REPO_ROOT)))
    assert offenders == [], f"Forbidden fractalpus imports: {offenders}"
    assert importlib.import_module("smartscript_depot.bridge._cli_shared") is shared
