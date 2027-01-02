"""Behavioral and architecture-gate tests for SING-8B CLI shared dedup batch 2."""

from __future__ import annotations

import ast
import importlib
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge import _cli_shared as shared
from smartscript_depot.bridge import (
    playground_cli,
    rollback_cli,
    sbom_cli,
    scaffold_cli,
    search_cli,
    sign_verify_cli,
    stats_cli,
    trust_cli,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "src" / "smartscript_depot" / "bridge"
B2_CLI_MODULES = (
    playground_cli,
    rollback_cli,
    sbom_cli,
    scaffold_cli,
    search_cli,
    sign_verify_cli,
    stats_cli,
    trust_cli,
)
B2_CLI_FILES = (
    "playground_cli.py",
    "rollback_cli.py",
    "sbom_cli.py",
    "scaffold_cli.py",
    "search_cli.py",
    "sign_verify_cli.py",
    "stats_cli.py",
    "trust_cli.py",
)
BASELINE_B2_LOC = 4546
CLI_SHARED_MAX_LOC = 380
MIN_NET_LOC_REDUCTION = 800
DO_ROUTER_MAX_LOC = 250


def _line_count(path: Path) -> int:
    return len(path.read_text(encoding="utf-8").splitlines())


@pytest.mark.parametrize("filename", B2_CLI_FILES)
def test_b2_cli_imports_from_cli_shared(filename: str) -> None:
    tree = ast.parse((BRIDGE_DIR / filename).read_text(encoding="utf-8"))
    imported_shared = any(
        isinstance(node, ast.ImportFrom)
        and node.module == "smartscript_depot.bridge._cli_shared"
        for node in ast.walk(tree)
    )
    assert imported_shared, f"{filename} must import from smartscript_depot.bridge._cli_shared"


@pytest.mark.parametrize("module", B2_CLI_MODULES)
def test_b2_cli_help_exits_zero(module: Any) -> None:
    assert callable(module.main)
    with pytest.raises(SystemExit) as exc_info:
        module.main(["--help"])
    assert exc_info.value.code == 0


def test_b2_cli_backward_compatibility_exports() -> None:
    for symbol in (
        "DEFAULT_PQC_ALGORITHM",
        "DEFAULT_REGISTRY_ID",
        "DEFAULT_TRUST_STORE_PATH",
        "REVOCATION_LOG_SCHEMA_VERSION",
        "TRUST_STORE_SCHEMA_VERSION",
        "TrustStoreError",
        "load_revocation_state",
        "load_trust_store",
        "main",
        "save_revocation_state",
        "save_trust_store",
    ):
        assert hasattr(trust_cli, symbol), f"trust_cli missing export {symbol}"

    for module in B2_CLI_MODULES:
        assert callable(module.main)


def test_trust_cli_smoke_roundtrip_and_json_errors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    store_path = tmp_path / "trust_store.json"
    digest = "ab" * 48

    assert (
        trust_cli.main(
            [
                "pin",
                "--store",
                str(store_path),
                "--key-id",
                "k-1",
                "--digest",
                digest,
                "--json",
            ]
        )
        == 0
    )
    pin_out = json.loads(capsys.readouterr().out)
    assert pin_out["ok"] is True
    assert pin_out["command"] == "pin"
    assert pin_out["key_id"] == "k-1"
    assert pin_out["root_sha384"] == digest

    assert trust_cli.main(["list", "--store", str(store_path), "--json"]) == 0
    list_out = json.loads(capsys.readouterr().out)
    assert list_out["ok"] is True
    assert list_out["key_count"] == 1

    assert (
        trust_cli.main(
            ["list", "--store", str(tmp_path / "missing.json"), "--json"]
        )
        == 1
    )
    err_out = json.loads(capsys.readouterr().err)
    assert err_out["ok"] is False
    assert err_out["error_code"] == "trust_store_error"


def test_selected_b2_clis_emit_json_error_on_missing_input(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    missing = str(tmp_path / "does-not-exist.json")

    assert sbom_cli.main([missing, "--json"]) == 1
    sbom_err = json.loads(capsys.readouterr().err)
    assert sbom_err["ok"] is False
    assert "error_code" in sbom_err

    assert stats_cli.main(["--telemetry-path", missing, "--json"]) == 0
    stats_out = json.loads(capsys.readouterr().out)
    assert stats_out["total_runs"] == 0
    assert "generated_utc" in stats_out

    assert (
        rollback_cli.main(
            [
                "restore",
                "--snapshot",
                missing,
                "--lockfile",
                missing,
                "--blob-store",
                str(tmp_path),
                "--json",
            ]
        )
        == 1
    )
    rollback_err = json.loads(capsys.readouterr().err)
    assert rollback_err["ok"] is False
    assert "error_code" in rollback_err


def test_b2_loc_and_architecture_gates() -> None:
    shared_loc = _line_count(BRIDGE_DIR / "_cli_shared.py")
    assert shared_loc <= CLI_SHARED_MAX_LOC

    b2_total_loc = sum(_line_count(BRIDGE_DIR / name) for name in B2_CLI_FILES)
    reduction = BASELINE_B2_LOC - b2_total_loc
    assert reduction > MIN_NET_LOC_REDUCTION, (
        f"Expected > {MIN_NET_LOC_REDUCTION} LOC reduction in B2 CLIs, got {reduction} "
        f"(b2_clis={b2_total_loc}, baseline={BASELINE_B2_LOC})"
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
