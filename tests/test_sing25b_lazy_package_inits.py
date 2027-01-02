"""Tests for SING-25B (#490): PEP 562 lazy package inits and deferred CLI imports."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _run_isolated_python(code: str) -> dict[str, Any]:
    """Run a snippet in an isolated Python subprocess with only ``src/`` prepended."""
    preamble = f"import sys\nsys.path.insert(0, {str(_SRC_DIR)!r})\n"
    proc = subprocess.run(
        [sys.executable, "-I", "-c", preamble + code],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert proc.returncode == 0, (
        f"Subprocess failed (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    return json.loads(proc.stdout)


@pytest.mark.parametrize(
    ("package_name", "forbidden_modules"),
    [
        (
            "smartscript_depot.bridge",
            [
                "smartscript_depot.bridge.cli",
                "smartscript_depot.bridge.jsonrpc",
                "smartscript_depot.core.executor",
                "smartscript_depot.core.registry",
            ],
        ),
        (
            "smartscript_depot.agentic",
            [
                "smartscript_depot.agentic.engine",
                "smartscript_depot.agentic.safety",
                "smartscript_depot.agentic.toolsets",
                "smartscript_depot.core.executor",
            ],
        ),
        (
            "smartscript_depot.config",
            [
                "smartscript_depot.config.loader",
                "smartscript_depot.config.providers",
                "smartscript_depot.config.router",
                "smartscript_depot.config.schema",
                "smartscript_depot.config.secrets",
            ],
        ),
    ],
)
def test_package_import_is_lazy(package_name: str, forbidden_modules: list[str]) -> None:
    result = _run_isolated_python(
        f"""
import importlib, json, sys, time
t0 = time.perf_counter()
pkg = importlib.import_module({package_name!r})
elapsed_ms = (time.perf_counter() - t0) * 1000.0
forbidden = {forbidden_modules!r}
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({{"loaded": loaded, "elapsed_ms": elapsed_ms, "has_all": bool(pkg.__all__)}}))
"""
    )
    assert result["loaded"] == [], f"{package_name} eagerly loaded: {result['loaded']}"
    assert result["has_all"] is True


def test_bridge_cli_import_defers_heavy_subsystems() -> None:
    result = _run_isolated_python(
        """
import json, sys, time
t0 = time.perf_counter()
import smartscript_depot.bridge.cli
elapsed_ms = (time.perf_counter() - t0) * 1000.0
forbidden = [
    "smartscript_depot.bridge.jsonrpc",
    "smartscript_depot.core.dag",
    "smartscript_depot.core.executor",
    "smartscript_depot.core.registry",
]
loaded = [m for m in forbidden if m in sys.modules]
print(json.dumps({"loaded": loaded, "elapsed_ms": elapsed_ms}))
"""
    )
    assert result["loaded"] == [], f"bridge.cli eagerly loaded: {result['loaded']}"


@pytest.mark.parametrize(
    "package_name",
    [
        "smartscript_depot.bridge",
        "smartscript_depot.agentic",
        "smartscript_depot.config",
    ],
)
def test_lazy_package_all_exports_dir_and_attr_error(package_name: str) -> None:
    result = _run_isolated_python(
        f"""
import importlib, json
pkg = importlib.import_module({package_name!r})
pkg_dir = set(dir(pkg))
missing_from_dir = [name for name in pkg.__all__ if name not in pkg_dir]
missing_from_attr = []
from_import_failed = []
for name in pkg.__all__:
    value = getattr(pkg, name, None)
    if value is None:
        missing_from_attr.append(name)
    ns = {{}}
    try:
        exec(f"from {package_name} import {{name}}", ns)
        if ns.get(name) is not value:
            from_import_failed.append(name)
    except Exception:
        from_import_failed.append(name)
raised_attr_error = False
try:
    _ = getattr(pkg, "__definitely_not_a_real_export__")
except AttributeError:
    raised_attr_error = True
print(json.dumps({{
    "missing_from_dir": missing_from_dir,
    "missing_from_attr": missing_from_attr,
    "from_import_failed": from_import_failed,
    "raised_attr_error": raised_attr_error,
}}))
"""
    )
    assert result["missing_from_dir"] == [], f"{package_name} __dir__ missing: {result['missing_from_dir']}"
    assert result["missing_from_attr"] == [], f"{package_name} attr missing: {result['missing_from_attr']}"
    assert result["from_import_failed"] == [], f"{package_name} from-import failed: {result['from_import_failed']}"
    assert result["raised_attr_error"] is True


def test_bridge_cli_unknown_attr_raises_attribute_error() -> None:
    from smartscript_depot.bridge import cli

    with pytest.raises(AttributeError):
        _ = cli.__definitely_not_a_real_cli_export__
