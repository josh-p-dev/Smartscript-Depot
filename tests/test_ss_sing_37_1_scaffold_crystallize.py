"""Behavioral and adversarial tests for SS-SING-37-1 (--from-script & --verify-offline)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.bridge.scaffold_cli import (
    MANIFEST_SCHEMA_VERSION,
    ScaffoldError,
    main,
    scaffold_pack,
    scan_text_for_hygiene_violations,
)
from smartscript_depot.core.dag import load_manifest_from_file
from smartscript_depot.core.verdicts import SmartScriptRunReceipt


def _synthetic_win_path() -> str:
    return "C" + ":\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"


def _synthetic_posix_path() -> str:
    return "/" + "Users" + "/" + "alice" + "/" + "token.txt"


def _synthetic_gh_token() -> str:
    return "gh" + "p_" + ("Z" * 24)


def _synthetic_sk_token() -> str:
    return "sk" + "-" + "or" + "-" + ("Ab12" * 6)


def test_from_script_and_verify_offline_crystallizes_ast_metadata(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src_script = tmp_path / "audit_helper.py"
    source_code = (
        '"""Summarize audit logs deterministically.\n\n'
        "Extra details that should stay secondary.\n"
        '"""\n\n'
        "def _private_helper(value: str) -> str:\n"
        "    return value.strip()\n\n"
        "def execute(payload: dict[str, str], *, strict: bool = True) -> dict[str, bool]:\n"
        '    """Execute audit summary."""\n'
        '    return {"ok": bool(payload) and strict}\n\n'
        "def auxiliary() -> int:\n"
        "    return 1\n"
    )
    src_script.write_text(source_code, encoding="utf-8")

    out_dir = tmp_path / "audit-pack"
    rc = main(
        [
            "init-pack",
            "audit-pack",
            "--output-dir",
            str(out_dir),
            "--namespace",
            "ops",
            "--from-script",
            str(src_script),
            "--verify-offline",
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["pack_id"] == "ops/audit-pack"
    assert payload["crystallized"] is True
    assert payload["source_script"] == "audit_helper.py"
    assert payload["entry_callable"] == "execute"
    assert payload["public_functions"] == ["execute", "auxiliary"]
    assert payload["verified_offline"] is True
    assert payload["verification"]["ok"] is True
    assert payload["verification"]["status"] == "ok"
    assert payload["verification"]["script_id"] == "ops/audit-pack"
    assert payload["verification"]["provenance"] == "s0_deterministic"

    manifest_path = out_dir / "audit-pack.smartscript.json"
    manifest = load_manifest_from_file(manifest_path)
    assert manifest.schema_version == MANIFEST_SCHEMA_VERSION
    assert manifest.metadata["crystallized_from"] == "audit_helper.py"
    assert manifest.metadata["ast_parsed_only"] is True
    assert manifest.metadata["entry_callable"] == "execute"
    assert manifest.metadata["public_functions"] == ["execute", "auxiliary"]
    assert manifest.metadata["entry_params"] == ["payload", "strict"]
    assert manifest.metadata["source_sha384"] == hashlib.sha384(source_code.encode("utf-8")).hexdigest()
    assert manifest.expr == {"op": "call", "target": "audit_pack.py:execute"}

    raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert raw_manifest["description"] == "Summarize audit logs deterministically."
    assert raw_manifest["steps"][0]["params"]["entry_callable"] == "execute"

    for file_path in out_dir.iterdir():
        if file_path.is_file():
            assert scan_text_for_hygiene_violations(
                file_path.read_text(encoding="utf-8"),
                label=file_path.name,
            ) == []

    handler_path = out_dir / "audit_pack.py"
    spec = importlib.util.spec_from_file_location("audit_pack_handler", handler_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.SOURCE_SCRIPT == "audit_helper.py"
    assert mod.ENTRY_CALLABLE == "execute"
    res = mod.run({"query": "ping"})
    assert res["ok"] is True
    assert res["entry_callable"] == "execute"
    assert res["echo"] == "ping"


def test_from_script_plain_output_and_description_override(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src_script = tmp_path / "plain_tool.py"
    src_script.write_text('"""Original docstring."""\n\ndef transform(x):\n    return x\n', encoding="utf-8")

    out_dir = tmp_path / "plain-pack"
    rc = main(
        [
            "plain-pack",
            "--output-dir",
            str(out_dir),
            "--description",
            "Explicit override description.",
            "--from-script",
            str(src_script),
            "--verify-offline",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "Crystallized From: plain_tool.py (entry=transform)" in captured.out
    assert "Offline Verified: True (status=ok, provenance=s0_deterministic)" in captured.out

    raw_manifest = json.loads((out_dir / "plain-pack.smartscript.json").read_text(encoding="utf-8"))
    assert raw_manifest["description"] == "Explicit override description."


@pytest.mark.parametrize(
    "dirty_value",
    [
        _synthetic_gh_token(),
        _synthetic_sk_token(),
        _synthetic_win_path(),
        _synthetic_posix_path(),
    ],
)
def test_from_script_hygiene_violation_fails_closed_before_writing(
    tmp_path: Path,
    dirty_value: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src_script = tmp_path / "dirty_script.py"
    src_script.write_text(
        f'"""Script referencing {dirty_value}."""\n\ndef run():\n    return True\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "should-not-exist"

    with pytest.raises(ScaffoldError, match="hygiene"):
        scaffold_pack("dirty-pack", output_dir=out_dir, from_script=src_script)
    assert not out_dir.exists()

    rc = main(
        [
            "init-pack",
            "dirty-pack",
            "--output-dir",
            str(out_dir),
            "--from-script",
            str(src_script),
            "--json",
        ]
    )
    assert rc == 1
    assert not out_dir.exists()
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["ok"] is False
    assert "hygiene" in err_payload["error"].lower()


def test_from_script_syntax_error_fails_cleanly_with_diagnostics(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    src_script = tmp_path / "broken.py"
    src_script.write_text('"""Broken syntax."""\n\ndef broken(:\n    pass\n', encoding="utf-8")
    out_dir = tmp_path / "broken-out"

    with pytest.raises(ScaffoldError, match="line 3") as exc_info:
        scaffold_pack("broken-pack", output_dir=out_dir, from_script=src_script)
    assert "broken.py" in str(exc_info.value)
    assert not out_dir.exists()

    rc = main(
        [
            "init-pack",
            "broken-pack",
            "--output-dir",
            str(out_dir),
            "--from-script",
            str(src_script),
            "--json",
        ]
    )
    assert rc == 1
    assert not out_dir.exists()
    err_payload = json.loads(capsys.readouterr().err)
    assert err_payload["ok"] is False
    assert "line 3" in err_payload["error"]
    assert "broken.py" in err_payload["error"]


def test_from_script_never_executes_module_level_side_effects(
    tmp_path: Path,
) -> None:
    sentinel = tmp_path / "must_not_exist.marker"
    src_script = tmp_path / "side_effect.py"
    src_script.write_text(
        '"""Script with fatal top-level side effects."""\n\n'
        "from pathlib import Path\n"
        f"Path({sentinel.name!r}).write_text('pwned', encoding='utf-8')\n"
        'raise RuntimeError("executed")\n\n'
        "def run(inputs):\n"
        '    """Safe AST target."""\n'
        "    return inputs\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "safe-out"

    result = scaffold_pack(
        "safe-pack",
        output_dir=out_dir,
        from_script=src_script,
        verify_offline=True,
    )
    assert result["ok"] is True
    assert result["crystallized"] is True
    assert result["entry_callable"] == "run"
    assert result["verified_offline"] is True
    assert not sentinel.exists()
    assert not (Path.cwd() / sentinel.name).exists()


def test_from_script_missing_file_fails_closed(tmp_path: Path) -> None:
    missing = tmp_path / "nope.py"
    out_dir = tmp_path / "missing-out"
    with pytest.raises(ScaffoldError, match="not found"):
        scaffold_pack("missing-pack", output_dir=out_dir, from_script=missing)
    assert not out_dir.exists()


def test_from_script_triple_quote_docstring_produces_valid_handler(tmp_path: Path) -> None:
    src_script = tmp_path / "quoted.py"
    src_script.write_text(
        '"""Handles literal \\"\\"\\" delimiters cleanly."""\n\ndef run(inputs):\n    return inputs\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "quoted-pack"
    result = scaffold_pack("quoted-pack", output_dir=out_dir, from_script=src_script, verify_offline=True)
    assert result["verified_offline"] is True
    handler_text = (out_dir / "quoted_pack.py").read_text(encoding="utf-8")
    compile(handler_text, str(out_dir / "quoted_pack.py"), "exec")


def test_verify_offline_fails_closed_when_executor_reports_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from smartscript_depot.core.executor import DagExecutor

    def _failing_execute(self: Any, *_args: Any, **_kwargs: Any) -> SmartScriptRunReceipt:
        return SmartScriptRunReceipt(
            script_id="community/fail-verify",
            run_id="r-fail",
            status="error",
            provenance="s0_deterministic",
            outputs={"error": "simulated offline failure"},
        )

    monkeypatch.setattr(DagExecutor, "execute", _failing_execute)
    out_dir = tmp_path / "fail-verify"
    with pytest.raises(ScaffoldError, match="simulated offline failure"):
        scaffold_pack("fail-verify", output_dir=out_dir, verify_offline=True)


def test_verify_offline_with_sign_verifies_pqc_strict(tmp_path: Path) -> None:
    out_dir = tmp_path / "signed-verified"
    result = scaffold_pack("signed-verified", output_dir=out_dir, sign=True, verify_offline=True)
    assert result["signed"] is True
    assert result["verified_offline"] is True
    assert result["verification"]["status"] == "ok"
