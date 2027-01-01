"""Adversarial and integration tests for pure-stdlib AST pack sandbox capability analyzer."""

from __future__ import annotations

from smartscript_depot.verification.effect_checker import check_manifest_effects
from smartscript_depot.verification.sandbox_capability_analyzer import (
    analyze_pack_capabilities,
    analyze_python_source,
)


def test_read_only_blocks_aliased_subprocess_popen() -> None:
    code = "from subprocess import Popen as p\np(['echo', 'hi'])\n"
    res = analyze_python_source(code, declared_effects=("read_only",))
    assert not res.valid
    assert not res.ok
    assert "process" in res.detected_capabilities
    rule_ids = {v.rule_id for v in res.violations}
    assert "SANDBOX_FORBIDDEN_IMPORT" in rule_ids
    assert "SANDBOX_FORBIDDEN_CALL" in rule_ids


def test_read_only_blocks_aliased_subprocess_module() -> None:
    code = "import subprocess as sp\nsp.run(['id'])\n"
    res = analyze_python_source(code, declared_effects=("read_only",))
    assert not res.valid
    assert "process" in res.detected_capabilities
    assert any(v.rule_id == "SANDBOX_FORBIDDEN_IMPORT" for v in res.violations)
    assert any(v.rule_id == "SANDBOX_FORBIDDEN_CALL" for v in res.violations)


def test_read_only_blocks_eval_and_exec() -> None:
    code = "x = eval('1 + 1')\nexec('y = 2')\n"
    res = analyze_python_source(code, declared_effects=("read_only",))
    assert not res.valid
    assert len(res.violations) >= 2
    assert all(v.rule_id == "SANDBOX_DYNAMIC_EXEC" for v in res.violations)


def test_read_only_blocks_network_and_os_and_shutil() -> None:
    code = (
        "import socket\n"
        "import urllib.request as ureq\n"
        "import os\n"
        "import shutil\n"
        "os.system('whoami')\n"
        "shutil.rmtree('tmp_dir')\n"
    )
    res = analyze_python_source(code, declared_effects=("read_only",))
    assert not res.valid
    assert {"net", "process", "fs_write"} <= set(res.detected_capabilities)
    caps = {v.capability for v in res.violations}
    assert {"net", "process", "fs_write"} <= caps


def test_read_only_blocks_write_open_modes() -> None:
    for snippet in (
        "open('out.txt', 'w')\n",
        "open('out.txt', mode='a')\n",
        "open('out.txt', 'r+')\n",
        "open('out.txt', 'x')\n",
    ):
        res = analyze_python_source(snippet, declared_effects=("read_only",))
        assert not res.valid, snippet
        assert any(v.rule_id == "SANDBOX_FS_WRITE_OPEN" for v in res.violations)


def test_read_only_blocks_dynamic_escape_hatches() -> None:
    snippets = [
        ("import os\ngetattr(os, 'system')('id')\n", "SANDBOX_DYNAMIC_GETATTR"),
        ("getattr(obj, dynamic_attr_name)\n", "SANDBOX_DYNAMIC_GETATTR"),
        ("__import__('subprocess')\n", "SANDBOX_DYNAMIC_IMPORT"),
        ("globals()['__builtins__']\n", "SANDBOX_DYNAMIC_SCOPE_ESCAPE"),
    ]
    for snippet, expected_rule in snippets:
        res = analyze_python_source(snippet, declared_effects=("read_only",))
        assert not res.valid, snippet
        assert any(v.rule_id == expected_rule for v in res.violations), (snippet, res.violations)


def test_syntax_error_fails_closed() -> None:
    res = analyze_python_source("def broken(:\n    pass\n", declared_effects=("read_only",))
    assert not res.valid
    assert len(res.violations) == 1
    assert res.violations[0].rule_id == "SANDBOX_SYNTAX_ERROR"
    assert res.violations[0].capability == "syntax"


def test_pure_read_only_transform_passes() -> None:
    code = (
        "import json\n"
        "import math\n"
        "import re\n"
        "def transform(path: str) -> list[int]:\n"
        "    with open(path, 'r', encoding='utf-8') as fh:\n"
        "        data = json.loads(fh.read())\n"
        "    return [int(math.sqrt(x)) for x in data if re.match(r'^\\d+$', str(x))]\n"
    )
    res = analyze_python_source(code, declared_effects=("read_only",))
    assert res.valid
    assert res.ok
    assert res.violations == ()


def test_declared_effects_allow_matching_and_flag_undeclared() -> None:
    net_code = "import socket\ns = socket.socket()\n"
    assert analyze_python_source(net_code, declared_effects=("net",)).valid
    assert not analyze_python_source(net_code, declared_effects=("fs_write",)).valid

    fs_code = "from pathlib import Path\nPath('out.txt').write_text('ok')\n"
    assert analyze_python_source(fs_code, declared_effects=("fs_write",)).valid
    assert not analyze_python_source(fs_code, declared_effects=("net",)).valid

    proc_code = "import subprocess\nsubprocess.run(['echo', 'ok'])\n"
    assert analyze_python_source(proc_code, declared_effects=("process",)).valid
    assert not analyze_python_source(proc_code, declared_effects=("net",)).valid

    # Dynamic eval/exec still fails closed even with process declared
    assert not analyze_python_source("eval('1')", declared_effects=("process",)).valid


def test_effect_checker_integration_with_inline_and_external_sources() -> None:
    bad_manifest = {
        "id": "demo.bad_pack",
        "effect_row": ["read_only"],
        "steps": [
            {
                "id": "s1",
                "kind": "det",
                "code": "from subprocess import Popen as p\np(['id'])\n",
            }
        ],
    }
    bad_res = check_manifest_effects(bad_manifest)
    assert not bad_res.ok
    assert any(v.code == "SANDBOX_FORBIDDEN_IMPORT" for v in bad_res.violations)
    assert "process" in bad_res.inferred_effects

    clean_manifest = {
        "id": "demo.clean_pack",
        "effect_row": ["read_only"],
        "steps": [{"id": "s1", "kind": "det"}],
    }
    clean_res = check_manifest_effects(
        clean_manifest,
        source_code="import json\nx = json.loads('{\"a\": 1}')\n",
    )
    assert clean_res.ok
    assert clean_res.violations == ()

    # Pack-level direct helper serialization check
    pack_res = analyze_pack_capabilities(bad_manifest)
    assert not pack_res.valid
    as_dict = pack_res.to_dict()
    assert as_dict["valid"] is False
    assert as_dict["violations"]
