"""Tests for BH-SS3-2 1-command community SmartScript pack scaffolder."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
from pathlib import Path

import pytest

from smartscript_depot.bridge.scaffold_cli import (
    MANIFEST_SCHEMA_VERSION,
    main,
    scan_text_for_hygiene_violations,
)
from smartscript_depot.core.dag import load_manifest_from_file
from smartscript_depot.core.registry import PackRegistry

_ETA_PATTERN = re.compile(r"\bETA\b", re.IGNORECASE)
_SECRET_TERMS = ("secret_key", "sk_b64", "private_key", "sk_bytes", "-----BEGIN ")


def _synthetic_win_path() -> str:
    return "C" + ":\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"


def _synthetic_posix_path() -> str:
    return "/" + "Users" + "/" + "alice" + "/" + "project"


def _synthetic_token() -> str:
    return "gh" + "p_" + ("A" * 24)


def test_init_pack_plain_english_and_generated_pytest_passes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_dir = tmp_path / "hello-world"
    rc = main(
        [
            "init-pack",
            "hello-world",
            "--output-dir",
            str(out_dir),
            "--namespace",
            "demo",
            "--description",
            "Friendly greeting pack.",
            "--effect-row",
            "read_only",
            "--author",
            "tester",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "demo/hello-world" in captured.out
    assert "depot://demo/hello-world" in captured.out
    assert "Hygiene Clean: True" in captured.out
    assert "PQC Signable: True" in captured.out
    assert "Signed: False" in captured.out
    assert not _ETA_PATTERN.search(captured.out)

    manifest_path = out_dir / "hello-world.smartscript.json"
    generated_test = out_dir / "test_hello_world.py"
    assert manifest_path.is_file()
    assert (out_dir / "hello_world.py").is_file()
    assert generated_test.is_file()
    assert (out_dir / "README.md").is_file()

    expected_sha = hashlib.sha384(manifest_path.read_bytes()).hexdigest()
    assert expected_sha in captured.out

    manifest = load_manifest_from_file(manifest_path)
    assert manifest.schema_version == MANIFEST_SCHEMA_VERSION
    assert manifest.id == "demo/hello-world"
    assert manifest.metadata["pqc_signable"] is True
    assert manifest.metadata["digest_algorithm"] == "sha384"

    registry = PackRegistry(include_defaults=False, discover_plugins=False)
    registry.register_root("demo", out_dir)
    assert registry.resolve_uri("depot://demo/hello-world").resolve() == manifest_path.resolve()

    for file_path in out_dir.iterdir():
        if file_path.is_file():
            hits = scan_text_for_hygiene_violations(
                file_path.read_text(encoding="utf-8"),
                label=file_path.name,
            )
            assert hits == []

    spec = importlib.util.spec_from_file_location("generated_test_hello_world", generated_test)
    assert spec is not None and spec.loader is not None
    generated_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generated_mod)
    test_funcs = [
        fn
        for name, fn in sorted(vars(generated_mod).items())
        if name.startswith("test_") and callable(fn)
    ]
    assert test_funcs, f"No test_* functions found in {generated_test}"
    for fn in test_funcs:
        fn()


def test_direct_positional_json_output_and_sha384(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_dir = tmp_path / "direct-pack"
    rc = main(
        [
            "direct-pack",
            "--output-dir",
            str(out_dir),
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert not _ETA_PATTERN.search(captured.out)
    payload = json.loads(captured.out)
    assert payload["ok"] is True
    assert payload["pack_id"] == "community/direct-pack"
    assert payload["uri"] == "depot://community/direct-pack"
    assert payload["hygiene_clean"] is True
    assert payload["pqc_signable"] is True
    assert payload["signed"] is False

    manifest_path = out_dir / "direct-pack.smartscript.json"
    expected_sha = hashlib.sha384(manifest_path.read_bytes()).hexdigest()
    assert payload["sha384"] == expected_sha


def test_sign_flag_creates_fips205_sidecar_and_trust_store_without_leaking_secret(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    out_dir = tmp_path / "signed-pack"
    rc = main(
        [
            "init-pack",
            "signed-pack",
            "--output-dir",
            str(out_dir),
            "--namespace",
            "verified",
            "--sign",
            "--json",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert not _ETA_PATTERN.search(captured.out)
    for term in _SECRET_TERMS:
        assert term not in captured.out
        assert term not in captured.err

    payload = json.loads(captured.out)
    assert payload["signed"] is True
    assert payload["pqc_signable"] is True
    assert payload["hygiene_clean"] is True

    sidecar = out_dir / payload["signature_sidecar"]
    trust_store_dir = out_dir / payload["trust_store_dir"]
    pk_file = out_dir / payload["public_key_file"]
    assert sidecar.is_file()
    assert trust_store_dir.is_dir()
    assert pk_file.is_file()
    assert list(trust_store_dir.glob("*.sk.json")) == []

    strict_registry = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trust_store_dir=trust_store_dir,
    )
    strict_registry.register_root("verified", out_dir)
    manifest = strict_registry.load_manifest("depot://verified/signed-pack")
    assert manifest.id == "verified/signed-pack"


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "../escape",
        "foo/bar",
        r"foo\bar",
        "123bad",
        "bad name",
        "class",
    ],
)
def test_rejects_invalid_pack_names(
    tmp_path: Path,
    bad_name: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main([bad_name, "--output-dir", str(tmp_path / "out"), "--json"])
    assert rc == 1
    captured = capsys.readouterr()
    payload = json.loads(captured.err)
    assert payload["ok"] is False


def test_rejects_invalid_effect_row(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(
        [
            "init-pack",
            "bad-effect",
            "--output-dir",
            str(tmp_path / "out"),
            "--effect-row",
            "root_shell",
            "--json",
        ]
    )
    assert rc == 1
    captured = capsys.readouterr()
    assert "effect_row" in captured.err


@pytest.mark.parametrize(
    ("flag", "value"),
    [
        ("--description", _synthetic_win_path()),
        ("--description", _synthetic_posix_path()),
        ("--description", _synthetic_token()),
        ("--author", _synthetic_win_path()),
        ("--author", _synthetic_token()),
    ],
)
def test_rejects_hygiene_violations_in_metadata_before_writing(
    tmp_path: Path,
    flag: str,
    value: str,
) -> None:
    out_dir = tmp_path / "dirty"
    rc = main(["init-pack", "dirty-pack", "--output-dir", str(out_dir), flag, value])
    assert rc == 1
    assert not out_dir.exists()


def test_rejects_existing_files_without_force_and_allows_force(tmp_path: Path) -> None:
    out_dir = tmp_path / "repeat-pack"
    assert main(["init-pack", "repeat-pack", "--output-dir", str(out_dir)]) == 0
    assert main(["init-pack", "repeat-pack", "--output-dir", str(out_dir)]) == 1
    assert (
        main(
            [
                "init-pack",
                "repeat-pack",
                "--output-dir",
                str(out_dir),
                "--description",
                "Updated description.",
                "--force",
            ]
        )
        == 0
    )
    manifest = json.loads((out_dir / "repeat-pack.smartscript.json").read_text(encoding="utf-8"))
    assert manifest["description"] == "Updated description."
