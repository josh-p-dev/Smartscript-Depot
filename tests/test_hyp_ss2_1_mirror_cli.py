"""Real behavioral tests for the live atomic local mirror/pull CLI (HYP-SS2-1 #417)."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from smartscript_depot.bridge.mirror_cli import (
    DEFAULT_MANIFEST_FILENAME,
    MIRROR_CLI_SCHEMA_VERSION,
    compute_manifest_sha384,
    main,
)


def _sha384_bytes(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def _write_pack(root: Path, rel_path: str, content: dict[str, Any]) -> str:
    target = root.joinpath(*rel_path.split("/"))
    target.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(content, sort_keys=True, indent=2).encode("utf-8")
    target.write_bytes(raw)
    return _sha384_bytes(raw)


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    if not root.exists():
        return {}
    return {
        path.relative_to(root).as_posix(): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def _stage_dirs_in(parent: Path) -> list[Path]:
    return [p for p in parent.iterdir() if p.name.startswith(".mirror-stage-")]


def _backup_dirs_in(parent: Path) -> list[Path]:
    return [p for p in parent.iterdir() if p.name.startswith(".mirror-backup-")]


def test_fresh_pull_writes_files_and_sealed_manifest(tmp_path: Path, capsys: Any) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    sha_a = _write_pack(source, "alpha.json", {"id": "alpha", "version": "1.0.0"})
    sha_b = _write_pack(source, "nested/beta.json", {"id": "beta", "version": "2.0.0"})

    rc = main(["pull", str(source), str(dest), "--json"])
    assert rc == 0

    receipt = json.loads(capsys.readouterr().out)
    assert receipt["schema_version"] == MIRROR_CLI_SCHEMA_VERSION
    assert receipt["status"] == "ok"
    assert receipt["dry_run"] is False
    assert receipt["synced_files"] == 2
    assert receipt["added"] == ["alpha.json", "nested/beta.json"]
    assert receipt["updated"] == []
    assert receipt["unchanged"] == []
    assert receipt["removed"] == []
    assert receipt["verified_count"] == 2
    assert len(receipt["manifest_sha384"]) == 96

    assert (dest / "alpha.json").exists()
    assert (dest / "nested" / "beta.json").exists()
    manifest_data = json.loads((dest / DEFAULT_MANIFEST_FILENAME).read_text(encoding="utf-8"))
    assert manifest_data["files"] == {
        "alpha.json": sha_a,
        "nested/beta.json": sha_b,
    }
    assert manifest_data["manifest_sha384"] == receipt["manifest_sha384"]
    assert compute_manifest_sha384(manifest_data) == manifest_data["manifest_sha384"]
    assert _stage_dirs_in(tmp_path) == []
    assert _backup_dirs_in(tmp_path) == []


def test_plain_english_output_for_pull_and_verify(tmp_path: Path, capsys: Any) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    _write_pack(source, "pack.json", {"id": "pack"})

    rc = main([str(source), str(dest)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Mirror CLI: OK" in out
    assert "Synced Files:    1" in out
    assert "Manifest SHA384:" in out

    verify_rc = main(["verify", str(dest)])
    assert verify_rc == 0
    verify_out = capsys.readouterr().out
    assert "Mirror CLI: OK" in verify_out
    assert "Verified Count:  1" in verify_out


def test_idempotent_repeat_pull_update_and_prune(tmp_path: Path, capsys: Any) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    _write_pack(source, "keep.json", {"id": "keep", "v": 1})
    _write_pack(source, "change.json", {"id": "change", "v": 1})
    _write_pack(source, "stale.json", {"id": "stale", "v": 1})

    assert main(["pull", "--source", str(source), "--dest", str(dest), "--json"]) == 0
    capsys.readouterr()

    # Repeat pull without changes is idempotent.
    assert main(["sync", str(source), str(dest), "--json"]) == 0
    repeat_receipt = json.loads(capsys.readouterr().out)
    assert repeat_receipt["added"] == []
    assert repeat_receipt["updated"] == []
    assert repeat_receipt["unchanged"] == ["change.json", "keep.json", "stale.json"]
    assert repeat_receipt["removed"] == []

    # Mutate one file, remove one from source, add one new file.
    _write_pack(source, "change.json", {"id": "change", "v": 2})
    (source / "stale.json").unlink()
    _write_pack(source, "new.json", {"id": "new", "v": 1})

    # Default (no --prune) preserves stale.json in dest.
    assert main(["pull", str(source), str(dest), "--json"]) == 0
    additive_receipt = json.loads(capsys.readouterr().out)
    assert additive_receipt["added"] == ["new.json"]
    assert additive_receipt["updated"] == ["change.json"]
    assert additive_receipt["unchanged"] == ["keep.json"]
    assert additive_receipt["removed"] == []
    assert (dest / "stale.json").exists()

    # With --prune, stale.json is removed.
    assert main(["pull", str(source), str(dest), "--prune", "--json"]) == 0
    prune_receipt = json.loads(capsys.readouterr().out)
    assert prune_receipt["added"] == []
    assert prune_receipt["updated"] == []
    assert prune_receipt["unchanged"] == ["change.json", "keep.json", "new.json"]
    assert prune_receipt["removed"] == ["stale.json"]
    assert not (dest / "stale.json").exists()


def test_dry_run_verifies_without_mutating_dest(tmp_path: Path, capsys: Any) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    _write_pack(source, "alpha.json", {"id": "alpha"})

    rc = main(["pull", str(source), str(dest), "--dry-run", "--json"])
    assert rc == 0
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["status"] == "ok"
    assert receipt["dry_run"] is True
    assert receipt["added"] == ["alpha.json"]
    assert receipt["verified_count"] == 1
    assert not dest.exists()
    assert _stage_dirs_in(tmp_path) == []


def test_fail_closed_on_tampered_source_manifest_leaves_dest_intact(
    tmp_path: Path,
    capsys: Any,
) -> None:
    good_source = tmp_path / "good_source"
    dest = tmp_path / "mirror"
    _write_pack(good_source, "alpha.json", {"id": "alpha", "rev": 1})
    assert main(["pull", str(good_source), str(dest), "--json"]) == 0
    capsys.readouterr()
    before = _snapshot_tree(dest)

    bad_source = tmp_path / "bad_source"
    _write_pack(bad_source, "alpha.json", {"id": "alpha", "rev": 2})
    bad_manifest = tmp_path / "bad-manifest.json"
    bad_manifest.write_text(
        json.dumps({"files": {"alpha.json": "0" * 96}}),
        encoding="utf-8",
    )

    rc = main(
        [
            "pull",
            str(bad_source),
            str(dest),
            "--manifest",
            str(bad_manifest),
            "--json",
        ]
    )
    assert rc != 0
    err = json.loads(capsys.readouterr().err)
    assert err["status"] == "error"
    assert err["error_code"] == "DIGEST_MISMATCH"
    assert _snapshot_tree(dest) == before
    assert _stage_dirs_in(tmp_path) == []
    assert _backup_dirs_in(tmp_path) == []


def test_fail_closed_on_path_traversal_and_absolute_manifest_paths(
    tmp_path: Path,
    capsys: Any,
) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    _write_pack(source, "alpha.json", {"id": "alpha"})

    synthetic_abs = "C" + ":/escape.json"
    for bad_rel in ("../escape.json", "/etc/escape.json", synthetic_abs):
        bad_manifest = tmp_path / "traversal.json"
        bad_manifest.write_text(
            json.dumps({"files": {bad_rel: "a" * 96}}),
            encoding="utf-8",
        )
        rc = main(
            [
                "pull",
                str(source),
                str(dest),
                "--manifest",
                str(bad_manifest),
                "--json",
            ]
        )
        assert rc != 0
        err = json.loads(capsys.readouterr().err)
        assert err["error_code"] == "PATH_TRAVERSAL"
        assert not dest.exists()
        assert _stage_dirs_in(tmp_path) == []


def test_verify_passes_healthy_and_fails_tampered_mirror(tmp_path: Path, capsys: Any) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    _write_pack(source, "alpha.json", {"id": "alpha"})
    assert main(["pull", str(source), str(dest), "--json"]) == 0
    capsys.readouterr()

    assert main(["verify", str(dest), "--json"]) == 0
    ok_receipt = json.loads(capsys.readouterr().out)
    assert ok_receipt["status"] == "ok"
    assert ok_receipt["verified_count"] == 1

    # Tamper mirrored file after sync.
    (dest / "alpha.json").write_text('{"id": "tampered"}', encoding="utf-8")
    assert main(["verify", str(dest), "--json"]) != 0
    err = json.loads(capsys.readouterr().err)
    assert err["status"] == "error"
    assert err["error_code"] == "DIGEST_MISMATCH"


def test_subprocess_cli_end_to_end(tmp_path: Path) -> None:
    source = tmp_path / "source"
    dest = tmp_path / "mirror"
    _write_pack(source, "sub.json", {"id": "sub", "ok": True})

    src_dir = Path(__file__).resolve().parent.parent / "src"
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else str(src_dir)

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "smartscript_depot.bridge.mirror_cli",
            "pull",
            str(source),
            str(dest),
            "--json",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    receipt = json.loads(proc.stdout)
    assert receipt["status"] == "ok"
    assert receipt["synced_files"] == 1
