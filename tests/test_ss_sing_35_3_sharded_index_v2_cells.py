"""Tests for ``_sharded_index_v2_cells`` decomposition and ``verify_changed_shards_v2``."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from smartscript_depot.core.canonical import canonical_json_bytes, sha256_canonical
from smartscript_depot.feed import sharded_index_v2
from smartscript_depot.feed._sharded_index_v2_cells import (
    builder as cells_builder,
)
from smartscript_depot.feed._sharded_index_v2_cells import (
    models as cells_models,
)
from smartscript_depot.feed._sharded_index_v2_cells import (
    verifier as cells_verifier,
)
from smartscript_depot.feed.sharded_index_v2 import (
    IncrementalShardVerificationReport,
    _attach_digests,
    build_sharded_depot_index_v2,
    sha384_canonical,
    verify_changed_shards_v2,
    write_sharded_depot_index_v2,
)

FIXED_UTC = "2027-01-01T00:00:00Z"
ORIGINAL_PUBLIC_EXPORTS = frozenset(
    {
        "DEPOT_INDEX_SHARD_V2_SCHEMA_VERSION",
        "DEPOT_INDEX_V2_SCHEMA_VERSION",
        "ShardDelta",
        "ShardVerificationReport",
        "ShardedIndexVerificationReport",
        "build_sharded_depot_index_v2",
        "compute_shard_delta",
        "load_single_shard_v2",
        "namespace_for_rel_path",
        "profile_sharded_index_cold_start",
        "search_sharded_index_v2_fast",
        "sha384_canonical",
        "verify_shard_manifest",
        "verify_sharded_depot_index_v2",
        "write_sharded_depot_index_v2",
    }
)


def _write_pack(root: Path, rel_path: str, payload: dict[str, object]) -> Path:
    target = root / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def _seed_depot(packs_dir: Path) -> None:
    for ns in ("alpha", "beta", "gamma"):
        _write_pack(
            packs_dir,
            f"{ns}/{ns}_0.smartscript.json",
            {
                "id": f"{ns}/{ns}_0",
                "version": "1.0.0",
                "schema_version": "smartscript.v2",
                "abilities": ["scan"],
                "updated_utc": FIXED_UTC,
            },
        )


def _recompute_root(root_manifest: dict[str, object], *, hmac_key: str | None = None) -> dict[str, object]:
    rebuilt = copy.deepcopy(root_manifest)
    rebuilt.pop("signature", None)
    rebuilt.pop("sha256_canonical", None)
    rebuilt.pop("sha384_canonical", None)
    shards = rebuilt["shards"]
    assert isinstance(shards, dict)
    rebuilt["etag"] = sha256_canonical(shards)
    rebuilt["shard_count"] = len(shards)
    rebuilt["pack_count"] = sum(int(desc["pack_count"]) for desc in shards.values())
    return _attach_digests(rebuilt, hmac_key=hmac_key)


def _write_root_json(index_dir: Path, root_manifest: dict[str, object]) -> None:
    root_only = {k: v for k, v in root_manifest.items() if k != "shard_manifests"}
    (index_dir / "index.v2.json").write_bytes(canonical_json_bytes(root_only))


def _flip_hex(value: str) -> str:
    return ("f" if value[0] != "f" else "0") + value[1:]


def test_facade_loc_ceiling_exports_and_cells_layout() -> None:
    feed_dir = Path(sharded_index_v2.__file__).resolve().parent
    facade_path = feed_dir / "sharded_index_v2.py"
    cells_dir = feed_dir / "_sharded_index_v2_cells"

    facade_text = facade_path.read_text(encoding="utf-8")
    assert len(facade_text.splitlines()) <= 450
    for cell_name in ("__init__.py", "models.py", "builder.py", "verifier.py"):
        cell_path = cells_dir / cell_name
        assert cell_path.is_file()
        assert "import fractalpus" not in cell_path.read_text(encoding="utf-8")
    assert "import fractalpus" not in facade_text

    exported = set(sharded_index_v2.__all__)
    assert ORIGINAL_PUBLIC_EXPORTS.issubset(exported)
    assert "verify_changed_shards_v2" in exported
    assert "IncrementalShardVerificationReport" in exported

    assert sharded_index_v2.sha384_canonical is cells_models.sha384_canonical
    assert sharded_index_v2.build_sharded_depot_index_v2 is cells_builder.build_sharded_depot_index_v2
    assert sharded_index_v2.verify_shard_manifest is cells_verifier.verify_shard_manifest
    assert sharded_index_v2.verify_changed_shards_v2 is cells_verifier.verify_changed_shards_v2


def test_verify_changed_shards_skips_reading_unchanged_shards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)

    baseline = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(baseline, index_dir)

    _write_pack(
        packs_dir,
        "alpha/alpha_0.smartscript.json",
        {
            "id": "alpha/alpha_0",
            "version": "1.1.0",
            "schema_version": "smartscript.v2",
            "abilities": ["scan", "autofix"],
            "updated_utc": FIXED_UTC,
        },
    )
    updated = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(updated, index_dir)

    # Remove untouched shard files completely to prove fast-path never touches them.
    (index_dir / "shards" / "beta.index.v2.json").unlink()
    (index_dir / "shards" / "gamma.index.v2.json").unlink()

    reads: list[str] = []
    real_read_text = Path.read_text

    def _tracking_read_text(self: Path, *args: object, **kwargs: object) -> str:
        reads.append(self.name)
        return real_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", _tracking_read_text)

    report = verify_changed_shards_v2(index_dir, baseline, packs_dir=packs_dir)
    assert isinstance(report, IncrementalShardVerificationReport)
    assert report.ok is True
    assert report.errors == ()
    assert report.verified_shards == 1
    assert report.skipped_shards == 2
    assert report.verified_namespaces == ("alpha",)
    assert report.skipped_namespaces == ("beta", "gamma")
    assert report.removed_namespaces == ()
    assert report.shard_count == 3
    assert report.etag == updated["etag"]

    assert "alpha.index.v2.json" in reads
    assert "alpha_0.smartscript.json" in reads
    assert "beta.index.v2.json" not in reads
    assert "gamma.index.v2.json" not in reads
    assert "beta_0.smartscript.json" not in reads
    assert "gamma_0.smartscript.json" not in reads


def test_verify_changed_shards_handles_explicit_mode_hmac_and_zero_changes(
    tmp_path: Path,
) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    key = "test-incremental-hmac-key"
    _seed_depot(packs_dir)

    baseline = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC, hmac_key=key)
    write_sharded_depot_index_v2(baseline, index_dir)
    root_only_baseline = json.loads((index_dir / "index.v2.json").read_text(encoding="utf-8"))

    # Zero-change pass skips all shards even when shard files are absent.
    for ns in ("alpha", "beta", "gamma"):
        (index_dir / "shards" / f"{ns}.index.v2.json").unlink()
    noop = verify_changed_shards_v2(
        index_dir,
        root_only_baseline,
        hmac_key=key,
        require_signature=True,
    )
    assert noop.ok is True
    assert noop.verified_shards == 0
    assert noop.skipped_shards == 3
    assert noop.skipped_namespaces == ("alpha", "beta", "gamma")

    # Mutate alpha and verify with explicit changed_namespaces + HMAC.
    _write_pack(
        packs_dir,
        "alpha/alpha_0.smartscript.json",
        {
            "id": "alpha/alpha_0",
            "version": "2.0.0",
            "schema_version": "smartscript.v2",
            "abilities": ["scan"],
            "updated_utc": FIXED_UTC,
        },
    )
    updated = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC, hmac_key=key)
    write_sharded_depot_index_v2(updated, index_dir)
    (index_dir / "shards" / "beta.index.v2.json").unlink()
    (index_dir / "shards" / "gamma.index.v2.json").unlink()

    report = verify_changed_shards_v2(
        index_dir,
        root_only_baseline,
        changed_namespaces=["alpha"],
        hmac_key=key,
        require_signature=True,
    )
    assert report.ok is True
    assert report.verified_shards == 1
    assert report.skipped_shards == 2

    bad_sig = verify_changed_shards_v2(
        index_dir,
        root_only_baseline,
        changed_namespaces=["alpha"],
        hmac_key="wrong-key",
        require_signature=True,
    )
    assert bad_sig.ok is False


def test_verify_changed_shards_detects_new_and_removed_namespaces(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)
    baseline = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)

    (packs_dir / "gamma" / "gamma_0.smartscript.json").unlink()
    _write_pack(
        packs_dir,
        "delta/delta_0.smartscript.json",
        {
            "id": "delta/delta_0",
            "version": "0.1.0",
            "schema_version": "smartscript.v2",
            "updated_utc": FIXED_UTC,
        },
    )
    updated = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(updated, index_dir)
    (index_dir / "shards" / "alpha.index.v2.json").unlink()
    (index_dir / "shards" / "beta.index.v2.json").unlink()

    report = verify_changed_shards_v2(index_dir, baseline)
    assert report.ok is True
    assert report.verified_namespaces == ("delta",)
    assert report.skipped_namespaces == ("alpha", "beta")
    assert report.removed_namespaces == ("gamma",)
    assert report.verified_shards == 1
    assert report.skipped_shards == 2


def test_adversarial_tampered_changed_shard_pack_digest_fails_closed(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)
    baseline = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)

    _write_pack(
        packs_dir,
        "alpha/alpha_0.smartscript.json",
        {
            "id": "alpha/alpha_0",
            "version": "1.2.0",
            "schema_version": "smartscript.v2",
            "updated_utc": FIXED_UTC,
        },
    )
    updated = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(updated, index_dir)

    # Case 1: tamper packs[0].sha256 inside changed shard manifest without updating digests.
    shard_path = index_dir / "shards" / "alpha.index.v2.json"
    shard_obj = json.loads(shard_path.read_text(encoding="utf-8"))
    original_sha = shard_obj["packs"][0]["sha256"]
    shard_obj["packs"][0]["sha256"] = _flip_hex(original_sha)
    shard_path.write_bytes(canonical_json_bytes(shard_obj))

    report_raw = verify_changed_shards_v2(index_dir, baseline)
    assert report_raw.ok is False
    assert any("alpha" in err for err in report_raw.errors)

    # Case 2: tamper packs[0].sha256 AND recompute shard digests, leaving root binding stale.
    shard_obj["etag"] = sha256_canonical(shard_obj["packs"])
    shard_obj.pop("sha256_canonical", None)
    shard_obj.pop("sha384_canonical", None)
    _attach_digests(shard_obj, hmac_key=None)
    shard_path.write_bytes(canonical_json_bytes(shard_obj))

    report_rehashed = verify_changed_shards_v2(index_dir, baseline)
    assert report_rehashed.ok is False
    assert any("mismatch" in err for err in report_rehashed.errors)

    # Case 3: restore valid shard manifest, tamper actual pack file on disk with packs_dir passed.
    write_sharded_depot_index_v2(updated, index_dir)
    _write_pack(
        packs_dir,
        "alpha/alpha_0.smartscript.json",
        {
            "id": "alpha/alpha_0",
            "version": "9.9.9-evil",
            "schema_version": "smartscript.v2",
            "updated_utc": FIXED_UTC,
        },
    )
    report_pack = verify_changed_shards_v2(index_dir, baseline, packs_dir=packs_dir)
    assert report_pack.ok is False
    assert any("pack digest mismatch" in err for err in report_pack.errors)


@pytest.mark.parametrize("forged_field", ["etag", "sha384_canonical", "sha256_canonical"])
@pytest.mark.parametrize("recompute_root", [False, True])
def test_adversarial_forged_unchanged_shard_root_binding_fails_closed(
    tmp_path: Path,
    forged_field: str,
    recompute_root: bool,
) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)
    baseline = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)

    _write_pack(
        packs_dir,
        "alpha/alpha_0.smartscript.json",
        {
            "id": "alpha/alpha_0",
            "version": "1.1.0",
            "schema_version": "smartscript.v2",
            "updated_utc": FIXED_UTC,
        },
    )
    updated = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(updated, index_dir)

    forged_root = copy.deepcopy(updated)
    forged_root["shards"]["beta"][forged_field] = _flip_hex(
        forged_root["shards"]["beta"][forged_field]
    )
    if recompute_root:
        forged_root = _recompute_root(forged_root)
    _write_root_json(index_dir, forged_root)

    # Under explicit changed_namespaces=["alpha"], ANY forged binding on beta fails closed.
    report_explicit = verify_changed_shards_v2(
        index_dir,
        baseline,
        changed_namespaces=["alpha"],
    )
    assert report_explicit.ok is False
    expected_tokens = (forged_field,) if recompute_root else (forged_field, "etag: mismatch")
    assert any(token in err for err in report_explicit.errors for token in expected_tokens)

    # Under auto-detect mode, forging sha384_canonical/sha256_canonical with unchanged etag
    # OR forging etag without recomputing root digests MUST fail closed.
    if not recompute_root or forged_field != "etag":
        report_auto = verify_changed_shards_v2(index_dir, baseline)
        assert report_auto.ok is False
        assert any(token in err for err in report_auto.errors for token in expected_tokens)


def test_adversarial_edge_cases_fail_closed(tmp_path: Path) -> None:
    packs_dir = tmp_path / "packs"
    index_dir = tmp_path / "index"
    _seed_depot(packs_dir)
    baseline = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(baseline, index_dir)

    # Traversal namespace in changed_namespaces fails closed.
    assert verify_changed_shards_v2(index_dir, baseline, changed_namespaces=["../evil"]).ok is False

    # Tampered baseline fails closed.
    bad_baseline = copy.deepcopy(baseline)
    bad_baseline["sha384_canonical"] = _flip_hex(bad_baseline["sha384_canonical"])
    assert verify_changed_shards_v2(index_dir, bad_baseline).ok is False

    # Missing declared changed shard fails closed.
    (index_dir / "shards" / "alpha.index.v2.json").unlink()
    missing = verify_changed_shards_v2(index_dir, baseline, changed_namespaces=["alpha"])
    assert missing.ok is False
    assert any("missing" in err for err in missing.errors)

    # Unexpected new shard not listed in explicit changed_namespaces fails closed.
    _write_pack(
        packs_dir,
        "omega/omega_0.smartscript.json",
        {"id": "omega/omega_0", "version": "1.0.0", "updated_utc": FIXED_UTC},
    )
    with_omega = build_sharded_depot_index_v2(packs_dir, generated_utc=FIXED_UTC)
    write_sharded_depot_index_v2(with_omega, index_dir)
    unlisted = verify_changed_shards_v2(index_dir, baseline, changed_namespaces=["alpha"])
    assert unlisted.ok is False
    assert any("unexpected new shard" in err for err in unlisted.errors)

    # Check sha384_canonical consistency.
    assert len(sha384_canonical({"k": "v"})) == 96
