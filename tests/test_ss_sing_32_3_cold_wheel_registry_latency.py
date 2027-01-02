"""Behavioral and latency tests for PackRegistry lazy mtime-fingerprinted index cache.

Issue #562 (SS-SING-32-3): Optimize Cold-Wheel PackRegistry Indexing & Discovery Latency.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from smartscript_depot.core import _registry_index_cache as cache_mod
from smartscript_depot.core.registry import (
    EntryPointAirlockError,
    PackNotFoundError,
    PackRegistry,
    PackTrustError,
    validate_entry_point_path,
)
from smartscript_depot.verification.pqc_envelope import sign_pack_envelope
from smartscript_depot.verification.pqc_slh_dsa import generate_keypair


def _write_pack(
    directory: Path,
    rel_name: str,
    pack_id: str,
    *,
    version: str = "1.0.0",
    ability: str = "test_ability",
    extra: dict[str, Any] | None = None,
) -> Path:
    path = directory / rel_name
    path.parent.mkdir(parents=True, exist_ok=True)
    doc: dict[str, Any] = {
        "schema_version": "smartscript.v2",
        "id": pack_id,
        "name": f"Pack {pack_id}",
        "version": version,
        "ability": ability,
        "steps": [
            {
                "id": "s0",
                "kind": "det",
                "params": {"action": "noop"},
            }
        ],
    }
    if extra:
        doc.update(extra)
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    return path


def _make_registry(roots: dict[str, Path], *, pqc_strict: bool = False) -> PackRegistry:
    reg = PackRegistry(include_defaults=False, discover_plugins=False, pqc_strict=pqc_strict)
    for ns, root in roots.items():
        reg.register_root(ns, root)
    return reg


def test_single_uri_lookup_skips_manifest_parsing_and_unrelated_namespaces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    alpha = tmp_path / "alpha"
    beta = tmp_path / "beta"
    for i in range(15):
        _write_pack(alpha, f"p{i}.smartscript.json", f"alpha/p{i}")
        _write_pack(beta, f"b{i}.smartscript.json", f"beta/b{i}")

    parse_calls: list[Path] = []
    real_parse = cache_mod._parse_pack_metadata

    def spy_parse(path: Path) -> tuple[str | None, str, str]:
        parse_calls.append(path)
        return real_parse(path)

    monkeypatch.setattr(cache_mod, "_parse_pack_metadata", spy_parse)

    reg = _make_registry({"alpha": alpha, "beta": beta})
    resolved_cold = reg.resolve_uri("depot://alpha/p7")
    assert resolved_cold == alpha / "p7.smartscript.json"
    assert parse_calls == []

    cold_stats = reg.discovery_telemetry()
    assert cold_stats["manifests_parsed"] == 0
    assert cold_stats["resolve_misses"] == 1
    assert cold_stats["resolve_hits"] == 0
    assert cold_stats["indexed_roots"] == 1
    assert cold_stats["elapsed_ms"] >= 0.0

    # Warm single-URI lookup hits cache with zero parsing and zero extra root index builds.
    resolved_warm = reg.resolve_uri("depot://alpha/p3")
    assert resolved_warm == alpha / "p3.smartscript.json"
    assert parse_calls == []

    warm_stats = reg.index_stats()
    assert warm_stats["resolve_hits"] == 1
    assert warm_stats["resolve_misses"] == 1
    assert warm_stats["manifests_parsed"] == 0
    assert warm_stats["indexed_roots"] == 1
    assert warm_stats["indexed_uris"] >= 15
    assert warm_stats["invalidations"] == 0

    # Missing URI in warm namespace is an O(1) miss with zero manifest parsing.
    with pytest.raises(PackNotFoundError):
        reg.resolve_uri("depot://alpha/does_not_exist")
    after_miss = reg.discovery_telemetry()
    assert after_miss["resolve_hits"] == 2
    assert after_miss["manifests_parsed"] == 0


def test_list_packs_warm_hit_and_partial_invalidation_only_reparses_changed_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ns_dir = tmp_path / "lib"
    target_path = _write_pack(ns_dir, "target.smartscript.json", "lib/target", version="1.0.0")
    for i in range(12):
        _write_pack(ns_dir, f"other_{i}.smartscript.json", f"lib/other_{i}")

    parsed_files: list[str] = []
    real_loads = json.loads

    def spy_loads(raw: str | bytes | bytearray, *args: Any, **kwargs: Any) -> Any:
        parsed_files.append(str(raw)[:80])
        return real_loads(raw, *args, **kwargs)

    monkeypatch.setattr(json, "loads", spy_loads)

    reg = _make_registry({"lib": ns_dir})

    # Cold list parses every pack once.
    first = reg.list_packs()
    assert len(first) == 13
    assert len(parsed_files) == 13
    stats_1 = reg.discovery_telemetry()
    assert stats_1["list_misses"] == 1
    assert stats_1["list_hits"] == 0
    assert stats_1["manifests_parsed"] == 13

    # Caller mutation must not poison the cached snapshot.
    first[0]["version"] = "999.0.0"
    first.append({"uri": "depot://lib/injected"})

    # Warm list performs zero JSON parses.
    parsed_files.clear()
    second = reg.list_packs()
    assert len(second) == 13
    assert all(item["version"] != "999.0.0" for item in second)
    assert parsed_files == []
    stats_2 = reg.discovery_telemetry()
    assert stats_2["list_hits"] == 1
    assert stats_2["invalidations"] == 0
    assert stats_2["manifests_parsed"] == 13

    # Modify a single pack (different length + bumped mtime_ns for coarse FS safety).
    _write_pack(
        ns_dir,
        "target.smartscript.json",
        "lib/target",
        version="2.3.4",
        ability="updated_ability",
        extra={"description": "expanded payload to ensure size change"},
    )
    current_stat = os.stat(target_path)
    os.utime(target_path, ns=(current_stat.st_atime_ns, current_stat.st_mtime_ns + 1_000_000))

    parsed_files.clear()
    third = reg.list_packs()
    assert len(third) == 13
    assert len(parsed_files) == 1
    updated = next(item for item in third if item["id"] == "lib/target")
    assert updated["version"] == "2.3.4"
    assert updated["ability"] == "updated_ability"
    stats_3 = reg.discovery_telemetry()
    assert stats_3["invalidations"] >= 1
    assert stats_3["manifests_parsed"] == 14


def test_auto_invalidation_on_add_modify_and_delete(tmp_path: Path) -> None:
    ns_dir = tmp_path / "dynamic"
    existing = _write_pack(ns_dir, "alpha.smartscript.json", "dynamic/alpha", version="1.0.0")
    reg = _make_registry({"dynamic": ns_dir})

    assert reg.resolve_uri("depot://dynamic/alpha") == existing
    assert len(reg.list_packs()) == 1
    base_invalidations = reg.discovery_telemetry()["invalidations"]

    # 1. Addition
    added = _write_pack(ns_dir, "beta.smartscript.json", "dynamic/beta", version="1.1.0")
    assert reg.resolve_uri("depot://dynamic/beta") == added
    after_add = reg.discovery_telemetry()
    assert after_add["invalidations"] > base_invalidations
    assert {p["id"] for p in reg.list_packs()} == {"dynamic/alpha", "dynamic/beta"}

    # 2. Modification (same-length content with explicit mtime_ns bump simulating same-second write)
    before_mod_inv = reg.discovery_telemetry()["invalidations"]
    old_st = os.stat(added)
    _write_pack(ns_dir, "beta.smartscript.json", "dynamic/beta", version="1.2.0")
    os.utime(added, ns=(old_st.st_atime_ns, old_st.st_mtime_ns + 500_000))
    beta_entry = next(p for p in reg.list_packs() if p["id"] == "dynamic/beta")
    assert beta_entry["version"] == "1.2.0"
    assert reg.discovery_telemetry()["invalidations"] > before_mod_inv

    # 3. Atomic same-second replacement via os.replace (different inode, same length)
    before_rep_inv = reg.discovery_telemetry()["invalidations"]
    tmp_swap = ns_dir / ".beta.tmp"
    _write_pack(ns_dir, ".beta.tmp", "dynamic/beta", version="1.3.0")
    os.replace(tmp_swap, added)
    beta_replaced = next(p for p in reg.list_packs() if p["id"] == "dynamic/beta")
    assert beta_replaced["version"] == "1.3.0"
    assert reg.discovery_telemetry()["invalidations"] > before_rep_inv

    # 4. Deletion
    before_del_inv = reg.discovery_telemetry()["invalidations"]
    added.unlink()
    with pytest.raises(PackNotFoundError):
        reg.resolve_uri("depot://dynamic/beta")
    assert [p["id"] for p in reg.list_packs()] == ["dynamic/alpha"]
    assert reg.discovery_telemetry()["invalidations"] > before_del_inv


def test_candidate_resolution_priority_matches_legacy_contract(tmp_path: Path) -> None:
    ns_dir = tmp_path / "prio"
    p_dir_manifest = _write_pack(ns_dir, "tool/manifest.smartscript.json", "prio/tool_dir")
    p_json = _write_pack(ns_dir, "tool.json", "prio/tool_json")
    p_smart = _write_pack(ns_dir, "tool.smartscript.json", "prio/tool_smart")

    reg = _make_registry({"prio": ns_dir})
    # Tier 1: .smartscript.json wins
    assert reg.resolve_uri("depot://prio/tool") == p_smart
    # Tier 2: .json wins over dir/manifest.smartscript.json
    p_smart.unlink()
    assert reg.resolve_uri("depot://prio/tool") == p_json
    # Tier 3: dir/manifest.smartscript.json fallback
    p_json.unlink()
    assert reg.resolve_uri("depot://prio/tool") == p_dir_manifest


def test_airlock_and_pqc_strict_enforcement_remain_intact(tmp_path: Path) -> None:
    pack_dir = tmp_path / "packs"
    outside_dir = tmp_path / "outside"
    pack_dir.mkdir()
    outside_dir.mkdir()

    pk, sk = generate_keypair(
        "slh-dsa-shake-256f",
        sk_seed=bytes(range(1, 33)),
        sk_prf=bytes(range(33, 65)),
        pk_seed=bytes(range(65, 97)),
    )
    reg = PackRegistry(
        include_defaults=False,
        discover_plugins=False,
        pqc_strict=True,
        trusted_keys={"k-test": pk},
    )
    reg.register_root("sec", pack_dir)

    # Traversal in URI rejected before/at airlock
    with pytest.raises(EntryPointAirlockError):
        reg.verify_pack_path("depot://sec/../outside/evil.smartscript.json")

    # Disallowed suffix rejected by airlock
    bad_suffix = pack_dir / "bad.txt"
    bad_suffix.write_text("not json", encoding="utf-8")
    with pytest.raises(EntryPointAirlockError):
        validate_entry_point_path("bad.txt", pack_root=pack_dir)

    # Unsigned pack rejected by PQC strict gate
    _write_pack(pack_dir, "unsigned.smartscript.json", "sec/unsigned")
    with pytest.raises(PackTrustError):
        reg.verify_pack_path("depot://sec/unsigned")

    # Valid signed pack passes both airlock and PQC trust gate
    signed_path = _write_pack(pack_dir, "signed.smartscript.json", "sec/signed")
    raw_bytes = signed_path.read_bytes()
    env = sign_pack_envelope(raw_bytes, secret_key=sk, key_id="k-test", deterministic=True)
    env_path = signed_path.with_suffix(signed_path.suffix + ".envelope.json")
    env_path.write_text(json.dumps(env.to_dict()), encoding="utf-8")
    assert reg.verify_pack_path("depot://sec/signed") == signed_path

    # Symlink escaping pack root rejected by airlock (when OS permits symlinks)
    outside_pack = _write_pack(outside_dir, "escape.smartscript.json", "sec/escape")
    symlink_path = pack_dir / "escape.smartscript.json"
    try:
        symlink_path.symlink_to(outside_pack)
    except OSError:
        pytest.skip("OS policy does not allow creating symlinks in test environment")
    with pytest.raises(EntryPointAirlockError):
        reg.verify_pack_path("depot://sec/escape")


def test_warm_discovery_latency_beats_cold_with_perf_counter(tmp_path: Path) -> None:
    ns_dir = tmp_path / "bench"
    pack_count = 120
    filler = "x" * 1024
    for i in range(pack_count):
        _write_pack(
            ns_dir,
            f"pack_{i:03d}.smartscript.json",
            f"bench/pack_{i:03d}",
            extra={"description": filler},
        )

    reg = _make_registry({"bench": ns_dir})

    t_cold_start = time.perf_counter()
    cold_packs = reg.list_packs()
    cold_uri = reg.resolve_uri("depot://bench/pack_099")
    cold_ms = (time.perf_counter() - t_cold_start) * 1000.0

    assert len(cold_packs) == pack_count
    assert cold_uri == ns_dir / "pack_099.smartscript.json"

    warm_samples_ms: list[float] = []
    for _ in range(5):
        t_warm_start = time.perf_counter()
        warm_packs = reg.list_packs()
        warm_uri = reg.resolve_uri("depot://bench/pack_099")
        warm_samples_ms.append((time.perf_counter() - t_warm_start) * 1000.0)
        assert len(warm_packs) == pack_count
        assert warm_uri == cold_uri

    warm_median_ms = sorted(warm_samples_ms)[len(warm_samples_ms) // 2]
    stats = reg.discovery_telemetry()
    assert stats["list_misses"] == 1
    assert stats["list_hits"] == 5
    assert stats["manifests_parsed"] == pack_count
    assert stats["resolve_hits"] == 6
    assert stats["elapsed_ms"] >= 0.0
    assert stats["total_elapsed_ms"] > 0.0
    assert warm_median_ms < cold_ms, (
        f"Expected warm median ({warm_median_ms:.3f}ms) < cold ({cold_ms:.3f}ms)"
    )
