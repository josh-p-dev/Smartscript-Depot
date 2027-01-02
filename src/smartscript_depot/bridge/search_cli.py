"""Standalone live pack search and capability discovery CLI."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    ArgDef,
    CliSpec,
    emit_json_or_text,
    parse_registry_root,
    positive_int,
    run_cli_main,
)
from smartscript_depot.bridge.trust_cli import TrustStoreError
from smartscript_depot.feed.index_manifest import (
    PACK_SEARCH_SCHEMA_VERSION,
    PackSearchResult,
    discover_pack_catalog,
    search_index_packs,
)
from smartscript_depot.security.revocation_transparency_log import (
    CheckpointIntegrityError,
    TransparencyLogError,
)

__all__ = ["PACK_SEARCH_SCHEMA_VERSION", "main"]

_CLI_ARGS: tuple[ArgDef, ...] = (
    (("query",), {"nargs": "*", "help": "Search terms matching pack ID/URI, name, tags, capabilities, effects, or description."}),
    (("--index",), {"default": None, "help": "Path to a depot index manifest JSON file."}),
    (("--packs-dir",), {"action": "append", "default": None, "help": "Local pack directory to include (repeatable)."}),
    (("--tag",), {"action": "append", "default": None, "help": "Filter packs containing this tag (repeatable)."}),
    (("--capability", "--ability"), {"dest": "capability", "action": "append", "default": None, "help": "Filter packs declaring this capability, ability, or effect (repeatable)."}),
    (("--trust-store",), {"default": None, "help": "Path to a trust_cli PQC trust-store JSON envelope."}),
    (("--trust-store-dir",), {"default": None, "help": "Directory containing *.pk.json FIPS 205 public keys."}),
    (("--revocation-log",), {"default": None, "help": "Optional revocation transparency log JSON path."}),
    (("--checkpoint",), {"default": None, "help": "Optional revocation transparency log checkpoint JSON path."}),
    (("--trust-status",), {"default": None, "choices": ("verified", "unsigned", "untrusted", "revoked", "invalid"), "help": "Filter packs to an exact PQC verification status."}),
    (("--pqc-only", "--verified-only"), {"dest": "pqc_only", "action": "store_true", "help": "Include only packs with verified FIPS 205 PQC signatures."}),
    (("--limit",), {"default": None, "help": "Optional positive integer limit on returned results."}),
)


def _format_plain(query: str, total_scanned: int, results: Sequence[PackSearchResult]) -> str:
    if not results:
        return f"No matching packs found for {query!r} (scanned {total_scanned} packs)." if query else f"No packs matched the active filters (scanned {total_scanned} packs)."
    lines = [f"Found {len(results)} pack(s) (scanned {total_scanned}):"]
    for item in results:
        lines.append(f"  {item.rank}. {item.pqc_badge} {item.uri} v{item.version}")
        meta = [f"{k}: {', '.join(v)}" for k, v in (("capabilities", item.capabilities), ("tags", item.tags)) if v]
        if meta:
            lines.append(f"     {' | '.join(meta)}")
        if item.description:
            lines.append(f"     {item.description}")
    return "\n".join(lines)


def _handle_search(args: argparse.Namespace) -> int:
    limit = positive_int(args.limit, "--limit") if args.limit is not None else None
    reg_roots: list[tuple[str, Path]] = [parse_registry_root(r) for r in args.registry_root or ()]
    packs_dirs = list(args.packs_dir or ())
    for extra_dir in packs_dirs[1:]:
        pdir = Path(extra_dir)
        if not pdir.is_dir():
            msg = f"Packs directory not found: {pdir}"
            raise ValueError(msg)
        if any(pdir.glob("*.json")):
            reg_roots.append((pdir.name, pdir))
        reg_roots.extend((sd.name, sd) for sd in sorted(pdir.iterdir()) if sd.is_dir() and not sd.name.startswith(("_", ".")))

    primary_packs_dir = packs_dirs[0] if packs_dirs else None
    catalog = discover_pack_catalog(
        packs_dir=primary_packs_dir,
        registry_roots=reg_roots or None,
        index_path=args.index,
        include_defaults=args.index is None and primary_packs_dir is None and not reg_roots,
        trust_store_path=args.trust_store,
        trust_store_dir=args.trust_store_dir,
        revocation_log=args.revocation_log,
        checkpoint=args.checkpoint,
    )
    query_text = " ".join(args.query).strip()
    results = search_index_packs(
        query_text,
        packs=catalog,
        tags=args.tag,
        capabilities=args.capability,
        trust_status=args.trust_status,
        pqc_only=bool(args.pqc_only),
        limit=limit,
    )
    payload: dict[str, Any] = {
        "schema_version": PACK_SEARCH_SCHEMA_VERSION,
        "query": query_text,
        "total_scanned": len(catalog),
        "match_count": len(results),
        "results": [item.to_dict() for item in results],
    }
    emit_json_or_text(
        payload,
        as_json=bool(args.json),
        plain_formatter=lambda _p: _format_plain(query_text, len(catalog), results),
    )
    return 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-search",
    description="Search SmartScript packs and inspect capabilities and PQC trust badges.",
    handler=_handle_search,
    subcommand="search",
    args=_CLI_ARGS,
    add_registry_root=True,
    add_json=True,
    error_types=(ValueError, TypeError, OSError, TrustStoreError, TransparencyLogError, CheckpointIntegrityError),
    default_error_code="search_error",
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone pack search and capability discovery CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
