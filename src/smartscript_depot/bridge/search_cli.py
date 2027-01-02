"""Standalone live pack search and capability discovery CLI.

Pure Python 3.11+ stdlib entry point matching ``trust_cli.py`` conventions:
- Supports both ``search [query...]`` and direct positional query invocation.
- Emits deterministic plain-English output or machine-readable ``--json``.
- Surfaces live FIPS 205 SLH-DSA PQC trust badges against pinned trust stores.
- Fails closed on malformed index manifests, invalid limits, or corrupt trust stores.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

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

__all__ = [
    "PACK_SEARCH_SCHEMA_VERSION",
    "main",
]


def _parse_registry_root(raw: str) -> tuple[str, Path]:
    if "=" not in raw:
        msg = f"Invalid --registry-root value {raw!r}; expected namespace=dir"
        raise ValueError(msg)
    namespace, raw_dir = raw.split("=", 1)
    ns = namespace.strip()
    dir_str = raw_dir.strip()
    if not ns or not dir_str:
        msg = f"Invalid --registry-root value {raw!r}; expected non-empty namespace=dir"
        raise ValueError(msg)
    return ns, Path(dir_str)


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        msg = f"--limit must be a positive integer, got {raw!r}"
        raise ValueError(msg) from exc
    if value <= 0:
        msg = f"--limit must be a positive integer, got {value}"
        raise ValueError(msg)
    return value


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    if as_json:
        payload = {"ok": False, "error_code": error_code, "error": message}
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


def _format_plain(
    query: str,
    total_scanned: int,
    results: Sequence[PackSearchResult],
) -> str:
    if not results:
        if query:
            return f"No matching packs found for {query!r} (scanned {total_scanned} packs)."
        return f"No packs matched the active filters (scanned {total_scanned} packs)."

    lines = [f"Found {len(results)} pack(s) (scanned {total_scanned}):"]
    for item in results:
        lines.append(f"  {item.rank}. {item.pqc_badge} {item.uri} v{item.version}")
        meta_parts: list[str] = []
        if item.capabilities:
            meta_parts.append(f"capabilities: {', '.join(item.capabilities)}")
        if item.tags:
            meta_parts.append(f"tags: {', '.join(item.tags)}")
        if meta_parts:
            lines.append(f"     {' | '.join(meta_parts)}")
        if item.description:
            lines.append(f"     {item.description}")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-search",
        description="Search SmartScript packs and inspect capabilities and PQC trust badges.",
    )
    parser.add_argument(
        "query",
        nargs="*",
        help="Search terms matching pack ID/URI, name, tags, capabilities, effects, or description.",
    )
    parser.add_argument(
        "--index",
        default=None,
        help="Path to a depot index manifest JSON file.",
    )
    parser.add_argument(
        "--packs-dir",
        action="append",
        default=None,
        help="Local pack directory to include (repeatable).",
    )
    parser.add_argument(
        "--registry-root",
        action="append",
        default=None,
        help="Additional PackRegistry root as namespace=dir (repeatable).",
    )
    parser.add_argument(
        "--tag",
        action="append",
        default=None,
        help="Filter packs containing this tag (repeatable).",
    )
    parser.add_argument(
        "--capability",
        "--ability",
        dest="capability",
        action="append",
        default=None,
        help="Filter packs declaring this capability, ability, or effect (repeatable).",
    )
    parser.add_argument(
        "--trust-store",
        default=None,
        help="Path to a trust_cli PQC trust-store JSON envelope.",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing *.pk.json FIPS 205 public keys.",
    )
    parser.add_argument(
        "--revocation-log",
        default=None,
        help="Optional revocation transparency log JSON path.",
    )
    parser.add_argument(
        "--checkpoint",
        default=None,
        help="Optional revocation transparency log checkpoint JSON path.",
    )
    parser.add_argument(
        "--trust-status",
        default=None,
        choices=("verified", "unsigned", "untrusted", "revoked", "invalid"),
        help="Filter packs to an exact PQC verification status.",
    )
    parser.add_argument(
        "--pqc-only",
        "--verified-only",
        dest="pqc_only",
        action="store_true",
        help="Include only packs with verified FIPS 205 PQC signatures.",
    )
    parser.add_argument(
        "--limit",
        default=None,
        help="Optional positive integer limit on returned results.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic machine-readable JSON output.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the standalone pack search and capability discovery CLI."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "search":
        raw_argv = raw_argv[1:]

    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    as_json = bool(args.json)

    try:
        limit = _positive_int(args.limit) if args.limit is not None else None
        reg_roots: list[tuple[str, Path]] = []
        for raw_root in args.registry_root or ():
            reg_roots.append(_parse_registry_root(raw_root))

        packs_dirs = list(args.packs_dir or ())
        if len(packs_dirs) > 1:
            for extra_dir in packs_dirs[1:]:
                pdir = Path(extra_dir)
                if not pdir.is_dir():
                    msg = f"Packs directory not found: {pdir}"
                    raise ValueError(msg)
                if any(pdir.glob("*.json")):
                    reg_roots.append((pdir.name, pdir))
                for subdir in sorted(pdir.iterdir()):
                    if subdir.is_dir() and not subdir.name.startswith(("_", ".")):
                        reg_roots.append((subdir.name, subdir))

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
    except (
        ValueError,
        TypeError,
        OSError,
        TrustStoreError,
        TransparencyLogError,
        CheckpointIntegrityError,
    ) as exc:
        return _emit_error("search_error", str(exc), as_json=as_json)

    if as_json:
        payload: dict[str, Any] = {
            "schema_version": PACK_SEARCH_SCHEMA_VERSION,
            "query": query_text,
            "total_scanned": len(catalog),
            "match_count": len(results),
            "results": [item.to_dict() for item in results],
        }
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(_format_plain(query_text, len(catalog), results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
