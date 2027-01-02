"""Live deterministic pack lockfile CLI backed by SHA-384 and FIPS 205 SLH-DSA.

Provides two fail-closed subcommands operating on atomic on-disk JSON lockfiles:
  - ``lock``: scan a packs directory and atomically write a deterministic lockfile
  - ``verify-lock``: fail-closed verification of digests, versions, and FIPS 205 attestations
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    ArgDef,
    CliSpec,
    SubparserSpec,
    atomic_write_bytes,
    canonical_json_bytes,
    emit_error,
    emit_json_or_text,
    run_cli_main,
)
from smartscript_depot.feed.attestation import (
    LOCKFILE_SCHEMA_VERSION,
    build_pack_lockfile,
    verify_pack_lockfile,
)

DEFAULT_LOCKFILE_PATH = Path("packs.lock.json")

_COMMON_ARGS: tuple[ArgDef, ...] = (
    (("--packs-dir",), {"required": True}),
    (("--pqc-strict",), {"action": "store_true"}),
    (("--trust-store-dir",), {"default": None}),
    (("--trust-store",), {"default": None}),
    (("--revocation-log",), {"default": None}),
    (("--checkpoint",), {"default": None}),
)

__all__ = ["DEFAULT_LOCKFILE_PATH", "LOCKFILE_SCHEMA_VERSION", "LockCliError", "main"]


class LockCliError(ValueError):
    """Raised when lockfile CLI persistence or input validation fails closed."""


def _format_kv(payload: Mapping[str, Any]) -> str:
    return "\n".join(f"{key}: {value}" for key, value in payload.items())


def _cmd_lock(args: argparse.Namespace) -> int:
    lockfile = build_pack_lockfile(
        args.packs_dir,
        generated_utc=args.generated_utc,
        pqc_strict=bool(args.pqc_strict),
        trust_store_dir=args.trust_store_dir,
        trust_store_path=args.trust_store,
        revocation_log_path=args.revocation_log,
        revocation_checkpoint_path=args.checkpoint,
    )
    output_path = Path(args.output)
    try:
        atomic_write_bytes(output_path, canonical_json_bytes(lockfile), fsync=True)
    except OSError as exc:
        msg = f"Atomic write failed for {output_path}: {exc}"
        raise LockCliError(msg) from exc
    summary = {
        "ok": True,
        "command": "lock",
        "output_path": str(output_path),
        "schema_version": lockfile["schema_version"],
        "pack_count": len(lockfile["packs"]),
        "pqc_strict": lockfile["pqc_strict"],
        "lockfile_sha384": lockfile["lockfile_sha384"],
    }
    emit_json_or_text(summary, as_json=bool(args.json), plain_formatter=_format_kv)
    return 0


def _cmd_verify_lock(args: argparse.Namespace) -> int:
    lockfile_path = Path(args.lockfile)
    try:
        lockfile = json.loads(lockfile_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return emit_error("lockfile_read_error", f"Failed to read lockfile {lockfile_path}: {exc}", as_json=bool(args.json))

    report = verify_pack_lockfile(
        lockfile,
        args.packs_dir,
        pqc_strict=bool(args.pqc_strict),
        trust_store_dir=args.trust_store_dir,
        trust_store_path=args.trust_store,
        revocation_log_path=args.revocation_log,
        revocation_checkpoint_path=args.checkpoint,
        allow_extra_packs=bool(args.allow_extra_packs),
    )
    payload: dict[str, Any] = {"command": "verify-lock", "lockfile_path": str(lockfile_path), **report.to_dict()}
    if report.ok:
        emit_json_or_text(payload, as_json=bool(args.json), plain_formatter=_format_kv)
        return 0
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"FAILED [verify-lock]: {len(report.errors)} issue(s) detected in {lockfile_path}", file=sys.stderr)
        for err in report.errors:
            print(f"  - {err}", file=sys.stderr)
    return 1


def _dispatch(args: argparse.Namespace) -> int:
    return (_cmd_lock if args.command == "lock" else _cmd_verify_lock)(args)


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-lock",
    description="Deterministic SHA-384 and FIPS 205 pack lockfile CLI.",
    handler=_dispatch,
    subparsers=(
        SubparserSpec(
            name="lock",
            help="Generate a deterministic pack lockfile.",
            args=(*_COMMON_ARGS, (("-o", "--output"), {"default": str(DEFAULT_LOCKFILE_PATH)}), (("--generated-utc",), {"default": None})),
            add_json=True,
        ),
        SubparserSpec(
            name="verify-lock",
            help="Verify a packs directory against a deterministic lockfile fail-closed.",
            args=(*_COMMON_ARGS, (("-l", "--lockfile"), {"default": str(DEFAULT_LOCKFILE_PATH)}), (("--allow-extra-packs",), {"action": "store_true"})),
            add_json=True,
        ),
    ),
    error_types=(LockCliError, ValueError, OSError),
    default_error_code="lock_cli_error",
)


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the deterministic pack lockfile CLI."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
