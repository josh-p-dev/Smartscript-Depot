"""Live deterministic pack lockfile CLI backed by SHA-384 and FIPS 205 SLH-DSA.

Provides two fail-closed subcommands operating on atomic on-disk JSON lockfiles:
  - ``lock``: scan a packs directory and atomically write a deterministic lockfile
  - ``verify-lock``: fail-closed verification of digests, versions, and FIPS 205 attestations
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.feed.attestation import (
    LOCKFILE_SCHEMA_VERSION,
    build_pack_lockfile,
    verify_pack_lockfile,
)

DEFAULT_LOCKFILE_PATH = Path("packs.lock.json")

__all__ = [
    "DEFAULT_LOCKFILE_PATH",
    "LOCKFILE_SCHEMA_VERSION",
    "LockCliError",
    "main",
]


class LockCliError(ValueError):
    """Raised when lockfile CLI persistence or input validation fails closed."""


def _canonical_json_bytes(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        msg = f"Atomic write failed for {target}: {exc}"
        raise LockCliError(msg) from exc


def _emit(payload: Mapping[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(dict(payload), indent=2, sort_keys=True, ensure_ascii=True))
        return
    for key, value in payload.items():
        print(f"{key}: {value}")


def _emit_error(error_code: str, message: str, *, as_json: bool) -> int:
    payload = {"ok": False, "error_code": error_code, "error": message}
    if as_json:
        print(json.dumps(payload, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(f"ERROR [{error_code}]: {message}", file=sys.stderr)
    return 1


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
    _atomic_write_bytes(output_path, _canonical_json_bytes(lockfile))

    summary = {
        "ok": True,
        "command": "lock",
        "output_path": str(output_path),
        "schema_version": lockfile["schema_version"],
        "pack_count": len(lockfile["packs"]),
        "pqc_strict": lockfile["pqc_strict"],
        "lockfile_sha384": lockfile["lockfile_sha384"],
    }
    _emit(summary, as_json=bool(args.json))
    return 0


def _cmd_verify_lock(args: argparse.Namespace) -> int:
    lockfile_path = Path(args.lockfile)
    try:
        raw_text = lockfile_path.read_text(encoding="utf-8")
        lockfile = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _emit_error(
            "lockfile_read_error",
            f"Failed to read lockfile {lockfile_path}: {exc}",
            as_json=bool(args.json),
        )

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
    payload: dict[str, Any] = {
        "command": "verify-lock",
        "lockfile_path": str(lockfile_path),
        **report.to_dict(),
    }
    if report.ok:
        _emit(payload, as_json=bool(args.json))
        return 0
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True), file=sys.stderr)
    else:
        print(
            f"FAILED [verify-lock]: {len(report.errors)} issue(s) detected in {lockfile_path}",
            file=sys.stderr,
        )
        for err in report.errors:
            print(f"  - {err}", file=sys.stderr)
    return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smartscript-depot-lock",
        description="Deterministic SHA-384 and FIPS 205 pack lockfile CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    lock_p = sub.add_parser("lock", help="Generate a deterministic pack lockfile.")
    lock_p.add_argument("--packs-dir", required=True)
    lock_p.add_argument("-o", "--output", default=str(DEFAULT_LOCKFILE_PATH))
    lock_p.add_argument("--pqc-strict", action="store_true")
    lock_p.add_argument("--trust-store-dir", default=None)
    lock_p.add_argument("--trust-store", default=None)
    lock_p.add_argument("--revocation-log", default=None)
    lock_p.add_argument("--checkpoint", default=None)
    lock_p.add_argument("--generated-utc", default=None)
    lock_p.add_argument("--json", action="store_true")

    verify_p = sub.add_parser(
        "verify-lock",
        help="Verify a packs directory against a deterministic lockfile fail-closed.",
    )
    verify_p.add_argument("--packs-dir", required=True)
    verify_p.add_argument("-l", "--lockfile", default=str(DEFAULT_LOCKFILE_PATH))
    verify_p.add_argument("--pqc-strict", action="store_true")
    verify_p.add_argument("--trust-store-dir", default=None)
    verify_p.add_argument("--trust-store", default=None)
    verify_p.add_argument("--revocation-log", default=None)
    verify_p.add_argument("--checkpoint", default=None)
    verify_p.add_argument("--allow-extra-packs", action="store_true")
    verify_p.add_argument("--json", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the deterministic pack lockfile CLI."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "lock": _cmd_lock,
        "verify-lock": _cmd_verify_lock,
    }
    try:
        return handlers[args.command](args)
    except (LockCliError, ValueError, OSError) as exc:
        return _emit_error("lock_cli_error", str(exc), as_json=bool(getattr(args, "json", False)))


if __name__ == "__main__":
    raise SystemExit(main())
