"""Build and verify deterministic ``depot_index.v1`` feed manifests.

Pure Python 3.11+ stdlib CLI for generating and fail-closed verifying
Smartscript-Depot pack feed manifests and companion SHA-256 checksum files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from smartscript_depot.feed import (  # noqa: E402
    build_depot_index_manifest,
    serialize_depot_index_manifest,
    verify_depot_index_manifest,
)

_DEFAULT_PACKS_DIR = "src/smartscript_depot/packs"


def _build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Build or verify deterministic depot_index.v1 feed manifests.",
    )
    parser.add_argument(
        "--packs-dir",
        default=_DEFAULT_PACKS_DIR,
        help="Path to the packs directory (default: %(default)s).",
    )
    parser.add_argument(
        "--output",
        help="Output path to write deterministic depot_index.v1 JSON bytes.",
    )
    parser.add_argument(
        "--checksums-output",
        help="Optional path to write '<sha256>  <output_filename>\\n'.",
    )
    parser.add_argument(
        "--verify",
        help="Path to an existing depot_index.v1 JSON file to verify fail-closed.",
    )
    parser.add_argument(
        "--generated-utc",
        default=None,
        help="Optional explicit ISO-8601 UTC timestamp for deterministic builds.",
    )
    parser.add_argument(
        "--depot-version",
        default=None,
        help="Optional depot version override.",
    )
    parser.add_argument(
        "--hmac-key-env",
        default=None,
        help="Optional environment variable name holding the HMAC signing/verification key.",
    )
    parser.add_argument(
        "--require-signature",
        action="store_true",
        help="Require a valid HMAC signature when verifying a manifest.",
    )
    return parser


def _resolve_hmac_key(env_var_name: str | None) -> tuple[str | None, str | None]:
    """Read HMAC key from the named environment variable.

    Returns ``(key, error_message)``.
    """
    if env_var_name is None:
        return None, None
    value = os.environ.get(env_var_name, "")
    if not value:
        return None, (
            f"ERROR: Environment variable {env_var_name!r} specified by "
            "--hmac-key-env is missing or empty."
        )
    return value, None


def _run_verify(args: argparse.Namespace, hmac_key: str | None) -> int:
    """Verify an existing manifest file fail-closed."""
    manifest_path = Path(args.verify)
    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
        manifest: Any = json.loads(raw_text)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: Failed to load manifest {manifest_path}: {exc}", file=sys.stderr)
        return 1

    packs_dir = Path(args.packs_dir)
    packs_root = packs_dir if packs_dir.exists() else None
    report = verify_depot_index_manifest(
        manifest,
        packs_root=packs_root,
        hmac_key=hmac_key,
        require_signature=args.require_signature,
    )
    if report.ok:
        return 0

    for error in report.errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return 1


def _run_build(args: argparse.Namespace, hmac_key: str | None) -> int:
    """Build and write a deterministic depot_index.v1 manifest."""
    packs_dir = Path(args.packs_dir)
    manifest = build_depot_index_manifest(
        packs_dir,
        depot_version=args.depot_version,
        generated_utc=args.generated_utc,
        hmac_key=hmac_key,
    )
    serialized = serialize_depot_index_manifest(manifest)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(serialized)

    if args.checksums_output:
        digest = hashlib.sha256(serialized).hexdigest()
        checksums_path = Path(args.checksums_output)
        checksums_path.parent.mkdir(parents=True, exist_ok=True)
        checksums_path.write_bytes(f"{digest}  {output_path.name}\n".encode())

    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    hmac_key, env_error = _resolve_hmac_key(args.hmac_key_env)
    if env_error is not None:
        print(env_error, file=sys.stderr)
        return 2

    if args.verify:
        return _run_verify(args, hmac_key)

    if args.output:
        return _run_build(args, hmac_key)

    print("ERROR: Either --output or --verify must be specified.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
