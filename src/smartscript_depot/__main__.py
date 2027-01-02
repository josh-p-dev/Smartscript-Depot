"""Module entrypoint for ``python -m smartscript_depot``."""

from __future__ import annotations

import sys

_BUILTIN_COMMAND_HELP: tuple[tuple[str, str], ...] = (
    ("run", "Execute a SmartScript pack URI or file path."),
    ("new", "Scaffold a new smartscript.v2.1 pack file."),
    ("audit", "Run adversarial resilience audit on a SmartScript pack."),
    ("list", "List available SmartScript packs."),
    ("inspect", "Inspect a resolved SmartScript manifest."),
    ("explain", "Explain a SmartScript pack tree and inferred effects."),
    ("serve-rpc", "Run newline-delimited JSON-RPC 2.0 server over stdio."),
    ("init", "Initialize global SmartScript Depot configuration."),
    ("doctor", "Run SmartScript Depot environment self-check."),
    ("do", "Route an intent through the meta /do router."),
    ("mcp", "Run Model Context Protocol (MCP) server over stdio."),
    ("verify", "Statically and optionally PQC-verify a SmartScript manifest."),
    ("install", "Verify and install a SmartScript pack."),
    ("attestation", "Verify offline bundle attestations."),
    ("rotate-key", "Generate a new SLH-DSA signing keypair for the next epoch."),
    ("sign", "Sign a SmartScript pack file into a PackEnvelopeV2 JSON envelope."),
    ("revoke-key", "Append a key ID to a depot.krl.v1 Key Revocation List."),
)

_BUILTIN_NAMES: frozenset[str] = frozenset(name for name, _ in _BUILTIN_COMMAND_HELP)


def _discover_bridge_cli_help() -> list[tuple[str, tuple[str, ...], str]]:
    """Scan ``bridge/*_cli.py`` without importing ``smartscript_depot.bridge``."""
    from pathlib import Path

    bridge_dir = Path(__file__).resolve().parent / "bridge"
    entries: list[tuple[str, tuple[str, ...], str]] = []
    for path in sorted(bridge_dir.glob("*_cli.py"), key=lambda p: p.name):
        stem = path.stem
        if stem.startswith("_") or not stem.endswith("_cli"):
            continue
        base_name = stem.removesuffix("_cli")
        if not base_name:
            continue
        kebab_name = base_name.replace("_", "-")
        candidate_aliases: list[str] = []
        if kebab_name in _BUILTIN_NAMES:
            command = f"pack-{kebab_name}"
            candidate_aliases.extend(
                [
                    f"{kebab_name}-pack",
                    f"pack_{base_name}",
                    f"{base_name}_pack",
                ]
            )
        else:
            command = kebab_name
            if base_name != kebab_name:
                candidate_aliases.append(base_name)
        aliases = tuple(
            dict.fromkeys(
                alias
                for alias in candidate_aliases
                if alias != command and alias not in _BUILTIN_NAMES
            )
        )
        entries.append((command, aliases, f"Run the {command} bridge CLI."))
    return entries


def _print_fast_help() -> None:
    """Emit top-level CLI help without importing ``bridge.cli`` or heavy modules."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="smartscript-depot",
        description="Composable 3-gear SmartScript runtime, DAG composer, and agentic engine.",
    )
    parser.add_argument("--version", action="version", version="%(prog)s")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in _BUILTIN_COMMAND_HELP:
        sub.add_parser(name, help=help_text)
    for command, aliases, help_text in _discover_bridge_cli_help():
        sub.add_parser(command, aliases=list(aliases), help=help_text, add_help=False)
    parser.print_help()


def _fast_dispatch(argv: list[str]) -> int | None:
    """Handle trivial top-level flags and lazy bridge CLIs without importing ``bridge.cli``."""
    if argv == ["--version"]:
        from smartscript_depot import __version__

        print(f"smartscript-depot {__version__}")
        return 0
    if argv in (["--help"], ["-h"]):
        _print_fast_help()
        return 0
    if argv and not argv[0].startswith("-") and argv[0] not in _BUILTIN_NAMES:
        from smartscript_depot.bridge._cli_registry import (
            dispatch_lazy_command,
            resolve_lazy_command,
        )

        lazy_entry = resolve_lazy_command(argv[0], builtin_commands=_BUILTIN_NAMES)
        if lazy_entry is not None:
            return dispatch_lazy_command(lazy_entry, argv[1:])
    return None


def main(argv: list[str] | None = None) -> int:
    """Public CLI entrypoint that handles trivial flags without heavy imports."""
    effective_argv = sys.argv[1:] if argv is None else list(argv)
    fast_rc = _fast_dispatch(effective_argv)
    if fast_rc is not None:
        return fast_rc
    from smartscript_depot.bridge.cli import main as bridge_main

    return bridge_main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
