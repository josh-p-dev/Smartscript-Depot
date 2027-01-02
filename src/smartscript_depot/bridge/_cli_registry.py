"""Dynamic, lazy, self-registering CLI registry for ``bridge/*_cli.py`` modules."""

from __future__ import annotations

import sys
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence
    from pathlib import Path

_BRIDGE_PACKAGE = "smartscript_depot.bridge"
_CLI_SUFFIX = "_cli"


class LazyCliEntry(NamedTuple):
    """Metadata for a dynamically discovered ``bridge/*_cli.py`` subcommand."""

    command: str
    module_stem: str
    module_name: str
    aliases: tuple[str, ...]
    help_text: str


def discover_cli_entries(
    *,
    builtin_commands: Iterable[str] = (),
    bridge_dir: Path | None = None,
) -> tuple[LazyCliEntry, ...]:
    """Discover all ``*_cli.py`` modules in ``smartscript_depot.bridge`` without importing them."""
    from pathlib import Path

    search_dir = bridge_dir if bridge_dir is not None else Path(__file__).resolve().parent
    builtins = frozenset(builtin_commands)
    entries: list[LazyCliEntry] = []

    for path in sorted(search_dir.glob("*_cli.py"), key=lambda p: p.name):
        stem = path.stem
        if stem.startswith("_") or not stem.endswith(_CLI_SUFFIX):
            continue
        base_name = stem.removesuffix(_CLI_SUFFIX)
        if not base_name:
            continue

        kebab_name = base_name.replace("_", "-")
        candidate_aliases: list[str] = []

        if kebab_name in builtins:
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
                if alias != command and alias not in builtins
            )
        )
        entries.append(
            LazyCliEntry(
                command=command,
                module_stem=stem,
                module_name=f"{_BRIDGE_PACKAGE}.{stem}",
                aliases=aliases,
                help_text=f"Run the {command} bridge CLI.",
            )
        )

    return tuple(entries)


def build_command_index(entries: Iterable[LazyCliEntry]) -> dict[str, LazyCliEntry]:
    """Build a lookup table mapping canonical names and aliases to their entries."""
    index: dict[str, LazyCliEntry] = {}
    for entry in entries:
        index[entry.command] = entry
        for alias in entry.aliases:
            index[alias] = entry
    return index


def resolve_lazy_command(
    name: str,
    *,
    builtin_commands: Iterable[str] = (),
    bridge_dir: Path | None = None,
) -> LazyCliEntry | None:
    """Resolve a CLI subcommand name or alias to its ``LazyCliEntry``, if any."""
    entries = discover_cli_entries(
        builtin_commands=builtin_commands,
        bridge_dir=bridge_dir,
    )
    return build_command_index(entries).get(name)


def dispatch_lazy_command(entry: LazyCliEntry, argv: Sequence[str]) -> int:
    """Lazily import ``entry.module_name`` and forward ``argv`` to its ``main()``."""
    import importlib

    module = importlib.import_module(entry.module_name)
    entry_main = getattr(module, "main", None)
    if not callable(entry_main):
        print(
            f"Error: Bridge CLI module '{entry.module_name}' does not define a callable main().",
            file=sys.stderr,
        )
        return 1

    try:
        result = entry_main(list(argv))
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(str(code), file=sys.stderr)
        return 1

    return int(result) if isinstance(result, int) else 0


__all__ = [
    "LazyCliEntry",
    "build_command_index",
    "discover_cli_entries",
    "dispatch_lazy_command",
    "resolve_lazy_command",
]
