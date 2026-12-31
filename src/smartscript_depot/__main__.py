"""Module entrypoint for ``python -m smartscript_depot``."""

from __future__ import annotations

from smartscript_depot.bridge.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
