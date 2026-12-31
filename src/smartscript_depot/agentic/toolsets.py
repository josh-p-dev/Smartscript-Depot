"""Tool specifications and read-only curiosity toolset."""

from __future__ import annotations

import fnmatch
import os
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from smartscript_depot.agentic.safety import (
    SEARCH_EXCLUDE_DIRS,
    is_forbidden_path,
    resolve_safe_path,
)


@dataclass
class ToolSpec:
    """Metadata and callable handler for a single agentic tool."""

    name: str
    description: str
    handler: Callable[..., Any]
    parameters: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable description of this tool."""
        return {
            "name": self.name,
            "description": self.description,
            "parameters": dict(self.parameters),
        }


class Toolset:
    """Registry and invoker for named tools."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        """Register a ``ToolSpec`` by name."""
        if not spec.name:
            raise ValueError("Tool name cannot be empty")
        self._tools[spec.name] = spec

    def list_tools(self) -> list[dict[str, Any]]:
        """List registered tool descriptions."""
        return [spec.to_dict() for spec in self._tools.values()]

    def get(self, name: str) -> ToolSpec | None:
        """Return the ``ToolSpec`` for ``name``, or None if missing."""
        return self._tools.get(name)

    def invoke(self, name: str, **kwargs: Any) -> Any:
        """Invoke a registered tool by name."""
        spec = self._tools.get(name)
        if spec is None:
            raise KeyError(f"Unknown tool: {name!r}")
        return spec.handler(**kwargs)


class ReadOnlyCuriosityToolset(Toolset):
    """Read-only workspace exploration toolset with safety rails and file:line citations."""

    def __init__(self, root: Path | str = ".") -> None:
        super().__init__()
        self.root = Path(root).resolve()

        self.register(
            ToolSpec(
                name="read_file",
                description="Read a safe slice of a text file with line numbers and file:line citations.",
                handler=self.read_file,
                parameters={
                    "path": "str",
                    "start_line": "int = 1",
                    "end_line": "int = 200",
                },
            )
        )
        self.register(
            ToolSpec(
                name="search_code",
                description="Case-insensitive substring search across safe workspace files.",
                handler=self.search_code,
                parameters={
                    "query": "str",
                    "max_results": "int = 25",
                },
            )
        )
        self.register(
            ToolSpec(
                name="list_files",
                description="List safe relative POSIX file paths matching a glob pattern.",
                handler=self.list_files,
                parameters={
                    "subdir": "str = ''",
                    "pattern": "str = '*'",
                },
            )
        )
        self.register(
            ToolSpec(
                name="git_log",
                description="Inspect recent git commits via safe argv invocation.",
                handler=self.git_log,
                parameters={"limit": "int = 10"},
            )
        )

    def _iter_safe_files(self, base_dir: Path) -> list[tuple[Path, str]]:
        results: list[tuple[Path, str]] = []
        if not base_dir.exists() or not base_dir.is_dir():
            return results

        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in SEARCH_EXCLUDE_DIRS and not is_forbidden_path(
                    (Path(dirpath) / d).resolve().relative_to(self.root).as_posix()
                )
            )
            for filename in sorted(filenames):
                full_path = (Path(dirpath) / filename).resolve()
                try:
                    rel_posix = full_path.relative_to(self.root).as_posix()
                except ValueError:
                    continue
                if is_forbidden_path(rel_posix):
                    continue
                results.append((full_path, rel_posix))
        return results

    def read_file(self, path: str, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
        """Read numbered lines from a safe file under ``self.root``."""
        target = resolve_safe_path(self.root, path, for_write=False)
        if not target.is_file():
            return {"ok": False, "error": f"File not found: {path}", "lines": [], "citations": []}

        rel_posix = target.relative_to(self.root).as_posix()
        start = max(1, int(start_line))
        end = max(start, int(end_line))

        raw_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        total_lines = len(raw_lines)
        selected = raw_lines[start - 1 : min(end, total_lines)]

        numbered: list[str] = []
        citations: list[str] = []
        for offset, text in enumerate(selected):
            lineno = start + offset
            numbered.append(f"{lineno}: {text}")
            citations.append(f"{rel_posix}:{lineno}")

        return {
            "ok": True,
            "path": rel_posix,
            "start_line": start,
            "end_line": min(end, total_lines),
            "total_lines": total_lines,
            "lines": numbered,
            "content": "\n".join(numbered),
            "citations": citations,
        }

    def search_code(self, query: str, max_results: int = 25) -> dict[str, Any]:
        """Search workspace files for ``query``, returning hits with file:line citations."""
        needle = (query or "").strip()
        if not needle:
            return {"ok": True, "query": query, "hits": [], "citations": []}

        needle_lower = needle.lower()
        limit = max(1, int(max_results))
        hits: list[dict[str, Any]] = []
        citations: list[str] = []

        for full_path, rel_posix in self._iter_safe_files(self.root):
            try:
                content = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for lineno, line in enumerate(content.splitlines(), start=1):
                if needle_lower in line.lower():
                    citation = f"{rel_posix}:{lineno}"
                    hits.append(
                        {
                            "file": rel_posix,
                            "line": lineno,
                            "text": line.strip()[:240],
                            "citation": citation,
                        }
                    )
                    citations.append(citation)
                    if len(hits) >= limit:
                        return {
                            "ok": True,
                            "query": query,
                            "hits": hits,
                            "citations": citations,
                            "truncated": True,
                        }

        return {
            "ok": True,
            "query": query,
            "hits": hits,
            "citations": citations,
            "truncated": False,
        }

    def list_files(self, subdir: str = "", pattern: str = "*") -> dict[str, Any]:
        """List safe relative POSIX paths under ``subdir`` matching ``pattern``."""
        base_dir = resolve_safe_path(self.root, subdir or ".", for_write=False)
        if not base_dir.exists() or not base_dir.is_dir():
            return {"ok": False, "error": f"Directory not found: {subdir}", "files": []}

        glob = pattern or "*"
        matched: list[str] = []
        for _full_path, rel_posix in self._iter_safe_files(base_dir):
            name = Path(rel_posix).name
            if fnmatch.fnmatch(rel_posix, glob) or fnmatch.fnmatch(name, glob):
                matched.append(rel_posix)

        return {"ok": True, "subdir": subdir, "pattern": glob, "files": matched}

    def git_log(self, limit: int = 10) -> dict[str, Any]:
        """Return recent git commits using a safe argv list (no shell)."""
        count = max(1, min(100, int(limit)))
        cmd = ["git", "-C", str(self.root), "log", "-n", str(count), "--oneline"]
        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 10,
        }
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if os.name == "nt" and creationflags:
            kwargs["creationflags"] = creationflags
        try:
            proc = subprocess.run(cmd, check=False, **kwargs)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "commits": [], "error": str(exc)}

        if proc.returncode != 0:
            return {
                "ok": False,
                "commits": [],
                "error": (proc.stderr or "not a git repository").strip(),
            }

        commits = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        return {"ok": True, "commits": commits}
