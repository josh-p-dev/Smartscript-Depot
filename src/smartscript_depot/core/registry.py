from __future__ import annotations

import importlib.metadata
import json
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import (
    DagManifest,
    load_manifest_from_file,
    resolve_manifest_inheritance,
)

_DEFAULT_PACKS_DIR = Path(__file__).resolve().parent.parent / "packs"
_DEFAULT_NAMESPACES = ("bases", "library", "constitution")


class PackNotFoundError(FileNotFoundError):
    """Raised when a requested SmartScript pack URI or path cannot be resolved."""


class PackRegistry:
    """Registry resolving `depot://` URIs, entry points, and filesystem SmartScript manifests."""

    def __init__(self, include_defaults: bool = True) -> None:
        self._roots: dict[str, list[Path]] = {}
        if include_defaults and _DEFAULT_PACKS_DIR.is_dir():
            for ns in _DEFAULT_NAMESPACES:
                ns_dir = _DEFAULT_PACKS_DIR / ns
                if ns_dir.is_dir():
                    self.register_root(ns, ns_dir)

    def register_root(self, namespace: str, root_dir: Path | str) -> None:
        """Register a filesystem directory under *namespace*."""
        ns = namespace.strip().strip("/")
        path = Path(root_dir)
        roots = self._roots.setdefault(ns, [])
        if path not in roots:
            roots.append(path)

    def discover_entry_points(self, group: str = "smartscript_depot.packs") -> dict[str, Any]:
        """Discover installed SmartScript pack plugins via importlib.metadata entry points."""
        discovered: dict[str, Any] = {}
        eps = importlib.metadata.entry_points(group=group)
        for ep in eps:
            try:
                loaded = ep.load()
                target = loaded() if callable(loaded) else loaded
                if isinstance(target, (str, Path)) and Path(target).is_dir():
                    self.register_root(ep.name, target)
                elif isinstance(target, dict):
                    for ns, root in target.items():
                        if isinstance(root, (str, Path)) and Path(root).is_dir():
                            self.register_root(str(ns), root)
                discovered[ep.name] = target
            except Exception as exc:  # pragma: no cover - defensive for external plugins
                discovered[ep.name] = {"error": str(exc)}
        return discovered

    def _candidate_paths(self, root: Path, name: str) -> list[Path]:
        clean = name.strip().strip("/")
        if clean.endswith(".smartscript.json"):
            return [root / clean]
        if clean.endswith(".json"):
            return [root / clean]
        return [
            root / f"{clean}.smartscript.json",
            root / f"{clean}.json",
            root / clean / "manifest.smartscript.json",
        ]

    def resolve_uri(self, uri_or_path: str) -> Path:
        """Resolve `depot://<namespace>/<name>`, `depot://<name>`, or a filesystem path."""
        raw = str(uri_or_path).strip()
        if not raw:
            raise PackNotFoundError("Empty SmartScript pack URI or path")

        if raw.startswith("depot://"):
            remainder = raw[len("depot://") :].strip("/")
            if not remainder:
                raise PackNotFoundError(f"Invalid pack URI: {uri_or_path!r}")
            parts = remainder.split("/", 1)
            if len(parts) == 2:
                ns, name = parts
                for root in self._roots.get(ns, []):
                    for candidate in self._candidate_paths(root, name):
                        if candidate.is_file():
                            return candidate
                # Also check fallback roots if namespace contains nested path
                for roots in self._roots.values():
                    for root in roots:
                        for candidate in self._candidate_paths(root, remainder):
                            if candidate.is_file():
                                return candidate
            else:
                name = parts[0]
                for roots in self._roots.values():
                    for root in roots:
                        for candidate in self._candidate_paths(root, name):
                            if candidate.is_file():
                                return candidate
            raise PackNotFoundError(f"Pack not found for URI: {uri_or_path!r}")

        direct = Path(raw)
        if direct.is_file():
            return direct
        if not raw.endswith(".json"):
            with_suffix = Path(f"{raw}.smartscript.json")
            if with_suffix.is_file():
                return with_suffix
            with_json = Path(f"{raw}.json")
            if with_json.is_file():
                return with_json
        raise PackNotFoundError(f"Pack file not found: {uri_or_path!r}")

    def load_manifest(
        self,
        uri_or_path: str,
        *,
        resolve_inheritance: bool = True,
    ) -> DagManifest:
        """Load a DagManifest by URI or path, optionally resolving `extends`."""
        path = self.resolve_uri(uri_or_path)
        manifest = load_manifest_from_file(path)
        if not resolve_inheritance or not manifest.extends:
            return manifest
        return resolve_manifest_inheritance(
            manifest,
            lambda ref: self.load_manifest(ref, resolve_inheritance=False),
        )

    def list_packs(self) -> list[dict[str, Any]]:
        """List all discoverable SmartScript packs across registered roots."""
        entries: list[dict[str, Any]] = []
        seen_paths: set[Path] = set()
        for ns, roots in sorted(self._roots.items()):
            for root in roots:
                if not root.is_dir():
                    continue
                for path in sorted(root.rglob("*.smartscript.json")):
                    resolved = path.resolve()
                    if resolved in seen_paths:
                        continue
                    seen_paths.add(resolved)
                    rel = path.relative_to(root).as_posix()
                    pack_name = rel[: -len(".smartscript.json")] if rel.endswith(".smartscript.json") else rel
                    try:
                        data = json.loads(path.read_text(encoding="utf-8"))
                        pack_id = str(data.get("id") or f"{ns}/{pack_name}")
                        version = str(data.get("version", "0.1.0"))
                        ability = str(data.get("ability", ""))
                    except (OSError, json.JSONDecodeError):
                        pack_id = f"{ns}/{pack_name}"
                        version = "0.0.0"
                        ability = ""
                    entries.append(
                        {
                            "namespace": ns,
                            "uri": f"depot://{ns}/{pack_name}",
                            "id": pack_id,
                            "version": version,
                            "ability": ability,
                            "path": str(path),
                        }
                    )
        return entries
