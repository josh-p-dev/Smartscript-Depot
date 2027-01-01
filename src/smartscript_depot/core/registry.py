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


class PackNotFoundError(FileNotFoundError):
    """Raised when a requested SmartScript pack URI or path cannot be resolved."""


class PackRegistry:
    """Registry resolving `depot://` URIs, entry points, and filesystem SmartScript manifests."""

    def __init__(self, include_defaults: bool = True, *, discover_plugins: bool = True) -> None:
        self._roots: dict[str, list[Path]] = {}
        if include_defaults:
            if _DEFAULT_PACKS_DIR.is_dir():
                for ns_dir in sorted(_DEFAULT_PACKS_DIR.iterdir()):
                    if ns_dir.is_dir() and not ns_dir.name.startswith(("_", ".")):
                        self.register_root(ns_dir.name, ns_dir)
            if discover_plugins:
                self.discover_entry_points()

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
        try:
            eps = importlib.metadata.entry_points(group=group)
        except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive for metadata lookup
            return {"_error": str(exc)}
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
            except Exception as exc:  # noqa: BLE001  # pragma: no cover - defensive for external plugins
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

    def _find_in_roots(self, roots: list[Path], name: str) -> Path | None:
        for root in roots:
            for candidate in self._candidate_paths(root, name):
                if candidate.is_file():
                    return candidate
        return None

    def _resolve_depot_uri(self, uri_or_path: str, remainder: str) -> Path:
        if not remainder:
            msg = f"Invalid pack URI: {uri_or_path!r}"
            raise PackNotFoundError(msg)
        if "/" in remainder:
            ns, name = remainder.split("/", 1)
            if name:
                found = self._find_in_roots(self._roots.get(ns, []), name)
                if found is not None:
                    return found
        else:
            for roots in self._roots.values():
                found = self._find_in_roots(roots, remainder)
                if found is not None:
                    return found
        msg = f"Pack not found for URI: {uri_or_path!r}"
        raise PackNotFoundError(msg)

    def resolve_uri(self, uri_or_path: str) -> Path:
        """Resolve `depot://<namespace>/<name>`, `depot://<name>`, or a filesystem path."""
        raw = str(uri_or_path).strip()
        if not raw:
            msg = "Empty SmartScript pack URI or path"
            raise PackNotFoundError(msg)

        if raw.startswith("depot://"):
            base_uri = raw.split("#", 1)[0]
            remainder = base_uri[len("depot://") :].strip("/")
            return self._resolve_depot_uri(uri_or_path, remainder)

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
        msg = f"Pack file not found: {uri_or_path!r}"
        raise PackNotFoundError(msg)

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
                for path in sorted(root.rglob("*.json")):
                    resolved = path.resolve()
                    if resolved in seen_paths:
                        continue
                    seen_paths.add(resolved)
                    rel = path.relative_to(root).as_posix()
                    if rel.endswith(".smartscript.json"):
                        pack_name = rel.removesuffix(".smartscript.json")
                    else:
                        pack_name = rel.removesuffix(".json")
                    try:
                        data = json.loads(path.read_text(encoding="utf-8-sig"))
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

    def measure_discovery_latency(
        self,
        *,
        cold_iterations: int = 3,
        warm_iterations: int = 10,
        router_iterations: int = 10,
        budget_ms: float | None = None,
    ) -> Any:
        """Run the router/discovery latency regression benchmark against this registry."""
        from smartscript_depot.benchmarks.router_discovery_regression import (
            run_router_discovery_benchmark,
        )

        return run_router_discovery_benchmark(
            registry=self,
            cold_iterations=cold_iterations,
            warm_iterations=warm_iterations,
            router_iterations=router_iterations,
            budget_ms=budget_ms,
        )
