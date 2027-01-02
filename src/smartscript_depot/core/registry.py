from __future__ import annotations

import importlib.metadata
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from smartscript_depot.core.dag import (
    DagManifest,
    load_manifest_from_file,
    resolve_manifest_inheritance,
)

_DEFAULT_PACKS_DIR = Path(__file__).resolve().parent.parent / "packs"
_DEFAULT_ALLOWED_ENTRY_POINT_SUFFIXES: tuple[str, ...] = (".json",)
_ENVELOPE_SIDECAR_SUFFIXES: tuple[str, ...] = (
    ".envelope.json",
    ".sig.json",
)


class PackNotFoundError(FileNotFoundError):
    """Raised when a requested SmartScript pack URI or path cannot be resolved."""


class PackTrustError(ValueError):
    """Raised when a SmartScript pack fails PQC trust or signature verification."""


class EntryPointAirlockError(PackTrustError):
    """Raised when a SmartScript pack entry point violates the airlock policy."""


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def _has_traversal_segments(raw: str) -> bool:
    if not raw:
        return False
    normalized = raw.replace("\\", "/")
    return ".." in normalized.split("/")


def validate_entry_point_path(
    entry_point: str | Path,
    *,
    pack_root: Path | None = None,
    allowed_suffixes: tuple[str, ...] = _DEFAULT_ALLOWED_ENTRY_POINT_SUFFIXES,
) -> Path:
    """Validate an entry-point path against traversal, escape, and suffix rules."""
    raw_str = str(entry_point).strip()
    if not raw_str:
        msg = "ENTRY_POINT_AIRLOCK: empty entry point path"
        raise EntryPointAirlockError(msg)
    if _has_traversal_segments(raw_str):
        msg = f"ENTRY_POINT_AIRLOCK: path traversal rejected for {raw_str!r}"
        raise EntryPointAirlockError(msg)

    raw_path = Path(raw_str)
    if raw_path.suffix.lower() not in allowed_suffixes:
        msg = f"ENTRY_POINT_AIRLOCK: disallowed entry point suffix for {raw_str!r}"
        raise EntryPointAirlockError(msg)

    if pack_root is not None:
        root_resolved = pack_root.resolve()
        candidate = raw_path if raw_path.is_absolute() else (pack_root / raw_path)
        if not _is_within_root(candidate, root_resolved):
            msg = f"ENTRY_POINT_AIRLOCK: entry point escapes pack root: {raw_str!r}"
            raise EntryPointAirlockError(msg)
        return candidate.resolve()

    if raw_path.is_symlink():
        parent_resolved = raw_path.parent.resolve()
        resolved = raw_path.resolve()
        if not _is_within_root(resolved, parent_resolved):
            msg = f"ENTRY_POINT_AIRLOCK: symlink escapes parent directory: {raw_str!r}"
            raise EntryPointAirlockError(msg)
        return resolved

    return raw_path.resolve()


class PackRegistry:
    """Registry resolving `depot://` URIs, entry points, and filesystem SmartScript manifests."""

    def __init__(
        self,
        include_defaults: bool = True,
        *,
        discover_plugins: bool = True,
        pqc_strict: bool = False,
        trusted_keys: Mapping[str, bytes] | None = None,
        trust_store_dir: Path | str | None = None,
        allowed_entry_point_suffixes: tuple[str, ...] = _DEFAULT_ALLOWED_ENTRY_POINT_SUFFIXES,
    ) -> None:
        self._roots: dict[str, list[Path]] = {}
        self.pqc_strict = bool(pqc_strict)
        self._allowed_suffixes = tuple(s.lower() for s in allowed_entry_point_suffixes)
        self._trusted_keys: dict[str, bytes] = {}
        if trusted_keys is not None:
            for key_id, pk_bytes in trusted_keys.items():
                self.register_trusted_key(key_id, pk_bytes)
        if trust_store_dir is not None:
            self.load_trust_store_dir(trust_store_dir)
        if include_defaults:
            if _DEFAULT_PACKS_DIR.is_dir():
                for ns_dir in sorted(_DEFAULT_PACKS_DIR.iterdir()):
                    if ns_dir.is_dir() and not ns_dir.name.startswith(("_", ".")):
                        self.register_root(ns_dir.name, ns_dir)
            if discover_plugins and not self.pqc_strict:
                self.discover_entry_points()

    def register_trusted_key(self, key_id: str, public_key: bytes) -> None:
        """Register a trusted FIPS 205 SLH-DSA public key by ``key_id``."""
        norm_id = str(key_id).strip()
        if not norm_id:
            msg = "key_id must be a non-empty string"
            raise ValueError(msg)
        if not isinstance(public_key, (bytes, bytearray)) or not public_key:
            msg = f"public_key for {norm_id!r} must be non-empty bytes"
            raise ValueError(msg)
        self._trusted_keys[norm_id] = bytes(public_key)

    def load_trust_store_dir(self, trust_store_dir: Path | str) -> int:
        """Load all ``*.pk.json`` public keys from *trust_store_dir* into the trust store."""
        from smartscript_depot.verification.pqc_key_rotation import load_public_key

        store = Path(trust_store_dir)
        if not store.is_dir():
            msg = f"Trust store directory not found: {store}"
            raise FileNotFoundError(msg)
        loaded = 0
        for pk_file in sorted(store.glob("*.pk.json")):
            pk_bytes, key_id, _alg = load_public_key(pk_file)
            self._trusted_keys[key_id] = pk_bytes
            loaded += 1
        return loaded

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

    def _airlock_uri_input(self, uri_or_path: str) -> None:
        raw = str(uri_or_path).strip()
        if not raw:
            msg = "ENTRY_POINT_AIRLOCK: empty SmartScript pack URI or path"
            raise EntryPointAirlockError(msg)
        if raw.startswith("depot://"):
            base_uri = raw.split("#", 1)[0]
            remainder = base_uri[len("depot://") :]
            if _has_traversal_segments(remainder):
                msg = f"ENTRY_POINT_AIRLOCK: path traversal rejected in URI {uri_or_path!r}"
                raise EntryPointAirlockError(msg)
            return
        if _has_traversal_segments(raw):
            msg = f"ENTRY_POINT_AIRLOCK: path traversal rejected in path {uri_or_path!r}"
            raise EntryPointAirlockError(msg)

    def _airlock_resolved_path(self, uri_or_path: str, path: Path) -> None:
        raw = str(uri_or_path).strip()
        if path.suffix.lower() not in self._allowed_suffixes:
            msg = f"ENTRY_POINT_AIRLOCK: disallowed entry point suffix for {path.name!r}"
            raise EntryPointAirlockError(msg)

        if raw.startswith("depot://"):
            base_uri = raw.split("#", 1)[0]
            remainder = base_uri[len("depot://") :].strip("/")
            candidate_roots: list[Path] = []
            if "/" in remainder:
                ns, _name = remainder.split("/", 1)
                candidate_roots = list(self._roots.get(ns, []))
            else:
                for roots in self._roots.values():
                    candidate_roots.extend(roots)
            if not any(_is_within_root(path, root) for root in candidate_roots):
                msg = f"ENTRY_POINT_AIRLOCK: resolved path escapes registered root for {uri_or_path!r}"
                raise EntryPointAirlockError(msg)
            return

        if path.is_symlink() and not _is_within_root(path, path.parent):
            msg = f"ENTRY_POINT_AIRLOCK: symlink escapes pack directory for {path.name!r}"
            raise EntryPointAirlockError(msg)

    def _find_envelope_sidecar(self, path: Path) -> Path | None:
        candidates: list[Path] = []
        for suf in _ENVELOPE_SIDECAR_SUFFIXES:
            candidates.append(path.with_suffix(path.suffix + suf))
            candidates.append(path.with_suffix(suf))
        candidates.append(path.parent / "envelope.json")
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def _load_envelope_for_pack(self, path: Path, raw_bytes: bytes) -> tuple[dict[str, Any], bytes | dict[str, Any]]:
        sidecar = self._find_envelope_sidecar(path)
        if sidecar is not None:
            try:
                env_data = json.loads(sidecar.read_text(encoding="utf-8-sig"))
            except (OSError, json.JSONDecodeError) as exc:
                msg = f"PQC_ENVELOPE_INVALID: failed to read envelope sidecar {sidecar.name!r}: {exc}"
                raise PackTrustError(msg) from exc
            if not isinstance(env_data, dict):
                msg = f"PQC_ENVELOPE_INVALID: envelope sidecar {sidecar.name!r} must be a JSON object"
                raise PackTrustError(msg)
            return env_data, raw_bytes

        try:
            parsed = json.loads(raw_bytes.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            msg = f"PQC_UNSIGNED_PACK: no PackEnvelopeV2 found for {path.name!r}"
            raise PackTrustError(msg) from exc
        if isinstance(parsed, dict):
            embedded = parsed.get("pqc_envelope") or parsed.get("envelope")
            if isinstance(embedded, dict):
                payload = {
                    k: v for k, v in parsed.items() if k not in {"pqc_envelope", "envelope"}
                }
                return embedded, payload
        msg = f"PQC_UNSIGNED_PACK: no PackEnvelopeV2 found for {path.name!r}"
        raise PackTrustError(msg)

    def _verify_pack_trust(self, path: Path) -> None:
        from smartscript_depot.verification.pqc_envelope import (
            PackEnvelopeV2,
            verify_pack_envelope,
        )

        raw_bytes = path.read_bytes()
        env_data, payload = self._load_envelope_for_pack(path, raw_bytes)
        env = PackEnvelopeV2.from_dict(env_data)

        public_key = self._trusted_keys.get(env.key_id.strip())
        if not env.key_id.strip() or public_key is None:
            msg = f"PQC_UNTRUSTED_KEY: key_id {env.key_id!r} is not in the trust store"
            raise PackTrustError(msg)

        result = verify_pack_envelope(
            payload,
            env,
            public_key=public_key,
            pqc_strict=True,
        )
        if not result.ok and result.error == "SIGNATURE_INVALID" and isinstance(payload, bytes):
            try:
                parsed = json.loads(payload.decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                alt_result = verify_pack_envelope(
                    parsed,
                    env,
                    public_key=public_key,
                    pqc_strict=True,
                )
                if alt_result.ok:
                    return
                result = alt_result

        if not result.ok:
            msg = f"PQC_VERIFY_FAILED: {result.error or 'SIGNATURE_INVALID'} for {path.name!r}"
            raise PackTrustError(msg)

    @staticmethod
    def _is_pack_step_ref(step_kind: str, ref: str) -> bool:
        clean = ref.strip()
        if not clean:
            return False
        if step_kind == "call":
            return True
        if clean.startswith("depot://"):
            return True
        return clean.lower().endswith(".json")

    def _collect_subpack_refs(self, manifest: DagManifest) -> list[str]:
        refs: list[str] = []
        for ref in manifest.uses:
            if ref and ref not in refs:
                refs.append(ref)
        if isinstance(manifest.extends, str):
            if manifest.extends and manifest.extends not in refs:
                refs.append(manifest.extends)
        elif isinstance(manifest.extends, list):
            for ext in manifest.extends:
                if ext and ext not in refs:
                    refs.append(ext)
        for step in manifest.steps:
            if step.ref and self._is_pack_step_ref(step.kind, step.ref) and step.ref not in refs:
                refs.append(step.ref)
        return refs

    def _verify_subpack_refs(
        self,
        manifest: DagManifest,
        *,
        pack_root: Path,
        verified: set[Path],
    ) -> None:
        self._airlock_manifest_refs(manifest, pack_root=pack_root)
        for ref in self._collect_subpack_refs(manifest):
            self._airlock_uri_input(ref)
            sub_path = self.resolve_uri(ref)
            self._airlock_resolved_path(ref, sub_path)
            resolved_sub = sub_path.resolve()
            if resolved_sub in verified:
                continue
            self._verify_pack_trust(sub_path)
            verified.add(resolved_sub)
            sub_manifest = load_manifest_from_file(sub_path)
            self._verify_subpack_refs(
                sub_manifest,
                pack_root=sub_path.parent,
                verified=verified,
            )

    def _airlock_manifest_refs(self, manifest: DagManifest, *, pack_root: Path) -> None:
        for ref in manifest.uses:
            self._airlock_uri_input(ref)
        if isinstance(manifest.extends, str):
            self._airlock_uri_input(manifest.extends)
        elif isinstance(manifest.extends, list):
            for ext in manifest.extends:
                self._airlock_uri_input(ext)
        for step in manifest.steps:
            if step.ref:
                self._airlock_uri_input(step.ref)
            for key in ("entrypoint", "entry_point", "script", "path"):
                val = step.params.get(key)
                if isinstance(val, str) and val.strip():
                    validate_entry_point_path(
                        val,
                        pack_root=pack_root,
                        allowed_suffixes=self._allowed_suffixes,
                    )

    def verify_pack_path(self, uri_or_path: str) -> Path:
        """Resolve *uri_or_path* under entry-point airlock and FIPS 205 PQC verification."""
        self._airlock_uri_input(uri_or_path)
        path = self.resolve_uri(uri_or_path)
        self._airlock_resolved_path(uri_or_path, path)
        self._verify_pack_trust(path)
        return path

    def load_manifest(
        self,
        uri_or_path: str,
        *,
        resolve_inheritance: bool = True,
        pqc_strict: bool | None = None,
    ) -> DagManifest:
        """Load a DagManifest by URI or path, optionally resolving `extends`."""
        strict = self.pqc_strict if pqc_strict is None else bool(pqc_strict)
        if strict:
            path = self.verify_pack_path(uri_or_path)
        else:
            path = self.resolve_uri(uri_or_path)
        manifest = load_manifest_from_file(path)
        if strict:
            verified: set[Path] = {path.resolve()}
            self._verify_subpack_refs(manifest, pack_root=path.parent, verified=verified)
        if not resolve_inheritance or not manifest.extends:
            return manifest
        return resolve_manifest_inheritance(
            manifest,
            lambda ref: self.load_manifest(ref, resolve_inheritance=False, pqc_strict=strict),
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
