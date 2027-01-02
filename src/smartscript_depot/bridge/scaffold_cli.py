"""1-command community SmartScript pack scaffolder with Bucket-A hygiene and FIPS 205 signing.

Generates a ready-to-run SmartScript v2.1 bundle containing:
  - ``<slug>.smartscript.json`` (loadable by ``load_manifest_from_file`` and ``PackRegistry``)
  - ``<module_slug>.py`` (pure Python stdlib handler matching declared schemas)
  - ``test_<module_slug>.py`` (passing pytest verification suite)
  - ``README.md`` (usage, dry-run, test, and FIPS 205 signing guide)

Supports both ``init-pack <name>`` subcommand and direct ``<name>`` positional invocation.
"""

from __future__ import annotations

import argparse
import ast
import json
import keyword
import re
import tempfile
import textwrap
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from smartscript_depot.bridge._cli_shared import (
    CliSpec,
    atomic_write_bytes,
    atomic_write_text,
    emit_json_or_text,
    run_cli_main,
    sha384_bytes,
    utc_now_iso,
)
from smartscript_depot.core.effects import CANONICAL_EFFECTS

MANIFEST_SCHEMA_VERSION = "smartscript.v2.1"
DEFAULT_NAMESPACE = "community"
DEFAULT_EFFECT_ROW = "read_only"
DEFAULT_PACK_VERSION = "0.1.0"
DEFAULT_AUTHOR = "community"
_VALID_IDENT_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_MAX_SLUG_LEN = 64
_ENTRY_CALLABLE_PRIORITY = ("run", "main", "execute", "handle", "cli")

__all__ = [
    "DEFAULT_AUTHOR",
    "DEFAULT_EFFECT_ROW",
    "DEFAULT_NAMESPACE",
    "DEFAULT_PACK_VERSION",
    "MANIFEST_SCHEMA_VERSION",
    "ScaffoldError",
    "build_hygiene_patterns",
    "main",
    "scaffold_pack",
    "scan_text_for_hygiene_violations",
]


class ScaffoldError(ValueError):
    """Raised when pack scaffolding input validation, hygiene, or signing fails closed."""


def build_hygiene_patterns() -> list[tuple[str, re.Pattern[str]]]:
    """Build Bucket-A hygiene regexes dynamically so this module passes self-scan."""
    sep = r"\\"
    raw_specs: tuple[tuple[str, str, int], ...] = (
        ("windows_users_path", r"[A-Za-z]:" + sep + "Users" + sep, re.IGNORECASE),
        ("windows_drive_path", r"[A-Za-z]:" + sep + r"[A-Za-z0-9._-]+" + sep, 0),
        ("posix_home_path", "/" + "(?:Users" + "|[Hh]ome)/" + r"[A-Za-z0-9._-]+/", 0),
        ("secret_sk_or", r"\b" + "sk" + "-" + "or" + r"-[A-Za-z0-9_-]{16,}", 0),
        ("secret_sk", r"\b" + "sk" + r"-[A-Za-z0-9_-]{16,}", 0),
        ("secret_or", r"\b" + "or" + r"-[A-Za-z0-9_-]{16,}", 0),
        ("secret_jev", r"\b" + "jev" + r"_[A-Za-z0-9_-]{16,}", 0),
        ("secret_ghp", r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}", 0),
        ("secret_github_pat", r"\b" + "github_" + r"pat_[A-Za-z0-9_]{20,}", 0),
        ("secret_gho", r"\b" + "gho" + r"_[A-Za-z0-9]{20,}", 0),
        ("secret_ghu", r"\b" + "ghu" + r"_[A-Za-z0-9]{20,}", 0),
        ("secret_ghs", r"\b" + "ghs" + r"_[A-Za-z0-9]{20,}", 0),
        ("secret_ghr", r"\b" + "ghr" + r"_[A-Za-z0-9]{20,}", 0),
        ("secret_aws_akia", r"\b" + "AKIA" + r"[0-9A-Z]{16}\b", 0),
        ("secret_google_aiza", r"\b" + "AIza" + r"[0-9A-Za-z_-]{35}\b", 0),
        ("secret_slack_xox", r"\b" + "xox" + r"[bpa]-[A-Za-z0-9-]{16,}", 0),
        ("secret_pem_private_key", "-----" + "BEGIN " + r"[A-Z0-9 ]*PRIVATE " + "KEY" + "-----", 0),
    )
    return [(name, re.compile(expr, flags)) for name, expr, flags in raw_specs]


def scan_text_for_hygiene_violations(text: str, *, label: str = "content") -> list[str]:
    """Return Bucket-A hygiene rule hits for *text*."""
    return [f"{label}: matched rule '{name}'" for name, pat in build_hygiene_patterns() if pat.search(text)]


def _validate_identifier(raw: str, *, field_name: str) -> str:
    if not isinstance(raw, str):
        raise ScaffoldError(f"{field_name} must be a string")
    cleaned = raw.strip()
    if not cleaned:
        raise ScaffoldError(f"{field_name} must be non-empty")
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned:
        raise ScaffoldError(f"{field_name} must not contain path traversal or path separators: {raw!r}")
    if len(cleaned) > _MAX_SLUG_LEN or not _VALID_IDENT_RE.fullmatch(cleaned):
        raise ScaffoldError(
            f"Invalid {field_name} {raw!r}: must start with a letter and contain only "
            "letters, digits, hyphens, or underscores"
        )
    normalized = cleaned.lower()
    if keyword.iskeyword(normalized.replace("-", "_")):
        raise ScaffoldError(f"Invalid {field_name} {raw!r}: Python keyword is not allowed")
    return normalized


def _validate_effect_row(raw: str) -> str:
    if not isinstance(raw, str):
        raise ScaffoldError("effect_row must be a string")
    cleaned = raw.strip().lower()
    if cleaned not in CANONICAL_EFFECTS:
        raise ScaffoldError(f"Invalid effect_row {raw!r}; expected one of: {', '.join(sorted(CANONICAL_EFFECTS))}")
    return cleaned


def _safe_write(target: Path, data: bytes | str) -> None:
    try:
        if isinstance(data, bytes):
            atomic_write_bytes(target, data, fsync=True)
        else:
            atomic_write_text(target, data, fsync=True)
    except OSError as exc:
        raise ScaffoldError(f"Atomic write failed for {target}: {exc}") from exc


def _extract_docstring_summary(tree: ast.Module) -> str:
    raw = (ast.get_docstring(tree, clean=True) or "").strip()
    if not raw:
        return ""
    first_para = raw.split("\n\n", 1)[0]
    return " ".join(line.strip() for line in first_para.splitlines() if line.strip())


def _inspect_python_script(raw_path: str | Path) -> dict[str, Any]:
    """Inspect a Python script via pure stdlib AST after Bucket-A hygiene scanning."""
    script_path = Path(raw_path)
    label = script_path.name or "script.py"
    if not script_path.is_file():
        raise ScaffoldError(f"--from-script file not found or not a regular file: {label}")
    try:
        source_text = script_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScaffoldError(f"Failed to read --from-script '{label}': {exc}") from exc

    hygiene_hits = scan_text_for_hygiene_violations(source_text, label=label)
    if hygiene_hits:
        raise ScaffoldError(f"Bucket-A hygiene check failed for --from-script: {'; '.join(hygiene_hits)}")

    try:
        tree = ast.parse(source_text, filename=label)
    except SyntaxError as exc:
        loc = f"line {exc.lineno}, column {exc.offset}" if exc.lineno is not None else "unknown location"
        raise ScaffoldError(f"Syntax error in --from-script '{label}' at {loc}: {exc.msg}") from exc

    func_map: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and not node.name.startswith("_"):
            func_map.setdefault(node.name, node)

    public_functions = list(func_map)
    entry_callable = next((n for n in _ENTRY_CALLABLE_PRIORITY if n in func_map), public_functions[0] if public_functions else None)
    entry_node = func_map.get(entry_callable) if entry_callable is not None else None
    entry_params = (
        [a.arg for a in (*entry_node.args.posonlyargs, *entry_node.args.args, *entry_node.args.kwonlyargs)]
        if entry_node is not None
        else []
    )
    return {
        "source_name": label,
        "source_sha384": sha384_bytes(source_text.encode("utf-8")),
        "docstring": _extract_docstring_summary(tree),
        "entry_callable": entry_callable,
        "public_functions": public_functions,
        "entry_params": entry_params,
    }


def _render_manifest(
    *,
    namespace: str,
    slug: str,
    module_slug: str,
    description: str,
    effect_row: str,
    author: str,
    created_utc: str,
    source_meta: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    pack_id = f"{namespace}/{slug}"
    step_params: dict[str, Any] = {"handler": f"{module_slug}.py", "effect_row": effect_row}
    metadata: dict[str, Any] = {
        "created_utc": created_utc,
        "author": author,
        "pqc_signable": True,
        "digest_algorithm": "sha384",
        "manifest_schema": MANIFEST_SCHEMA_VERSION,
    }
    expr_target = f"{module_slug}.py"
    if source_meta is not None:
        entry = source_meta.get("entry_callable")
        if entry:
            step_params["entry_callable"] = entry
            expr_target = f"{module_slug}.py:{entry}"
        metadata.update({
            "crystallized_from": source_meta["source_name"],
            "source_sha384": source_meta["source_sha384"],
            "ast_parsed_only": True,
            "entry_callable": entry,
            "public_functions": list(source_meta["public_functions"]),
            "entry_params": list(source_meta["entry_params"]),
        })
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "id": pack_id,
        "uri": f"depot://{pack_id}",
        "name": " ".join(p.capitalize() for p in re.split(r"[-_]+", slug) if p),
        "version": DEFAULT_PACK_VERSION,
        "description": description,
        "ability": slug,
        "effect_row": effect_row,
        "abilities": [slug],
        "input_schema": {
            "type": "object",
            "properties": {"query": {"type": "string", "description": "Input prompt or payload string."}},
            "additionalProperties": True,
        },
        "output_schema": {
            "type": "object",
            "required": ["ok", "pack_id", "echo"],
            "properties": {"ok": {"type": "boolean"}, "pack_id": {"type": "string"}, "echo": {"type": "string"}},
            "additionalProperties": True,
        },
        "steps": [{"id": "s0_execute", "kind": "det", "params": step_params}],
        "expr": {"op": "call", "target": expr_target},
        "tags": list(dict.fromkeys([namespace, effect_row, "community"])),
        "metadata": metadata,
    }


def _render_handler(
    *,
    pack_id: str,
    description: str,
    effect_row: str,
    source_meta: Mapping[str, Any] | None = None,
) -> str:
    safe_doc = description.replace('"""', "'''")
    if source_meta is None:
        return textwrap.dedent(f'''\
            """SmartScript handler for {pack_id}.

            {safe_doc}
            """

            from __future__ import annotations

            from collections.abc import Mapping
            from typing import Any

            PACK_ID = "{pack_id}"
            EFFECT_ROW = "{effect_row}"

            __all__ = ["EFFECT_ROW", "PACK_ID", "run"]


            def run(inputs: Mapping[str, Any]) -> dict[str, Any]:
                """Execute the pack handler using pure Python standard library logic."""
                if not isinstance(inputs, Mapping):
                    msg = "inputs must be a mapping"
                    raise TypeError(msg)
                raw_query = inputs.get("query", "")
                echo = "" if raw_query is None else str(raw_query)
                return {{
                    "ok": True,
                    "pack_id": PACK_ID,
                    "effect_row": EFFECT_ROW,
                    "echo": echo,
                }}
            ''')
    source_name_lit = json.dumps(source_meta["source_name"])
    entry_lit = repr(source_meta["entry_callable"])
    funcs_lit = repr(tuple(source_meta["public_functions"]))
    return textwrap.dedent(f'''\
        """SmartScript handler for {pack_id}.

        {safe_doc}
        """

        from __future__ import annotations

        from collections.abc import Mapping
        from typing import Any

        PACK_ID = "{pack_id}"
        EFFECT_ROW = "{effect_row}"
        SOURCE_SCRIPT = {source_name_lit}
        ENTRY_CALLABLE = {entry_lit}
        PUBLIC_FUNCTIONS = {funcs_lit}

        __all__ = ["EFFECT_ROW", "ENTRY_CALLABLE", "PACK_ID", "PUBLIC_FUNCTIONS", "SOURCE_SCRIPT", "run"]


        def run(inputs: Mapping[str, Any]) -> dict[str, Any]:
            """Execute the crystallized pack wrapper using pure Python standard library logic."""
            if not isinstance(inputs, Mapping):
                msg = "inputs must be a mapping"
                raise TypeError(msg)
            raw_query = inputs.get("query", "")
            echo = "" if raw_query is None else str(raw_query)
            return {{
                "ok": True,
                "pack_id": PACK_ID,
                "effect_row": EFFECT_ROW,
                "entry_callable": ENTRY_CALLABLE,
                "echo": echo,
            }}
        ''')


def _render_test_module(*, namespace: str, slug: str, module_slug: str, pack_id: str, uri: str, effect_row: str) -> str:
    return textwrap.dedent(f'''\
        """Contract tests for the {pack_id} SmartScript pack."""

        from __future__ import annotations

        import importlib.util
        from pathlib import Path
        from typing import Any

        from smartscript_depot.core.dag import load_manifest_from_file
        from smartscript_depot.core.registry import PackRegistry

        PACK_DIR = Path(__file__).resolve().parent
        MANIFEST_PATH = PACK_DIR / "{slug}.smartscript.json"
        HANDLER_PATH = PACK_DIR / "{module_slug}.py"


        def _load_handler() -> Any:
            spec = importlib.util.spec_from_file_location("{module_slug}", HANDLER_PATH)
            assert spec is not None and spec.loader is not None
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module


        def test_manifest_loads_via_file_and_registry() -> None:
            manifest = load_manifest_from_file(MANIFEST_PATH)
            assert manifest.schema_version == "{MANIFEST_SCHEMA_VERSION}"
            assert manifest.id == "{pack_id}"
            assert manifest.metadata.get("pqc_signable") is True
            assert manifest.metadata.get("digest_algorithm") == "sha384"

            registry = PackRegistry(include_defaults=False, discover_plugins=False)
            registry.register_root("{namespace}", PACK_DIR)
            resolved = registry.resolve_uri("{uri}")
            assert resolved.resolve() == MANIFEST_PATH.resolve()


        def test_handler_output_contract() -> None:
            handler = _load_handler()
            result = handler.run({{"query": "hello depot"}})
            assert result["ok"] is True
            assert result["pack_id"] == "{pack_id}"
            assert result["effect_row"] == "{effect_row}"
            assert result["echo"] == "hello depot"
        ''')


def _render_readme(*, pack_id: str, uri: str, slug: str, module_slug: str, description: str, effect_row: str) -> str:
    return textwrap.dedent(f"""\
        # {pack_id}

        {description}

        - **URI:** `{uri}`
        - **Manifest:** `{slug}.smartscript.json` (`{MANIFEST_SCHEMA_VERSION}`)
        - **Handler:** `{module_slug}.py` (pure Python stdlib)
        - **Effect Row:** `{effect_row}`
        - **Signing:** FIPS 205 SLH-DSA signable (`sha384` digest)

        ## Quick Test

        ```bash
        python -m pytest -q test_{module_slug}.py
        ```

        ## Dry-Run Handler

        ```bash
        python -c "import {module_slug}; print({module_slug}.run({{'query': 'dry-run'}}))"
        ```

        ## FIPS 205 Signing

        Sign this manifest into a detached `.envelope.json` sidecar and pin its
        public key JSON under `trust_store/` so strict registries verify it:

        ```bash
        python -m smartscript_depot.bridge.scaffold_cli init-pack {slug} --sign --force
        ```

        Never commit private key material; only publish the `.envelope.json` sidecar
        and public `*.pk.json` trust-store entry.
        """)


def _sign_manifest_with_fips205(*, manifest_path: Path, target_dir: Path, slug: str) -> dict[str, str]:
    from smartscript_depot.verification.pqc_key_rotation import rotate_signing_epoch, sign_pack_file

    key_id = f"{slug}-slh-dsa-e1"
    sidecar_path = manifest_path.with_suffix(manifest_path.suffix + ".envelope.json")
    trust_store_dir = target_dir / "trust_store"
    with tempfile.TemporaryDirectory(prefix="ssdepot_pqc_") as tmp_dir:
        ephemeral_dir = Path(tmp_dir)
        rotated = rotate_signing_epoch(ephemeral_dir, current_epoch=0, key_id=key_id)
        sign_pack_file(manifest_path, secret_key_path=rotated["secret_key_path"], out_path=sidecar_path, deterministic=True)
        pk_files = sorted(ephemeral_dir.glob("*.pk.json"))
        if not pk_files:
            raise ScaffoldError("FIPS 205 key generation did not produce a public key JSON file")
        pk_dst = trust_store_dir / pk_files[0].name
        _safe_write(pk_dst, pk_files[0].read_bytes())
    return {
        "key_id": key_id,
        "signature_sidecar": sidecar_path.relative_to(target_dir).as_posix(),
        "trust_store_dir": trust_store_dir.relative_to(target_dir).as_posix(),
        "public_key_file": pk_dst.relative_to(target_dir).as_posix(),
    }


def _verify_pack_offline(*, uri: str, namespace: str, target_dir: Path, sign: bool) -> dict[str, Any]:
    from smartscript_depot.core.algebra import AlgebraCompileError
    from smartscript_depot.core.dag import DagValidationError
    from smartscript_depot.core.executor import DagExecutor
    from smartscript_depot.core.registry import PackRegistry, PackTrustError

    trust_store_dir = target_dir / "trust_store" if sign else None
    try:
        registry = PackRegistry(
            include_defaults=False,
            discover_plugins=False,
            pqc_strict=sign,
            trust_store_dir=trust_store_dir,
        )
        registry.register_root(namespace, target_dir)
        executor = DagExecutor(registry=registry, offline=True, pqc_strict=sign)
        receipt = executor.execute(uri)
    except (DagValidationError, AlgebraCompileError, PackTrustError, OSError, TypeError, ValueError) as exc:
        raise ScaffoldError(f"Offline verification failed for {uri}: {exc}") from exc
    if receipt.status != "ok":
        raise ScaffoldError(
            f"Offline verification failed for {uri}: status={receipt.status!r}, "
            f"error={receipt.outputs.get('error')!r}"
        )
    return {
        "ok": True,
        "status": receipt.status,
        "script_id": receipt.script_id,
        "run_id": receipt.run_id,
        "provenance": receipt.provenance,
    }


def scaffold_pack(
    name: str,
    *,
    output_dir: str | Path | None = None,
    namespace: str = DEFAULT_NAMESPACE,
    description: str | None = None,
    effect_row: str = DEFAULT_EFFECT_ROW,
    author: str = DEFAULT_AUTHOR,
    sign: bool = False,
    force: bool = False,
    from_script: str | Path | None = None,
    verify_offline: bool = False,
) -> dict[str, Any]:
    """Scaffold a ready-to-run SmartScript v2.1 pack bundle on disk."""
    slug = _validate_identifier(name, field_name="pack name")
    norm_ns = _validate_identifier(namespace, field_name="namespace")
    norm_effect = _validate_effect_row(effect_row)
    source_meta = _inspect_python_script(from_script) if from_script is not None else None
    module_slug = slug.replace("-", "_")
    pack_id = f"{norm_ns}/{slug}"
    uri = f"depot://{pack_id}"
    if isinstance(description, str) and description.strip():
        desc = description.strip()
    elif source_meta is not None and source_meta["docstring"]:
        desc = str(source_meta["docstring"])
    else:
        desc = f"Community SmartScript pack {pack_id} ({norm_effect})."
    norm_author = author.strip() if isinstance(author, str) and author.strip() else DEFAULT_AUTHOR

    target_dir = Path(output_dir) if output_dir is not None else Path.cwd() / slug
    manifest_name, handler_name, test_name, readme_name = f"{slug}.smartscript.json", f"{module_slug}.py", f"test_{module_slug}.py", "README.md"
    planned = [manifest_name, handler_name, test_name, readme_name] + ([f"{manifest_name}.envelope.json"] if sign else [])
    if not force:
        existing = [n for n in planned if (target_dir / n).exists()]
        if existing:
            raise ScaffoldError(f"Refusing to overwrite existing file(s) without --force: {', '.join(existing)}")

    manifest_bytes = (
        json.dumps(
            _render_manifest(
                namespace=norm_ns,
                slug=slug,
                module_slug=module_slug,
                description=desc,
                effect_row=norm_effect,
                author=norm_author,
                created_utc=utc_now_iso(),
                source_meta=source_meta,
            ),
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    handler_text = _render_handler(pack_id=pack_id, description=desc, effect_row=norm_effect, source_meta=source_meta)
    test_text = _render_test_module(namespace=norm_ns, slug=slug, module_slug=module_slug, pack_id=pack_id, uri=uri, effect_row=norm_effect)
    readme_text = _render_readme(pack_id=pack_id, uri=uri, slug=slug, module_slug=module_slug, description=desc, effect_row=norm_effect)

    violations = [
        hit
        for label, text in (
            ("--description", desc), ("--author", norm_author), (manifest_name, manifest_bytes.decode("utf-8")),
            (handler_name, handler_text), (test_name, test_text), (readme_name, readme_text),
        )
        for hit in scan_text_for_hygiene_violations(text, label=label)
    ]
    if violations:
        raise ScaffoldError(f"Bucket-A hygiene check failed: {'; '.join(violations)}")

    for fname, content in ((manifest_name, manifest_bytes), (handler_name, handler_text), (test_name, test_text), (readme_name, readme_text)):
        _safe_write(target_dir / fname, content)

    written = [manifest_name, handler_name, test_name, readme_name]
    signing_meta: dict[str, str] = {}
    if sign:
        signing_meta = _sign_manifest_with_fips205(manifest_path=target_dir / manifest_name, target_dir=target_dir, slug=slug)
        written.extend([signing_meta["signature_sidecar"], signing_meta["public_key_file"]])

    verification: dict[str, Any] | None = None
    if verify_offline:
        verification = _verify_pack_offline(uri=uri, namespace=norm_ns, target_dir=target_dir, sign=sign)

    result: dict[str, Any] = {
        "ok": True,
        "pack_id": pack_id,
        "uri": uri,
        "output_dir": str(target_dir),
        "files": written,
        "sha384": sha384_bytes(manifest_bytes),
        "effect_row": norm_effect,
        "hygiene_clean": True,
        "pqc_signable": True,
        "signed": bool(sign),
        "next_commands": [
            f"python -m pytest -q {test_name}",
            f'python -c "import {module_slug}; print({module_slug}.run({{\'query\': \'hello\'}}))"',
        ],
    }
    if signing_meta:
        result.update(signing_meta)
    if source_meta is not None:
        result.update({
            "crystallized": True,
            "source_script": source_meta["source_name"],
            "entry_callable": source_meta["entry_callable"],
            "public_functions": list(source_meta["public_functions"]),
        })
    if verification is not None:
        result["verified_offline"] = True
        result["verification"] = verification
    return result


def _format_plain(result: Mapping[str, Any]) -> str:
    lines = [
        f"Pack ID: {result['pack_id']}",
        f"URI: {result['uri']}",
        f"Output Dir: {result['output_dir']}",
        "Files:",
        *(f"  - {rel}" for rel in result["files"]),
        f"SHA-384: {result['sha384']}",
        f"Hygiene Clean: {result['hygiene_clean']}",
        f"PQC Signable: {result['pqc_signable']}",
        f"Signed: {result['signed']}",
    ]
    if result.get("signed"):
        lines.extend([
            f"Key ID: {result['key_id']}",
            f"Signature Sidecar: {result['signature_sidecar']}",
            f"Trust Store Dir: {result['trust_store_dir']}",
        ])
    if result.get("crystallized"):
        lines.append(f"Crystallized From: {result['source_script']} (entry={result['entry_callable']})")
    if result.get("verified_offline"):
        v = result["verification"]
        lines.append(f"Offline Verified: True (status={v['status']}, provenance={v['provenance']})")
    lines.append("Next Commands:")
    lines.extend(f"  {cmd}" for cmd in result["next_commands"])
    return "\n".join(lines)


def _handle_cli(args: argparse.Namespace) -> int:
    result = scaffold_pack(
        args.name,
        output_dir=args.output_dir,
        namespace=args.namespace,
        description=args.description,
        effect_row=args.effect_row,
        author=args.author,
        sign=bool(args.sign),
        force=bool(args.force),
        from_script=args.from_script,
        verify_offline=bool(args.verify_offline),
    )
    emit_json_or_text(result, as_json=bool(args.json), plain_formatter=_format_plain)
    return 0


_CLI_SPEC = CliSpec(
    prog="smartscript-depot-init-pack",
    description="Scaffold a ready-to-run SmartScript v2.1 community pack bundle. Accepts either `init-pack <name>` or direct `<name>`.",
    handler=_handle_cli,
    subcommand="init-pack",
    add_json=True,
    json_help="Emit JSON output.",
    error_types=(ScaffoldError,),
    args=(
        (("name",), {"help": "Pack slug/name (e.g., hello-world)."}),
        (("--output-dir",), {"default": None, "help": "Target directory for the bundle."}),
        (("--namespace",), {"default": DEFAULT_NAMESPACE, "help": "Pack namespace."}),
        (("--description",), {"default": None, "help": "Pack description."}),
        (("--effect-row",), {"default": DEFAULT_EFFECT_ROW, "help": f"Canonical effect row ({', '.join(sorted(CANONICAL_EFFECTS))})."}),
        (("--author",), {"default": DEFAULT_AUTHOR, "help": "Pack author metadata."}),
        (("--sign",), {"action": "store_true", "help": "Generate an ephemeral FIPS 205 SLH-DSA keypair and sign the manifest."}),
        (("--force",), {"action": "store_true", "help": "Overwrite existing scaffolded files in the target directory."}),
        (("--from-script",), {"default": None, "help": "Existing Python script to crystallize via pure AST parsing without executing it."}),
        (("--verify-offline",), {"action": "store_true", "help": "Smoke-verify the scaffolded pack offline via DagExecutor."}),
    ),
)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for the 1-command community pack scaffolder."""
    return run_cli_main(_CLI_SPEC, argv)


if __name__ == "__main__":
    raise SystemExit(main())
