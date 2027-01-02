"""Dual-framing stdio transport and CLI argument parsing for the MCP server."""

from __future__ import annotations

import argparse
import io
import json
import sys
from typing import Any


def _is_binary_stream(stream: Any) -> bool:
    return isinstance(stream, (io.RawIOBase, io.BufferedIOBase))


def _resolve_stdio_streams(stdin: Any, stdout: Any) -> tuple[Any, Any, bool]:
    in_stream = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    out_stream = getattr(sys.stdout, "buffer", sys.stdout) if stdout is None else stdout
    is_binary = _is_binary_stream(in_stream)
    return in_stream, out_stream, is_binary


def _read_exact_bytes(stream: Any, length: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_exact_utf8_chars(stream: Any, byte_length: int) -> str | None:
    collected: list[str] = []
    byte_count = 0
    while byte_count < byte_length:
        chunk = stream.read(1)
        if not chunk:
            return None
        collected.append(chunk)
        byte_count += len(chunk.encode("utf-8"))
    return "".join(collected)


def _read_content_length_binary(
    in_stream: Any,
    first_line: bytes,
) -> tuple[str, str | None, str | None]:
    content_length: int | None = None
    current_line = first_line
    while True:
        if current_line.lower().startswith(b"content-length:"):
            val_bytes = current_line.split(b":", 1)[1].strip()
            try:
                content_length = int(val_bytes)
            except ValueError:
                return "content-length", None, "Invalid Content-Length header"
        next_line = in_stream.readline()
        if not next_line:
            return "eof", None, None
        next_stripped = next_line.strip()
        if not next_stripped:
            break
        current_line = next_stripped

    if content_length is None or content_length < 0:
        return "content-length", None, "Missing or negative Content-Length header"
    body_bytes = _read_exact_bytes(in_stream, content_length)
    if body_bytes is None:
        return "eof", None, None
    try:
        return "content-length", body_bytes.decode("utf-8"), None
    except UnicodeDecodeError:
        return "content-length", None, "Invalid UTF-8 in framed payload"


def _read_message_binary(in_stream: Any) -> tuple[str, str | None, str | None]:
    """Read one framed message from a binary stream.

    Returns ``(framing, payload_text, error_message)``.
    ``framing == "eof"`` signals clean EOF.
    """
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return "eof", None, None
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith((b"content-length:", b"content-type:")):
            return _read_content_length_binary(in_stream, stripped)
        try:
            return "newline", stripped.decode("utf-8"), None
        except UnicodeDecodeError:
            return "newline", None, "Invalid UTF-8 in JSON-RPC line"


def _read_content_length_text(
    in_stream: Any,
    first_line: str,
) -> tuple[str, str | None, str | None]:
    content_length: int | None = None
    current_line = first_line
    while True:
        if current_line.lower().startswith("content-length:"):
            val_str = current_line.split(":", 1)[1].strip()
            try:
                content_length = int(val_str)
            except ValueError:
                return "content-length", None, "Invalid Content-Length header"
        next_line = in_stream.readline()
        if not next_line:
            return "eof", None, None
        next_stripped = next_line.strip()
        if not next_stripped:
            break
        current_line = next_stripped

    if content_length is None or content_length < 0:
        return "content-length", None, "Missing or negative Content-Length header"
    body_text = _read_exact_utf8_chars(in_stream, content_length)
    if body_text is None:
        return "eof", None, None
    return "content-length", body_text, None


def _read_message_text(in_stream: Any) -> tuple[str, str | None, str | None]:
    """Read one framed message from a text stream."""
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return "eof", None, None
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(("content-length:", "content-type:")):
            return _read_content_length_text(in_stream, stripped)
        return "newline", stripped, None


def _write_message(out_stream: Any, response: dict[str, Any], framing: str) -> None:
    serialized = json.dumps(response, ensure_ascii=False)
    is_out_binary = _is_binary_stream(out_stream)

    if framing == "content-length":
        body_bytes = serialized.encode("utf-8")
        if is_out_binary:
            header = f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
            out_stream.write(header + body_bytes)
        else:
            out_stream.write(f"Content-Length: {len(body_bytes)}\r\n\r\n{serialized}")
    elif is_out_binary:
        out_stream.write((serialized + "\n").encode("utf-8"))
    else:
        out_stream.write(serialized + "\n")

    out_stream.flush()


def _parse_cli_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="smartscript_depot.bridge.mcp_server",
        description="SmartScript Depot pure-stdlib MCP stdio server.",
    )
    parser.add_argument(
        "--pqc-strict",
        action="store_true",
        default=False,
        help="Fail closed unless packs pass FIPS 205 SLH-DSA verification and entry-point airlock.",
    )
    parser.add_argument(
        "--trust-store-dir",
        default=None,
        help="Directory containing trusted *.pk.json FIPS 205 SLH-DSA public keys.",
    )
    return parser.parse_args(argv)
