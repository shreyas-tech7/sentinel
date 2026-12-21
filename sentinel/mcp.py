"""MCP server over stdio (standard library only): `python -m sentinel.mcp`.

Implements JSON-RPC 2.0 line-delimited messages: initialize, notifications/
initialized, ping, tools/list and tools/call. Tools: scan, gate, fix_plan,
explain and checklist. Every tool reads only inside the path argument it gets.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .explain import checklist, explain
from .fix import FixError, run_fix
from .gate import GateError, gate
from .scanner import scan_report

PROTOCOL_VERSION = "2025-06-18"

TOOLS = [
    {
        "name": "scan",
        "description": "Scan a file or directory you own for SENTINEL findings.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory to scan."},
                "include": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional include globs relative to path.",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "gate",
        "description": "Pass or block on Critical/High findings (exit 0 pass, 1 block).",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "File or directory to gate."}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fix_plan",
        "description": "Return deterministic Critical/High fixes with fail-then-pass proof tests. Never writes.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "File or directory to plan fixes for."}},
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "explain",
        "description": "Explain a rule id, V-class or catalog id and point at its fix.",
        "inputSchema": {
            "type": "object",
            "properties": {"id": {"type": "string", "description": "e.g. SENT-VIBE-07, V07, SENT-INJ-01"}},
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "checklist",
        "description": "Return the checklist of covered classes and the gate command.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


class ToolError(ValueError):
    pass


def _resolve_root(raw: object) -> Path:
    """Resolve the path argument and refuse symlinks that escape it."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ToolError("path must be a non-empty string")
    root = Path(raw).resolve()
    if not root.exists():
        raise ToolError(f"path not found: {raw}")
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in list(dirnames) + filenames:
                entry = Path(dirpath) / name
                if entry.is_symlink():
                    target = entry.resolve()
                    try:
                        target.relative_to(root)
                    except ValueError as exc:
                        raise ToolError(f"symlink escapes the given path: {entry}") from exc
    return root


def call_tool(name: str, arguments: dict) -> dict:
    """Run one tool and return a JSON-serializable result dict."""
    if not isinstance(arguments, dict):
        raise ToolError("arguments must be an object")
    if name == "scan":
        root = _resolve_root(arguments.get("path"))
        include = arguments.get("include", [])
        if not isinstance(include, list) or not all(isinstance(x, str) for x in include):
            raise ToolError("include must be an array of strings")
        return scan_report(root, tuple(include))
    if name == "gate":
        root = _resolve_root(arguments.get("path"))
        return gate(root)
    if name == "fix_plan":
        root = _resolve_root(arguments.get("path"))
        result = run_fix(root, write=False)
        return {
            "mode": "fix_plan",
            "target": str(root),
            "fixes": result["fixes"],
            "unfixed": result["unfixed"],
            "proof_tests": result["proof_tests"],
            "remaining_critical_high": len(result["remaining_critical_high"]),
            "new_findings_count": result["new_findings_count"],
            "all_critical_high_fixed": result["all_critical_high_fixed"],
            "exit_code": result["exit_code"],
        }
    if name == "explain":
        ident = arguments.get("id")
        if not isinstance(ident, str):
            raise ToolError("id must be a string")
        entry = explain(ident)
        if entry is None:
            raise ToolError(f"unknown id: {ident}")
        return entry
    if name == "checklist":
        return checklist()
    raise ToolError(f"unknown tool: {name}")


def _text_result(payload: dict, is_error: bool = False) -> dict:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
        "isError": is_error,
    }


def _error(msg_id: object, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle(message: dict) -> dict | None:
    """Handle one JSON-RPC message. Returns a response, or None for notifications."""
    method = message.get("method")
    msg_id = message.get("id")
    params = message.get("params") or {}
    if "id" not in message:
        return None
    if not isinstance(method, str):
        return _error(msg_id, -32600, "Invalid Request")
    if method.startswith("notifications/"):
        return None
    if method == "initialize":
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": version if isinstance(version, str) and version else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "sentinel", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        if not isinstance(params, dict):
            return _error(msg_id, -32602, "Invalid params")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if name not in {t["name"] for t in TOOLS}:
            return _error(msg_id, -32602, f"Unknown tool: {name}")
        try:
            payload = call_tool(name, arguments if arguments is not None else {})
            return {"jsonrpc": "2.0", "id": msg_id, "result": _text_result(payload)}
        except (ToolError, GateError, FixError, OSError) as exc:
            return {"jsonrpc": "2.0", "id": msg_id,
                    "result": _text_result({"error": str(exc)}, is_error=True)}
        except Exception as exc:  # never crash the stdio loop on one call
            return {"jsonrpc": "2.0", "id": msg_id,
                    "result": _text_result({"error": f"{type(exc).__name__}: {exc}"}, is_error=True)}
    return _error(msg_id, -32601, f"Method not found: {method}")


def serve(stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    inp = stdin or sys.stdin
    out = stdout or sys.stdout
    for line in inp:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            response = _error(None, -32700, "Parse error")
        else:
            if not isinstance(message, dict):
                response = _error(None, -32600, "Invalid Request")
            else:
                response = handle(message)
        if response is not None:
            out.write(json.dumps(response) + "\n")
            out.flush()
    return 0


def main() -> int:
    return serve()


if __name__ == "__main__":
    raise SystemExit(main())
