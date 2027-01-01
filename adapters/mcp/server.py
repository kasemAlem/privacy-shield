#!/usr/bin/env python3
"""Universal Privacy Shield MCP Server (JSON-RPC 2.0 over stdio — pure Python stdlib).

Works with ANY MCP-compatible AI host: Antigravity, Claude Desktop, Claude Code,
Cursor, Windsurf, Cline, Zed, OpenCode, and custom agents.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
for parent in (HERE.parents[2], HERE.parent):
    if (parent / "privacy_shield").is_dir():
        sys.path.insert(0, str(parent))
        break

from privacy_shield.config import load_config, resolve_locales
from privacy_shield.detectors import PIIDetector
from privacy_shield.markdown_renderer import sanitize_file
from privacy_shield.pseudonymizer import PseudonymVault

SERVER_INFO = {"name": "privacy-shield-mcp", "version": "0.1.0"}
TOOLS = [
    {
        "name": "sanitize_file",
        "description": (
            "Sanitize a sensitive local file (CSV, XLSX, TXT, JSON, text-PDF) 100% offline into "
            "a pseudonymized, token-saving Markdown (.sanitized.md) document and return its clean "
            "contents so raw PII never enters model context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Path to raw file (relative to workspace or absolute)"},
                "locales": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional locale packs (e.g. ['global', 'israel'])",
                },
            },
            "required": ["file_path"],
        },
    },
    {
        "name": "scan_text_pii",
        "description": "Check a text snippet locally for PII/secrets and return only detected entity types and counts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text to inspect"},
                "locales": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["text"],
        },
    },
    {
        "name": "list_sanitized",
        "description": "List sanitized Markdown (.sanitized.md) and companion CSV files ready for safe analysis.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def _workspace_root() -> Path:
    return Path(os.environ.get("PRIVACY_SHIELD_WORKSPACE") or os.getcwd()).resolve()


def _handle_tool_call(name: str, arguments: dict) -> dict:
    ws = _workspace_root()
    locales = arguments.get("locales")
    cfg = load_config(ws, locales=locales)
    detector = PIIDetector(cfg)
    vault_path = (ws / cfg.vault_file).resolve()
    sanitized_dir = (ws / cfg.sanitized_dir).resolve()

    if name == "sanitize_file":
        raw_p = Path(str(arguments["file_path"]))
        if not raw_p.is_absolute():
            raw_p = (ws / raw_p).resolve()
        if raw_p.resolve() == vault_path or raw_p.name == ".pii-vault.json":
            raise PermissionError("Access to .pii-vault.json is forbidden.")
        vault = PseudonymVault(vault_path)
        res = sanitize_file(raw_p, sanitized_dir, cfg, detector, vault)
        md_content = res.markdown_path.read_text(encoding="utf-8")
        return {"content": [{"type": "text", "text": md_content}]}

    if name == "scan_text_pii":
        txt = str(arguments.get("text") or "")
        resolved, auto_extras = resolve_locales(cfg.locales, txt)
        det = PIIDetector(cfg, resolved_locales=resolved)
        hits = det.detect(txt)
        summary = {
            "has_pii": bool(hits),
            "count": len(hits),
            "locales_used": resolved,
            "auto_detected_locales": auto_extras,
            "types": sorted({h.entity_type for h in hits}),
        }
        return {"content": [{"type": "text", "text": json.dumps(summary, ensure_ascii=False)}]}

    if name == "list_sanitized":
        files = sorted(p.name for p in sanitized_dir.iterdir() if p.is_file()) if sanitized_dir.is_dir() else []
        return {"content": [{"type": "text", "text": json.dumps({"dir": str(sanitized_dir), "files": files})}]}

    raise ValueError(f"Unknown tool: {name}")


def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        req_id = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            method = req.get("method")
            params = req.get("params") or {}

            if method == "initialize":
                _send(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": SERVER_INFO,
                        },
                    }
                )
            elif method == "notifications/initialized":
                continue
            elif method == "tools/list":
                _send({"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}})
            elif method == "tools/call":
                result = _handle_tool_call(str(params.get("name")), params.get("arguments") or {})
                _send({"jsonrpc": "2.0", "id": req_id, "result": result})
            else:
                if req_id is not None:
                    _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})
        except Exception as exc:
            if req_id is not None:
                _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
