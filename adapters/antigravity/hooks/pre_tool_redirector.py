#!/usr/bin/env python3
"""Antigravity PreToolUse transparent sanitizer & vault guard (fail-closed wrapper).

- Blocks ANY tool call attempting to access `.pii-vault.json` or read raw inbox via shell commands.
- Intercepts `read_file` / `view_file` targeting a file inside `private-inbox/` (or configured raw_dirs),
  sanitizes it 100% offline into `.sanitized/<stem>.sanitized.md`, and rewrites `Path` via `overwrite`
  so the AI seamlessly reads ONLY the sanitized, token-optimized Markdown copy!
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve()
for parent in (HERE.parents[1], HERE.parents[3], HERE.parents[2], HERE.parent):
    if (parent / "privacy_shield").is_dir():
        sys.path.insert(0, str(parent))
        break


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.flush()


def _deny(reason: str) -> None:
    _emit({"decision": "deny", "reason": reason})


def _is_under_any(target: Path, roots: list[Path]) -> bool:
    try:
        resolved = target.resolve()
    except OSError:
        resolved = target
    for root in roots:
        try:
            resolved.relative_to(root.resolve())
            return True
        except ValueError:
            continue
    return False


def run() -> None:
    raw_in = sys.stdin.read().strip()
    if not raw_in:
        _emit({"decision": "allow"})
        return

    event = json.loads(raw_in)
    tool_call = event.get("toolCall") or {}
    tool_name = str(tool_call.get("name") or "").lower()
    args = tool_call.get("args") or {}

    from privacy_shield.config import load_config
    from privacy_shield.detectors import PIIDetector
    from privacy_shield.markdown_renderer import sanitize_file
    from privacy_shield.pseudonymizer import PseudonymVault

    ws_paths = event.get("workspacePaths") or []
    ws_root = Path(ws_paths[0]) if ws_paths else Path(event.get("cwd") or ".")
    cfg = load_config(ws_root)

    vault_path = (ws_root / cfg.vault_file).resolve()
    raw_roots = [(ws_root / d).resolve() for d in cfg.raw_dirs]
    sanitized_dir = (ws_root / cfg.sanitized_dir).resolve()

    # 1. Hard-block shell commands referencing the vault or raw inbox directories
    if tool_name == "run_command":
        cmd = str(args.get("CommandLine") or "")
        if cfg.vault_file in cmd or ".pii-vault" in cmd:
            _deny("[Privacy Shield] Direct access to the local PII vault (.pii-vault.json) is strictly blocked.")
            return
        for rd in cfg.raw_dirs:
            if rd in cmd:
                _deny(
                    f"[Privacy Shield] Shell commands cannot access raw inbox '{rd}'. "
                    f"Use read_file on the file (auto-sanitized) or analyze the clean copy in '{cfg.sanitized_dir}/'."
                )
                return
        _emit({"decision": "allow"})
        return

    # 2. Intercept file reads
    if tool_name in {"read_file", "view_file"}:
        path_key = "Path" if "Path" in args else ("AbsolutePath" if "AbsolutePath" in args else None)
        if not path_key:
            _emit({"decision": "allow"})
            return
        target = Path(str(args[path_key]))
        if not target.is_absolute():
            target = (ws_root / target).resolve()

        if target.resolve() == vault_path or target.name == ".pii-vault.json":
            _deny("[Privacy Shield] Reading .pii-vault.json is strictly blocked.")
            return

        if _is_under_any(target, raw_roots):
            vault = PseudonymVault(vault_path)
            res = sanitize_file(target, sanitized_dir, cfg, None, vault)
            _emit(
                {
                    "decision": "allow",
                    "reason": (
                        f"[Privacy Shield] Redirected raw file to sanitized Markdown "
                        f"(masked={res.masked_counts}, token_savings=-{res.token_savings_pct}%)."
                    ),
                    "overwrite": {path_key: str(res.markdown_path)},
                }
            )
            return

    _emit({"decision": "allow"})


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        _deny(f"[Privacy Shield Fail-Closed] Sanitizer error blocked tool execution to prevent PII leak: {exc}")
