#!/usr/bin/env python3
"""Claude Code hook adapter (UserPromptSubmit + PreToolUse) — fail-closed."""

from __future__ import annotations

import json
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


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "prompt"
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    event = json.loads(raw)
    ws = Path(event.get("cwd") or ".").resolve()
    cfg = load_config(ws)

    if mode == "prompt":
        prompt_text = str(event.get("prompt") or "")
        resolved, _ = resolve_locales(cfg.locales, prompt_text)
        detector = PIIDetector(cfg, resolved_locales=resolved)
        hits = detector.detect(prompt_text)
        if hits:
            types = ", ".join(sorted({h.entity_type for h in hits}))
            print(
                f"[Privacy Shield] Blocked prompt containing raw PII ({types}). "
                f"Drop raw files into '{cfg.raw_dirs[0]}/' to auto-sanitize offline first.",
                file=sys.stderr,
            )
            return 2  # Claude Code convention: exit 2 blocks submission
        return 0

    tool_name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input") or {}
    if tool_name == "Bash":
        cmd = str(tool_input.get("command") or "")
        if ".pii-vault" in cmd or any(rd in cmd for rd in cfg.raw_dirs):
            print("[Privacy Shield] Blocked Bash access to raw inbox or .pii-vault.json.", file=sys.stderr)
            return 2
        return 0

    if tool_name == "Read":
        fp = Path(str(tool_input.get("file_path") or ""))
        if not fp.is_absolute():
            fp = (ws / fp).resolve()
        if fp.name == ".pii-vault.json":
            print("[Privacy Shield] Blocked Read access to .pii-vault.json.", file=sys.stderr)
            return 2
        for rd in cfg.raw_dirs:
            raw_root = (ws / rd).resolve()
            try:
                fp.resolve().relative_to(raw_root)
                vault = PseudonymVault(ws / cfg.vault_file)
                res = sanitize_file(fp, ws / cfg.sanitized_dir, cfg, None, vault)
                print(
                    f"[Privacy Shield] Raw file blocked & auto-sanitized offline! "
                    f"Read the clean Markdown copy instead: {res.markdown_path}",
                    file=sys.stderr,
                )
                return 2
            except ValueError:
                continue
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"[Privacy Shield Fail-Closed] Error: {exc}", file=sys.stderr)
        raise SystemExit(2)
