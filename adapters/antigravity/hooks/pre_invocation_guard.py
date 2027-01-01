#!/usr/bin/env python3
"""Antigravity PreInvocation fast circuit breaker (fail-closed wrapper).

Fires BEFORE the cloud model is called (invocationNum == 0):
- Scans lastUserInput for raw PII / secrets (<200ms).
- Checks artifactDirectoryPath/.user_uploaded/ for new unscreened attachments.
- Explicitly terminates before model invocation on detection OR internal error.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Resolve privacy_shield package whether installed in plugin or running inside source repo
HERE = Path(__file__).resolve()
for parent in (HERE.parents[1], HERE.parents[3], HERE.parents[2], HERE.parent):
    if (parent / "privacy_shield").is_dir():
        sys.path.insert(0, str(parent))
        break


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False))
    sys.stdout.flush()


def _terminate(msg: str) -> None:
    _emit(
        {
            "injectSteps": [{"errorMessage": {"userMessage": msg}}],
            "terminationBehavior": "terminate",
        }
    )


def run() -> None:
    raw_in = sys.stdin.read().strip()
    if not raw_in:
        _emit({})
        return

    event = json.loads(raw_in)
    # Only run on the initial user turn call (debounce follow-up tool loops)
    if int(event.get("invocationNum", 0)) != 0:
        _emit({})
        return

    from privacy_shield.config import load_config, resolve_locales
    from privacy_shield.detectors import PIIDetector

    ws_paths = event.get("workspacePaths") or []
    ws_root = Path(ws_paths[0]) if ws_paths else Path(event.get("cwd") or ".")
    cfg = load_config(ws_root)

    # 1. Scan raw pasted prompt text (with automatic regional detection if 'auto' enabled)
    user_text = str(event.get("lastUserInput") or "")
    resolved_locales, _ = resolve_locales(cfg.locales, user_text)
    detector = PIIDetector(cfg, resolved_locales=resolved_locales)
    hits = detector.detect(user_text)
    if hits:
        found_types = ", ".join(sorted({h.entity_type for h in hits}))
        _terminate(
            f"[Privacy Shield Blocked] Detected raw sensitive data in your prompt ({found_types}) "
            f"BEFORE sending to the cloud model. Remove raw PII or drop your file into '{cfg.raw_dirs[0]}/' "
            f"so Privacy Shield can sanitize it locally first."
        )
        return

    # 2. Detect newly dropped raw chat attachments in .user_uploaded/
    art_dir = event.get("artifactDirectoryPath")
    if art_dir:
        import time

        uploads = Path(art_dir) / ".user_uploaded"
        state_file = Path(art_dir) / "scratch" / ".privacy_shield_seen_uploads.json"
        if uploads.is_dir():
            now = time.time()
            files_now = [p for p in uploads.iterdir() if p.is_file()]
            current = {p.name for p in files_now}
            if state_file.is_file():
                try:
                    seen = set(json.loads(state_file.read_text(encoding="utf-8")))
                except Exception:
                    seen = set()
            else:
                # First run after installing mid-conversation: treat historical uploads (>60s old) as already seen
                seen = {p.name for p in files_now if (now - p.stat().st_mtime) > 60.0}
            new_files = sorted(current - seen)
            state_file.parent.mkdir(parents=True, exist_ok=True)
            state_file.write_text(json.dumps(sorted(current)), encoding="utf-8")
            if new_files:
                _terminate(
                    f"[Privacy Shield Blocked] Detected {len(new_files)} unscreened chat upload(s) "
                    f"({', '.join(new_files[:3])}) BEFORE calling the model. "
                    f"Drop sensitive documents into '{cfg.raw_dirs[0]}/' instead so Privacy Shield converts them "
                    f"offline into clean, token-saving Markdown (.sanitized.md)."
                )
                return

    _emit({})


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        # Explicit fail-closed JSON so workspace hook never silently fails open on bug
        _terminate(f"[Privacy Shield Fail-Closed] Guard encountered an internal error and blocked the turn: {exc}")
