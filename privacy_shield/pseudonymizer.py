"""Consistent, format-preserving pseudonymizer with isolated local vault."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from .detectors import PIIDetector


class PseudonymVault:
    """Maps raw PII strings -> consistent tokens ([ID_01], [ACCT_01], [PERSON_01]).

    The vault file (.pii-vault.json) MUST stay strictly local and blocked from AI agent access.
    """

    def __init__(self, vault_path: Path | None = None) -> None:
        self.vault_path = vault_path
        self.value_to_token: dict[str, str] = {}
        self.token_to_value: dict[str, str] = {}
        self.counters: dict[str, int] = {}
        if vault_path and vault_path.is_file():
            self._load()

    def _load(self) -> None:
        assert self.vault_path is not None
        data = json.loads(self.vault_path.read_text(encoding="utf-8"))
        self.value_to_token = dict(data.get("value_to_token", {}))
        self.token_to_value = dict(data.get("token_to_value", {}))
        self.counters = {k: int(v) for k, v in data.get("counters", {}).items()}

    def save(self) -> None:
        if not self.vault_path:
            return
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "counters": self.counters,
            "value_to_token": self.value_to_token,
            "token_to_value": self.token_to_value,
        }
        self.vault_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            os.chmod(self.vault_path, 0o600)
        except OSError:
            pass

    def tokenize(self, raw_value: str, entity_type: str) -> str:
        norm_type = entity_type.upper().strip() or "PII"
        key = f"{norm_type}::{raw_value.strip()}"
        if key in self.value_to_token:
            return self.value_to_token[key]
        nxt = self.counters.get(norm_type, 0) + 1
        self.counters[norm_type] = nxt
        token = f"[{norm_type}_{nxt:02d}]"
        self.value_to_token[key] = token
        self.token_to_value[token] = raw_value.strip()
        return token

    def mask_text(self, text: str, detector: PIIDetector) -> tuple[str, Counter[str]]:
        """Replace all detected PII spans in text with consistent tokens."""
        counts: Counter[str] = Counter()
        detections = detector.detect(text)
        if not detections:
            return text, counts

        out_parts: list[str] = []
        cursor = 0
        for det in detections:
            out_parts.append(text[cursor : det.start])
            token = self.tokenize(det.value, det.entity_type)
            out_parts.append(token)
            counts[det.entity_type] += 1
            cursor = det.end
        out_parts.append(text[cursor:])
        return "".join(out_parts), counts

    def unmask_text(self, text: str) -> str:
        """Restore original values locally (for user-only local viewing — never send back to cloud)."""
        result = text
        for token, raw in self.token_to_value.items():
            if token in result:
                result = result.replace(token, raw)
        return result
