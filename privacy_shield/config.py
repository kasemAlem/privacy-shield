"""Configuration, pluggable locale-pack loader, and local Auto-Locale Detection."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent.parent
LOCALES_DIR = PACKAGE_ROOT / "locales"

DEFAULT_RAW_DIRS = ("private-inbox", "raw-inbox", "statements/raw")
DEFAULT_SANITIZED_DIR = ".sanitized"
DEFAULT_VAULT_FILE = ".pii-vault.json"


@dataclass
class ShieldConfig:
    locales: list[str] = field(default_factory=lambda: ["auto"])
    raw_dirs: tuple[str, ...] = DEFAULT_RAW_DIRS
    sanitized_dir: str = DEFAULT_SANITIZED_DIR
    vault_file: str = DEFAULT_VAULT_FILE
    large_table_row_threshold: int = 80
    sample_rows: int = 10
    custom_terms: dict[str, list[str]] = field(default_factory=dict)
    extra_patterns: list[dict] = field(default_factory=list)


def available_locale_packs() -> list[str]:
    return sorted(p.stem for p in LOCALES_DIR.glob("*.json"))


def load_locale_pack(name: str) -> dict:
    """Load a locale JSON pack by name or explicit file path."""
    candidate = Path(name)
    if candidate.is_file():
        return json.loads(candidate.read_text(encoding="utf-8"))
    built_in = LOCALES_DIR / f"{name}.json"
    if not built_in.is_file():
        raise FileNotFoundError(
            f"Locale pack '{name}' not found. Available built-in packs: {', '.join(available_locale_packs())}"
        )
    return json.loads(built_in.read_text(encoding="utf-8"))


def auto_detect_locales(text: str) -> list[str]:
    """Deterministically infer matching regional locale packs from document text signals.

    Runs 100% locally in <5ms using Unicode scripts, currency symbols, IBAN country prefixes,
    phone country codes, and domain keywords to avoid cross-country numeric collisions.
    """
    detected: list[str] = ["global"]
    if not text:
        return detected

    # Israel (Hebrew script, NIS/shekel, +972, IL IBAN)
    if re.search(r"[\u0590-\u05FF]|₪|\b(?:NIS|ILS)\b|\+972|\bIL\d{2}[0-9A-Z]{19}\b", text):
        detected.append("israel")

    # MENA (Arabic script, Gulf currencies, Emirates ID prefix, +971/+966/+962/+20, AE/SA IBAN)
    if re.search(
        r"[\u0600-\u06FF]|\b(?:AED|SAR|QAR|KWD|BHD|OMR|JOD|EGP)\b|\b784-\d{4}-\d{7}-\d\b|"
        r"\+(?:971|966|974|965|962|20)\b|\b(?:AE|SA|QA|KW|BH|JO|EG)\d{2}[0-9A-Z ]{14,28}\b|"
        r"\b(?:Emirates\s*ID|Iqama)\b",
        text,
        re.IGNORECASE,
    ):
        detected.append("mena")

    # Europe & UK (€, £, EU/UK IBAN prefixes, Steuer-ID/NIR/DNI/BSN/NINO keywords)
    if re.search(
        r"[€£]|\b(?:EUR|GBP|CHF)\b|\+(?:44|49|33|34|39|31|32|43|48|46)\b|"
        r"\b(?:DE|FR|ES|IT|NL|GB|BE|AT|PT|IE|PL|SE)\d{2}[0-9A-Z ]{12,30}\b|"
        r"\b(?:Steuer-?ID|Steueridentifikationsnummer|INSEE|NINO|National\s+Insurance|Codice\s+Fiscale|BSN|DNI|NIE)\b",
        text,
        re.IGNORECASE,
    ):
        detected.append("eu")

    # North America (US/CA tax & ID labels, USD/CAD, +1)
    if re.search(
        r"\b(?:USD|CAD|SSN|Social\s+Security|EIN|W-2|1099|SIN|Routing\s+Number)\b|"
        r"\+1[\s.-]?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b|\b\d{3}-\d{2}-\d{4}\b",
        text,
        re.IGNORECASE,
    ):
        detected.append("north-america")

    # India (Devanagari script, ₹/INR, Aadhaar, PAN, IFSC, +91)
    if re.search(
        r"[\u0900-\u097F]|₹|\b(?:INR|Aadhaar|UIDAI|PAN\s*(?:No|Number|Card)?|IFSC)\b|\+91[\s.-]?\d",
        text,
        re.IGNORECASE,
    ):
        detected.append("india")

    # Latin America (Brazil R$/BRL/CPF/CNPJ, Mexico MXN/CURP/RFC, +55/+52)
    if re.search(
        r"R\$|\b(?:BRL|MXN|CPF|CNPJ|CURP|RFC)\b|\+(?:55|52)[\s.-]?\d",
        text,
        re.IGNORECASE,
    ):
        detected.append("latam")

    return detected


def resolve_locales(configured: list[str], sample_text: str = "") -> tuple[list[str], list[str]]:
    """Resolve configured locales, expanding 'auto' if present.

    Returns (final_locales, auto_detected_extras).
    """
    final: list[str] = ["global"]
    auto_extras: list[str] = []
    for loc in configured:
        if loc == "auto":
            for d in auto_detect_locales(sample_text):
                if d not in final:
                    final.append(d)
                    if d != "global":
                        auto_extras.append(d)
        elif loc not in final:
            final.append(loc)
    return final, auto_extras


def load_config(workspace_root: Path | None = None, locales: list[str] | None = None) -> ShieldConfig:
    """Load privacy-shield.json from workspace root if present, merged with CLI overrides."""
    cfg = ShieldConfig()
    if workspace_root is not None:
        cfg_path = workspace_root / "privacy-shield.json"
        if cfg_path.is_file():
            raw = json.loads(cfg_path.read_text(encoding="utf-8"))
            if "locales" in raw and isinstance(raw["locales"], list):
                cfg.locales = [str(x) for x in raw["locales"]]
            if "raw_dirs" in raw and isinstance(raw["raw_dirs"], list):
                cfg.raw_dirs = tuple(str(x) for x in raw["raw_dirs"])
            if "sanitized_dir" in raw:
                cfg.sanitized_dir = str(raw["sanitized_dir"])
            if "vault_file" in raw:
                cfg.vault_file = str(raw["vault_file"])
            if "large_table_row_threshold" in raw:
                cfg.large_table_row_threshold = int(raw["large_table_row_threshold"])
            if "sample_rows" in raw:
                cfg.sample_rows = int(raw["sample_rows"])
            if "custom_terms" in raw and isinstance(raw["custom_terms"], dict):
                cfg.custom_terms = {
                    str(k).upper(): [str(v) for v in vals if str(v).strip()]
                    for k, vals in raw["custom_terms"].items()
                }
            if "extra_patterns" in raw and isinstance(raw["extra_patterns"], list):
                cfg.extra_patterns = raw["extra_patterns"]

    if locales:
        cfg.locales = list(locales)
    if not cfg.locales:
        cfg.locales = ["auto"]
    return cfg


def load_all_rules(cfg: ShieldConfig, resolved_locales: list[str] | None = None) -> tuple[list[dict], list[str]]:
    """Aggregate regex rules and sensitive column header hints from resolved locale packs."""
    active = resolved_locales if resolved_locales is not None else [
        loc for loc in cfg.locales if loc != "auto"
    ]
    if "global" not in active:
        active = ["global", *active]

    patterns: list[dict] = []
    sensitive_columns: list[str] = []
    seen_ids: set[str] = set()

    for loc in active:
        pack = load_locale_pack(loc)
        for p in pack.get("patterns", []):
            pid = p.get("id", "")
            if pid and pid in seen_ids:
                continue
            if pid:
                seen_ids.add(pid)
            patterns.append(p)
        for col in pack.get("sensitive_columns", []):
            c = str(col).strip().lower()
            if c and c not in sensitive_columns:
                sensitive_columns.append(c)

    for p in cfg.extra_patterns:
        patterns.append(p)

    return patterns, sensitive_columns
